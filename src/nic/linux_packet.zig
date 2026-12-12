//! AF_PACKET backend for two dedicated Ethernet interfaces.
const std = @import("std");
const Router = @import("router");
const linux = std.os.linux;
const Api = Router.Nic.Api.Api;
const ControlLog = Router.Debug.ControlLog;
const IFace = Router.Nic.Api.IFace;
const Mac = Router.Protocols.Ethernet.Mac;

const log = std.log.scoped(.packet_nic);
pub const frame_count = 8192;

const Frame = struct {
    const Bytes = [2048]u8;
    bytes: Bytes,
    egress: IFace,
    next: ?*Frame,

    fn fromBytes(bytes: []u8) *Frame {
        return @alignCast(@fieldParentPtr("bytes", @as(*Bytes, @ptrCast(bytes.ptr))));
    }
};

pub const Port = struct {
    fd: i32,
    index: i32,
    mac: Mac,
    drops: std.atomic.Value(u64) = .init(0),
    rx_socket_drops: u64 = 0,
    rx_stats_failed: bool = false,
    tx: [][]u8 = &.{},
    tx_head: usize = 0,
    tx_len: usize = 0,
    tx_high_water: usize = 0,
    tx_mutex: std.Io.Mutex = .init,
    tx_wake: i32 = -1,

    pub fn open(name: []const u8) !Port {
        if (name.len == 0 or name.len >= linux.IFNAMESIZE) return error.InvalidInterfaceName;
        var req = std.mem.zeroes(linux.ifreq);
        @memcpy(req.ifrn.name[0..name.len], name);

        // Protocol zero keeps packets from other interfaces out of the queue before bind.
        const fd: i32 = @intCast(try checked(linux.socket(linux.AF.PACKET, linux.SOCK.RAW | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0)));
        errdefer _ = linux.close(fd);

        _ = try checked(linux.ioctl(fd, linux.SIOCGIFINDEX, @intFromPtr(&req)));
        const index = req.ifru.ivalue;

        _ = try checked(linux.ioctl(fd, linux.SIOCGIFHWADDR, @intFromPtr(&req)));
        if (req.ifru.hwaddr.family != 1) return error.ExpectedEthernetPort; // ARPHRD_ETHER
        const mac = req.ifru.hwaddr.data[0..6].*;

        _ = try checked(linux.ioctl(fd, linux.SIOCGIFMTU, @intFromPtr(&req)));
        if (req.ifru.mtu != linux.ETH.DATA_LEN) return error.Expected1500ByteMtu;
        _ = try checked(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req)));
        if (!req.ifru.flags.UP) return error.InterfaceDown;

        // The IPv4 handlers consume wire packets. Coalesced TCP segments can exceed the MTU.
        const checks = [_]struct { cmd: u32, mask: u32 }{
            .{ .cmd = 0x2b, .mask = 1 }, // ETHTOOL_GGRO
            .{ .cmd = 0x25, .mask = 1 << 15 }, // ETHTOOL_GFLAGS, ETH_FLAG_LRO
        };
        for (checks) |check| {
            var feature = extern struct { cmd: u32, data: u32 }{ .cmd = check.cmd, .data = 0 };
            req.ifru.data = std.mem.asBytes(&feature).ptr;
            const rc = linux.ioctl(fd, linux.SIOCETHTOOL, @intFromPtr(&req));
            if (linux.errno(rc) == .OPNOTSUPP) continue;
            _ = try checked(rc);
            if (feature.data & check.mask != 0) return error.DisableGroAndLro;
        }

        const on = std.mem.asBytes(&@as(c_int, 1));
        _ = try checked(linux.setsockopt(fd, linux.SOL.PACKET, linux.PACKET.IGNORE_OUTGOING, on, on.len));
        _ = try checked(linux.setsockopt(fd, linux.SOL.PACKET, linux.PACKET.AUXDATA, on, on.len));

        var address = std.mem.zeroes(linux.sockaddr.ll);
        address.family = linux.AF.PACKET;
        address.ifindex = index;
        address.protocol = std.mem.nativeToBig(u16, linux.ETH.P.ALL);
        _ = try checked(linux.bind(fd, @ptrCast(&address), @sizeOf(@TypeOf(address))));
        return .{ .fd = fd, .index = index, .mac = mac };
    }

    pub fn dropped(self: *Port, iface: IFace, reason: []const u8) void {
        const count = self.drops.fetchAdd(1, .monotonic) + 1;
        if (std.math.isPowerOfTwo(count))
            log.warn("{t} dropped {d} frames, latest reason {s}", .{ iface, count, reason });
    }

    fn growRxBuffer(self: Port, name: []const u8) !void {
        const target_bytes: c_int = 1024 * 1024;
        var effective_bytes: c_int = 0;
        const effective = std.mem.asBytes(&effective_bytes);
        var len: linux.socklen_t = effective.len;
        _ = try checked(linux.getsockopt(self.fd, linux.SOL.SOCKET, linux.SO.RCVBUF, effective, &len));

        if (effective_bytes < target_bytes) {
            // Linux doubles the request for socket memory accounting, after applying rmem_max.
            const request = std.mem.asBytes(&@as(c_int, target_bytes / 2));
            _ = try checked(linux.setsockopt(self.fd, linux.SOL.SOCKET, linux.SO.RCVBUF, request, request.len));
            _ = try checked(linux.getsockopt(self.fd, linux.SOL.SOCKET, linux.SO.RCVBUF, effective, &len));
        }

        if (effective_bytes < target_bytes) {
            log.warn("{s} RX socket buffer capped at {d} bytes, wanted {d}", .{
                name,
                effective_bytes,
                target_bytes,
            });
        } else {
            log.info("{s} RX socket buffer {d} bytes", .{ name, effective_bytes });
        }
    }

    pub fn read(self: *Port, iface: IFace, buffer: []u8) union(enum) {
        frame: []u8,
        empty,
        failed: linux.E,
    } {
        // PACKET_AUXDATA carries the outer VLAN tag when Linux has stripped it.
        var aux: extern struct {
            header: linux.cmsghdr,
            status: linux.TP_STATUS,
            len: u32,
            snaplen: u32,
            mac: u16,
            net: u16,
            vlan_tci: u16,
            vlan_tpid: u16,
        } = undefined;
        var source: linux.sockaddr.ll = undefined;
        var iov = [1]std.posix.iovec{.{ .base = buffer.ptr, .len = buffer.len - 4 }};
        var msg: linux.msghdr = .{
            .name = @ptrCast(&source),
            .namelen = @sizeOf(@TypeOf(source)),
            .iov = &iov,
            .iovlen = 1,
            .control = &aux,
            .controllen = @sizeOf(@TypeOf(aux)),
            .flags = 0,
        };

        const n = linux.recvmsg(self.fd, &msg, linux.MSG.TRUNC);
        const err = linux.errno(n);
        if (err != .SUCCESS) {
            switch (err) {
                .AGAIN, .INTR => {},
                .NETDOWN, .NOBUFS => self.dropped(iface, @tagName(err)),
                else => return .{ .failed = err },
            }
            return .empty;
        }

        if (msg.namelen >= @offsetOf(linux.sockaddr.ll, "pkttype") + 1 and source.pkttype == linux.PACKET.OTHERHOST) {
            ControlLog.frame(iface, .rx_drop, buffer[0..@min(n, iov[0].len)], "other_host");
            return .empty;
        }
        if (n < linux.ETH.HLEN or n > iov[0].len or msg.flags & linux.MSG.CTRUNC != 0) {
            ControlLog.frame(iface, .rx_drop, buffer[0..@min(n, iov[0].len)], "truncated");
            self.dropped(iface, "short or truncated RX frame");
            return .empty;
        }

        const has_aux = msg.controllen >= @offsetOf(@TypeOf(aux), "vlan_tpid") + 2 and
            aux.header.level == linux.SOL.PACKET and aux.header.type == linux.PACKET.AUXDATA;
        if (!has_aux) return .{ .frame = buffer[0..n] };

        if (aux.status.rx.CSUMNOTREADY or aux.status.rx.GSO_TCP) {
            ControlLog.frame(iface, .rx_drop, buffer[0..n], "offload_pending");
            self.dropped(iface, "RX checksum or segmentation still pending");
            return .empty;
        }
        if (!aux.status.rx.VLAN_VALID) return .{ .frame = buffer[0..n] };

        @memmove(buffer[16..][0 .. n - 12], buffer[12..n]);
        std.mem.writeInt(u16, buffer[12..14], if (aux.status.rx.VLAN_TPID_VALID) aux.vlan_tpid else 0x8100, .big);
        std.mem.writeInt(u16, buffer[14..16], aux.vlan_tci, .big);
        return .{ .frame = buffer[0 .. n + 4] };
    }

    pub fn reportRxDrops(self: *Port, name: []const u8) void {
        // PACKET_STATISTICS returns counters since the previous read and resets them.
        var stats: extern struct { packets: u32, drops: u32 } = undefined;
        var len: linux.socklen_t = @sizeOf(@TypeOf(stats));
        const rc = linux.getsockopt(self.fd, linux.SOL.PACKET, linux.PACKET.STATISTICS, std.mem.asBytes(&stats), &len);
        const err = linux.errno(rc);
        if (err != .SUCCESS or len != @sizeOf(@TypeOf(stats))) {
            if (!self.rx_stats_failed)
                log.warn("{s} RX socket statistics unavailable, errno={t} len={d}", .{ name, err, len });
            self.rx_stats_failed = true;
            return;
        }
        self.rx_stats_failed = false;
        if (stats.drops == 0) return;

        self.rx_socket_drops += stats.drops;
        log.warn("{s} RX socket drops +{d}, total {d}", .{ name, stats.drops, self.rx_socket_drops });
    }
};

fn checked(rc: usize) !usize {
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .PERM, .ACCES => error.AccessDenied,
        .NODEV, .NXIO => error.InterfaceNotFound,
        else => |err| std.posix.unexpectedErrno(err),
    };
}

pub const Nic = struct {
    io: std.Io,
    ports: [2]Port,
    frames: []Frame,
    free: ?*Frame = null,
    mutex: std.Io.Mutex = .init,
    failed: std.atomic.Value(bool) = .init(false),
    stopping: ?*const std.atomic.Value(bool) = null,

    pub fn init(
        alloc: std.mem.Allocator,
        io: std.Io,
        lan: []const u8,
        wan: []const u8,
        buffer_count: usize,
        tx_queue_capacity: usize,
        stopping: *const std.atomic.Value(bool),
    ) !Nic {
        var ports: [2]Port = undefined;
        var opened: usize = 0;
        errdefer for (ports[0..opened]) |port| {
            _ = linux.close(port.fd);
            _ = linux.close(port.tx_wake);
            alloc.free(port.tx);
        };
        for ([_][]const u8{ lan, wan }, &ports) |name, *port| {
            port.* = Port.open(name) catch |err| {
                log.err("opening {s}: {t}", .{ name, err });
                return err;
            };
            errdefer _ = linux.close(port.fd);
            try port.growRxBuffer(name);
            port.tx = try alloc.alloc([]u8, tx_queue_capacity);
            errdefer alloc.free(port.tx);
            port.tx_wake = @intCast(try checked(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC)));
            opened += 1;
        }
        if (ports[0].index == ports[1].index) return error.ExpectedDistinctInterfaces;

        const frames = try alloc.alloc(Frame, buffer_count);
        var self: Nic = .{ .io = io, .ports = ports, .frames = frames, .stopping = stopping };
        for (frames) |*frame| {
            frame.next = self.free;
            self.free = frame;
        }
        return self;
    }

    pub fn deinit(self: *Nic, alloc: std.mem.Allocator) void {
        for (self.ports) |port| {
            _ = linux.close(port.fd);
            _ = linux.close(port.tx_wake);
            alloc.free(port.tx);
        }
        alloc.free(self.frames);
    }

    pub fn api(self: *Nic) Api {
        return .{
            .ptr = self,
            .vtable = &.{
                .receive = receive,
                .nextTxBuffer = nextTxBuffer,
                .macAddress = macAddress,
                .release = release,
                .transmit = transmit,
            },
        };
    }

    pub fn reportRxDrops(self: *Nic, iface: IFace) void {
        self.ports[@intFromEnum(iface)].reportRxDrops(@tagName(iface));
    }

    pub fn wait(self: *Nic, iface: IFace, timeout_ms: i32, wake_fd: i32) void {
        const port = &self.ports[@intFromEnum(iface)];
        port.tx_mutex.lockUncancelable(self.io);
        const has_tx = port.tx_len != 0;
        port.tx_mutex.unlock(self.io);

        var fd = [3]linux.pollfd{
            .{ .fd = port.fd, .events = linux.POLL.IN | (if (has_tx) linux.POLL.OUT else @as(i16, 0)), .revents = 0 },
            .{ .fd = port.tx_wake, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = wake_fd, .events = linux.POLL.IN, .revents = 0 },
        };
        const rc = linux.poll(&fd, fd.len, timeout_ms);
        if (fd[1].revents & linux.POLL.IN != 0) {
            var count: u64 = undefined;
            _ = linux.read(port.tx_wake, std.mem.asBytes(&count).ptr, @sizeOf(u64));
        }
        if (fd[0].revents & linux.POLL.OUT != 0) self.flushTx(iface, port);
        switch (linux.errno(rc)) {
            .SUCCESS => if (fd[0].revents & (linux.POLL.HUP | linux.POLL.NVAL) != 0)
                self.fail(iface, "poll", .NODEV),
            .INTR => {},
            else => |err| self.fail(iface, "poll", err),
        }
    }

    fn fail(self: *Nic, iface: IFace, operation: []const u8, err: linux.E) void {
        log.err("{t} {s} failed: {t}", .{ iface, operation, err });
        self.failed.store(true, .release);
    }

    fn nextTxBuffer(ctx: *anyopaque, egress: IFace) []u8 {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        // Config.validate bounds all buffers held by the handlers and pending tables.
        const frame = self.free.?;
        self.free = frame.next;
        frame.egress = egress;
        return &frame.bytes;
    }

    fn release(ctx: *anyopaque, buffer: []u8) void {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        const frame = Frame.fromBytes(buffer);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        frame.next = self.free;
        self.free = frame;
    }

    fn macAddress(ctx: *anyopaque, iface: IFace) Mac {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        return self.ports[@intFromEnum(iface)].mac;
    }

    fn receive(ctx: *anyopaque, iface: IFace) ?[]u8 {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        const port = &self.ports[@intFromEnum(iface)];
        self.flushTx(iface, port);
        const buffer = nextTxBuffer(self, if (iface == .lan) .wan else .lan);
        return switch (port.read(iface, buffer)) {
            .frame => |packet| packet,
            .empty => blk: {
                release(self, buffer);
                break :blk null;
            },
            .failed => |err| blk: {
                release(self, buffer);
                self.fail(iface, "receive", err);
                break :blk null;
            },
        };
    }

    fn transmit(ctx: *anyopaque, buffer: []u8) void {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        const iface = Frame.fromBytes(buffer).egress;
        const port = &self.ports[@intFromEnum(iface)];

        while (!self.failed.load(.acquire) and
            !(if (self.stopping) |stopping| stopping.load(.acquire) else false))
        {
            port.tx_mutex.lockUncancelable(self.io);
            const empty = port.tx_len == 0;
            if (empty and self.sendFrame(iface, port, buffer)) {
                port.tx_mutex.unlock(self.io);
                release(self, buffer);
                return;
            }
            if (port.tx_len < port.tx.len) {
                port.tx[(port.tx_head + port.tx_len) % port.tx.len] = buffer;
                port.tx_len += 1;
                if (port.tx_len > port.tx_high_water) {
                    port.tx_high_water = port.tx_len;
                    if (std.math.isPowerOfTwo(port.tx_high_water) or port.tx_high_water == port.tx.len)
                        log.info("{t} TX queue high-water mark {d}/{d}", .{ iface, port.tx_high_water, port.tx.len });
                }
                port.tx_mutex.unlock(self.io);
                if (empty and port.tx_wake >= 0) {
                    const wake: u64 = 1;
                    while (linux.errno(linux.write(port.tx_wake, std.mem.asBytes(&wake).ptr, @sizeOf(u64))) == .INTR) {}
                }
                return;
            }
            port.tx_mutex.unlock(self.io);

            // The frame has no deadline. Recheck shutdown even if the port stays stalled.
            var fd = [1]linux.pollfd{.{ .fd = port.fd, .events = linux.POLL.OUT, .revents = 0 }};
            var timeout: linux.timespec = .{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
            switch (linux.errno(linux.ppoll(&fd, fd.len, &timeout, null))) {
                .SUCCESS => {
                    if (fd[0].revents & (linux.POLL.HUP | linux.POLL.NVAL | linux.POLL.ERR) != 0) {
                        self.fail(iface, "TX poll", .IO);
                    } else if (fd[0].revents & linux.POLL.OUT != 0) {
                        self.flushTx(iface, port);
                    }
                },
                .INTR => {},
                else => |err| self.fail(iface, "TX poll", err),
            }
        }

        release(self, buffer);
    }

    fn flushTx(self: *Nic, iface: IFace, port: *Port) void {
        port.tx_mutex.lockUncancelable(self.io);
        defer port.tx_mutex.unlock(self.io);

        while (port.tx_len != 0 and !self.failed.load(.acquire)) {
            const buffer = port.tx[port.tx_head];
            if (!self.sendFrame(iface, port, buffer)) return;

            port.tx_head = (port.tx_head + 1) % port.tx.len;
            port.tx_len -= 1;
            release(self, buffer);
        }
    }

    /// Returns false while the socket is backpressured and the caller still owns the frame.
    fn sendFrame(self: *Nic, iface: IFace, port: *Port, buffer: []u8) bool {
        const frame = Frame.fromBytes(buffer);
        const n = @max(buffer.len, linux.ETH.ZLEN);
        @memset(frame.bytes[buffer.len..n], 0);
        while (true) {
            const rc = linux.sendto(port.fd, &frame.bytes, n, 0, null, 0);
            const err = linux.errno(rc);
            switch (err) {
                .SUCCESS => if (rc != n) self.fail(iface, "short transmit", .IO),
                .INTR => continue,
                .AGAIN => return false,
                .NOBUFS, .NETDOWN, .MSGSIZE => port.dropped(iface, @tagName(err)),
                else => self.fail(iface, "transmit", err),
            }
            if (rc != n) {
                ControlLog.frame(
                    iface,
                    .tx_failed,
                    buffer,
                    if (err == .SUCCESS) "short_write" else @tagName(err),
                );
            }
            return true;
        }
    }
};

test "RX crosses ports after handoff and nextTxBuffer sends on the requested port" {
    var pairs: [2][2]i32 = undefined;
    for (&pairs, 0..) |*pair, i| {
        errdefer for (pairs[0..i]) |opened| {
            for (opened) |fd| _ = linux.close(fd);
        };
        _ = try checked(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK, 0, pair));
    }
    defer for (pairs) |pair| {
        for (pair) |fd| _ = linux.close(fd);
    };

    var frame: Frame = .{ .bytes = @splat(0xee), .egress = undefined, .next = null };
    var backend: Nic = .{
        .io = std.testing.io,
        .ports = .{
            .{ .fd = pairs[0][0], .index = 1, .mac = .{2} ** 6 },
            .{ .fd = pairs[1][0], .index = 2, .mac = .{4} ** 6 },
        },
        .frames = (&frame)[0..1],
        .free = &frame,
    };
    const nic = backend.api();
    const packet: [80]u8 = @splat(0xab);
    var wire: [128]u8 = undefined;

    for ([_]IFace{ .lan, .wan }, 0..) |iface, i| {
        try std.testing.expect(nic.receive(iface) == null);
        _ = try checked(linux.sendto(pairs[i][1], &packet, packet.len, 0, null, 0));
        const rx = nic.receive(iface).?;
        try std.testing.expectEqualSlices(u8, &packet, rx);
        rx[14] = 42;
        const sender = try std.Thread.spawn(.{}, Api.transmit, .{ nic, rx[0..55] });
        sender.join();

        const n = try checked(linux.recvfrom(pairs[1 - i][1], &wire, wire.len, 0, null, null));
        try std.testing.expectEqual(linux.ETH.ZLEN, n);
        try std.testing.expectEqual(42, wire[14]);
        try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 5), wire[55..n]);

        const tx = nic.nextTxBuffer(iface);
        try std.testing.expectEqual(rx.ptr, tx.ptr);
        @memcpy(tx[0..packet.len], &packet);
        nic.transmit(tx[0..packet.len]);
        const m = try checked(linux.recvfrom(pairs[i][1], &wire, wire.len, 0, null, null));
        try std.testing.expectEqualSlices(u8, &packet, wire[0..m]);

        nic.release(nic.nextTxBuffer(iface));
        try std.testing.expectEqual(&frame, backend.free.?);
    }
    try std.testing.expect(!backend.failed.load(.acquire));
}

test "TX retains frames in order across EAGAIN and waits for space when the ring is full" {
    var pair: [2]i32 = undefined;
    _ = try checked(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK, 0, &pair));
    defer for (pair) |fd| {
        _ = linux.close(fd);
    };

    var frames: [3]Frame = undefined;
    var entries: [2][]u8 = undefined;
    var stopping: std.atomic.Value(bool) = .init(false);
    var backend: Nic = .{
        .io = std.testing.io,
        .ports = .{
            .{ .fd = pair[0], .index = 1, .mac = .{2} ** 6, .tx = &entries },
            .{ .fd = -1, .index = 2, .mac = .{4} ** 6 },
        },
        .frames = &frames,
        .stopping = &stopping,
    };
    for (&frames) |*frame| {
        frame.next = backend.free;
        backend.free = frame;
    }

    var filler_count: usize = 0;
    while (true) : (filler_count += 1) {
        const rc = linux.sendto(pair[0], &.{0}, 1, 0, null, 0);
        if (linux.errno(rc) == .AGAIN) break;
        try std.testing.expectEqual(@as(usize, 1), try checked(rc));
    }

    const nic = backend.api();
    const packet_len = linux.ETH.ZLEN;
    for (1..3) |value| {
        const tx = nic.nextTxBuffer(.lan)[0..packet_len];
        @memset(tx, @intCast(value));
        nic.transmit(tx);
    }
    try std.testing.expectEqual(@as(usize, 2), backend.ports[0].tx_len);
    backend.flushTx(.lan, &backend.ports[0]);
    try std.testing.expectEqual(@as(usize, 2), backend.ports[0].tx_len);

    const last = nic.nextTxBuffer(.lan)[0..packet_len];
    @memset(last, 3);
    try std.testing.expect(backend.free == null);
    {
        const sender = try std.Thread.spawn(.{}, Api.transmit, .{ nic, last });
        errdefer {
            stopping.store(true, .release);
            sender.join();
        }
        var wire: [packet_len]u8 = undefined;
        for (0..filler_count) |_| {
            try std.testing.expectEqual(@as(usize, 1), try checked(linux.recvfrom(pair[1], &wire, wire.len, 0, null, null)));
        }
        sender.join();
    }

    backend.flushTx(.lan, &backend.ports[0]);
    var wire: [packet_len]u8 = undefined;
    for (1..4) |value| {
        try std.testing.expectEqual(wire.len, try checked(linux.recvfrom(pair[1], &wire, wire.len, 0, null, null)));
        try std.testing.expectEqual(@as(u8, @intCast(value)), wire[0]);
    }
    try std.testing.expectEqual(@as(usize, 0), backend.ports[0].tx_len);
    try std.testing.expectEqual(@as(u64, 0), backend.ports[0].drops.load(.monotonic));

    var free_count: usize = 0;
    var frame = backend.free;
    while (frame) |item| : (frame = item.next) free_count += 1;
    try std.testing.expectEqual(frames.len, free_count);
}
