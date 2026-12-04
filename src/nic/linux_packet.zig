//! AF_PACKET backend for two dedicated Ethernet interfaces.
const std = @import("std");
const Router = @import("router");
const linux = std.os.linux;
const Api = Router.Nic.Api.Api;
const ControlLog = Router.Debug.ControlLog;
const IFace = Router.Nic.Api.IFace;
const Mac = Router.Protocols.Ethernet.Mac;

const log = std.log.scoped(.packet_nic);
pub const buffers_per_interface = 4096;

const Frame = struct {
    const Bytes = [2048]u8;
    bytes: Bytes,
    egress: IFace,
    next: ?*Frame,

    fn fromBytes(bytes: []u8) *Frame {
        return @alignCast(@fieldParentPtr("bytes", @as(*Bytes, @ptrCast(bytes.ptr))));
    }
};

const Port = struct {
    fd: i32,
    index: i32,
    mac: Mac,
    drops: std.atomic.Value(u64) = .init(0),

    fn open(name: []const u8) !Port {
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

    fn dropped(self: *Port, iface: IFace, reason: []const u8) void {
        const count = self.drops.fetchAdd(1, .monotonic) + 1;
        if (std.math.isPowerOfTwo(count))
            log.warn("{t} dropped {d} frames, latest reason {s}", .{ iface, count, reason });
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

    pub fn init(alloc: std.mem.Allocator, io: std.Io, lan: []const u8, wan: []const u8) !Nic {
        var ports: [2]Port = undefined;
        for ([_][]const u8{ lan, wan }, &ports, 0..) |name, *port, i| {
            port.* = Port.open(name) catch |err| {
                for (ports[0..i]) |opened| _ = linux.close(opened.fd);
                log.err("opening {s}: {t}", .{ name, err });
                return err;
            };
        }
        errdefer for (ports) |port| {
            _ = linux.close(port.fd);
        };
        if (ports[0].index == ports[1].index) return error.ExpectedDistinctInterfaces;

        const frames = try alloc.alloc(Frame, 2 * buffers_per_interface);
        var self: Nic = .{ .io = io, .ports = ports, .frames = frames };
        for (frames) |*frame| {
            frame.next = self.free;
            self.free = frame;
        }
        return self;
    }

    pub fn deinit(self: *Nic, alloc: std.mem.Allocator) void {
        for (self.ports) |port| _ = linux.close(port.fd);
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

    pub fn wait(self: *Nic, iface: IFace, timeout_ms: i32) void {
        var fd = [_]linux.pollfd{.{
            .fd = self.ports[@intFromEnum(iface)].fd,
            .events = linux.POLL.IN,
            .revents = 0,
        }};
        const rc = linux.poll(&fd, 1, timeout_ms);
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
        const buffer = nextTxBuffer(ctx, if (iface == .lan) .wan else .lan);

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

        const n = linux.recvmsg(port.fd, &msg, linux.MSG.TRUNC);
        const err = linux.errno(n);
        if (err != .SUCCESS) {
            release(ctx, buffer);
            switch (err) {
                .AGAIN, .INTR => {},
                .NETDOWN, .NOBUFS => port.dropped(iface, @tagName(err)),
                else => self.fail(iface, "receive", err),
            }
            return null;
        }

        if (msg.namelen >= @offsetOf(linux.sockaddr.ll, "pkttype") + 1 and source.pkttype == linux.PACKET.OTHERHOST) {
            ControlLog.frame(iface, .rx_drop, buffer[0..@min(n, iov[0].len)], "other_host");
            release(ctx, buffer);
            return null;
        }
        if (n < linux.ETH.HLEN or n > iov[0].len or msg.flags & linux.MSG.CTRUNC != 0) {
            ControlLog.frame(iface, .rx_drop, buffer[0..@min(n, iov[0].len)], "truncated");
            port.dropped(iface, "short or truncated RX frame");
            release(ctx, buffer);
            return null;
        }

        const has_aux = msg.controllen >= @offsetOf(@TypeOf(aux), "vlan_tpid") + 2 and
            aux.header.level == linux.SOL.PACKET and aux.header.type == linux.PACKET.AUXDATA;
        if (!has_aux) return buffer[0..n];

        if (aux.status.rx.CSUMNOTREADY or aux.status.rx.GSO_TCP) {
            ControlLog.frame(iface, .rx_drop, buffer[0..n], "offload_pending");
            port.dropped(iface, "RX checksum or segmentation still pending");
            release(ctx, buffer);
            return null;
        }
        if (!aux.status.rx.VLAN_VALID) return buffer[0..n];

        @memmove(buffer[16..][0 .. n - 12], buffer[12..n]);
        std.mem.writeInt(u16, buffer[12..14], if (aux.status.rx.VLAN_TPID_VALID) aux.vlan_tpid else 0x8100, .big);
        std.mem.writeInt(u16, buffer[14..16], aux.vlan_tci, .big);
        return buffer[0 .. n + 4];
    }

    fn transmit(ctx: *anyopaque, buffer: []u8) void {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        defer release(ctx, buffer);
        const frame = Frame.fromBytes(buffer);
        const iface = frame.egress;
        const port = &self.ports[@intFromEnum(iface)];

        const n = @max(buffer.len, linux.ETH.ZLEN);
        @memset(frame.bytes[buffer.len..n], 0);
        var retries_remaining: u8 = 3;
        while (true) {
            const rc = linux.sendto(port.fd, &frame.bytes, n, 0, null, 0);
            const err = linux.errno(rc);
            switch (err) {
                .SUCCESS => if (rc != n) self.fail(iface, "short transmit", .IO),
                .INTR => continue,
                .AGAIN => {
                    if (retries_remaining != 0) {
                        retries_remaining -= 1;
                        continue;
                    }
                    port.dropped(iface, @tagName(err));
                },
                .NOBUFS, .NETDOWN, .MSGSIZE => port.dropped(iface, @tagName(err)),
                else => self.fail(iface, "transmit", err),
            }
            if (rc == n) ControlLog.frame(iface, .tx, buffer, "sent") else ControlLog.frame(iface, .tx_failed, buffer, if (err == .SUCCESS) "short_write" else @tagName(err));
            return;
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
