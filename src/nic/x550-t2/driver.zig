//! Zero-copy polling backend for the Intel X550-T2 copper physical functions.
const std = @import("std");
const Router = @import("router");

const Api = Router.Nic.Api.Api;
const Bar = Router.Nic.X550.Registers.Bar;
const IFace = Router.Nic.Api.IFace;
const Mac = Router.Protocols.Ethernet.Mac;
const Phy = Router.Nic.X550.Phy;
const Vfio = Router.Nic.Vfio.Vfio;

const dma_base = Router.Nic.Vfio.dma_base;

const linux = std.os.linux;

const log = std.log.scoped(.x550);
const lan_rx_descriptors = 256;
const wan_rx_descriptors = 512;
const lan_tx_descriptors = 4096;
const wan_tx_descriptors = 64;
const frame_bytes = 2048;
const rx_packet_buffer_kib = 384;
const tx_packet_buffer_kib = 160;
const maximum_wire_bytes = 1526; // MTU 1500, Ethernet header, two VLAN tags, FCS.
const max_frame_bytes = maximum_wire_bytes - 4; // hardware supplies FCS
pub const tx_capacity = (lan_tx_descriptors - 1) + (wan_tx_descriptors - 1);
const posted_rx_frames = lan_rx_descriptors + wan_rx_descriptors;
pub const max_usable_frames = std.math.maxInt(FrameId) + @as(usize, 1) - posted_rx_frames;

const link_up = 1 << 30;
const queue_enable = 1 << 25;
const queue_vector_bit = 1;
pub const idle_spin_us = 25;
const descriptor_done = 1;
const end_of_packet = 1 << 1;
const bad_rx_frame = 0x3b000000;
const tx_data_descriptor = 0x00300000;
const tx_report_status = 1 << 27;
const tx_end_packet = 1 << 24;
const tx_insert_crc = 1 << 25;
const tx_advanced = 1 << 29;

const RxDescriptor = extern struct {
    address_or_info: u64,
    status: u32,
    length: u16,
    vlan: u16,

    fn post(self: *volatile RxDescriptor, address: u64) void {
        self.address_or_info = address;
        self.status = 0;
        self.length = 0;
        self.vlan = 0;
    }
};

const TxDescriptor = extern struct {
    address: u64,
    command_and_length: u32,
    status_and_payload_length: u32,

    fn submit(self: *volatile TxDescriptor, address: u64, len: u32) void {
        self.address = address;
        self.command_and_length = tx_advanced | tx_data_descriptor | tx_report_status |
            tx_end_packet | tx_insert_crc | len;
        self.status_and_payload_length = len << 14;
    }
};

const DescriptorRings = extern struct {
    lan_rx: [lan_rx_descriptors]RxDescriptor align(128),
    wan_rx: [wan_rx_descriptors]RxDescriptor align(128),
    lan_tx: [lan_tx_descriptors]TxDescriptor align(128),
    wan_tx: [wan_tx_descriptors]TxDescriptor align(128),
};

const frame_offset = std.mem.alignForward(usize, @sizeOf(DescriptorRings), frame_bytes);
const FrameId = u16;
const RingIndex = u16;

comptime {
    std.debug.assert(@sizeOf(RxDescriptor) == 16 and @offsetOf(RxDescriptor, "status") == 8);
    std.debug.assert(@sizeOf(TxDescriptor) == 16 and @offsetOf(TxDescriptor, "status_and_payload_length") == 12);
    for (.{ lan_rx_descriptors, wan_rx_descriptors, lan_tx_descriptors, wan_tx_descriptors }) |count| {
        std.debug.assert(std.math.isPowerOfTwo(count));
        std.debug.assert(count >= 8 and count - 1 <= std.math.maxInt(RingIndex));
    }
}

const Owner = enum {
    free,
    rx,
    router,
    tx,
};

const Frame = struct {
    previous: ?FrameId = null,
    egress: IFace = .lan,
    owner: Owner = .free,
};

const Pool = struct {
    frames: []Frame,
    free: ?FrameId = null,
    mutex: std.Io.Mutex = .init,

    fn push(self: *Pool, io: std.Io, id: FrameId, owner: Owner) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        const frame = &self.frames[id];
        std.debug.assert(frame.owner == owner);
        frame.owner = .free;
        frame.previous = self.free;
        self.free = id;
    }

    fn pop(self: *Pool, io: std.Io, owner: Owner, egress: IFace) ?FrameId {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        const id = self.free orelse return null;
        const frame = &self.frames[id];
        std.debug.assert(frame.owner == .free);
        self.free = frame.previous;
        frame.* = .{ .owner = owner, .egress = egress };
        return id;
    }
};

const Link = struct {
    up: bool,
    speed_mbps: ?u16 = null,

    fn decode(status: u32) Link {
        if (status & link_up == 0) return .{ .up = false };

        // LINKS uses bit 27 to distinguish 2.5G and 5G from the base rates.
        const speed_code: u2 = @truncate(status >> 28);
        const nonstandard = status & (1 << 27) != 0;
        return .{
            .up = true,
            .speed_mbps = switch (speed_code) {
                1 => if (nonstandard) 5000 else 100,
                2 => if (nonstandard) null else 1000,
                3 => if (nonstandard) 2500 else 10000,
                0 => null,
            },
        };
    }
};

test "X550 link status decodes negotiated speeds only while online" {
    const extended = 1 << 27;
    try std.testing.expectEqual(Link{ .up = false }, Link.decode(3 << 28));
    try std.testing.expectEqual(Link{ .up = true }, Link.decode(link_up));
    try std.testing.expectEqual(Link{ .up = true, .speed_mbps = 100 }, Link.decode(link_up | (1 << 28)));
    try std.testing.expectEqual(Link{ .up = true, .speed_mbps = 1000 }, Link.decode(link_up | (2 << 28)));
    try std.testing.expectEqual(Link{ .up = true, .speed_mbps = 10000 }, Link.decode(link_up | (3 << 28)));
    try std.testing.expectEqual(Link{ .up = true, .speed_mbps = 2500 }, Link.decode(link_up | (3 << 28) | extended));
    try std.testing.expectEqual(Link{ .up = true, .speed_mbps = 5000 }, Link.decode(link_up | (1 << 28) | extended));
}

const Port = struct {
    bar: Bar,
    irq_event: i32 = -1,
    mac: Mac = @splat(0),
    rx: []RxDescriptor,
    tx: []TxDescriptor,
    rx_buffers: []FrameId,
    tx_buffers: []FrameId,
    rx_next: RingIndex = 0,
    tx_head: RingIndex = 0,
    tx_tail: RingIndex = 0,
    discard_chain: bool = false,
    tx_mutex: std.Io.Mutex = .init,
    rx_errors: u64 = 0,
    rx_missed: u64 = 0,
    rx_queue_drops: u64 = 0,
    last_link: ?Link = null,
    tx_drops: u64 = 0,
    tx_high_water: RingIndex = 0,

    fn rxMask(self: *const Port) RingIndex {
        return @intCast(self.rx.len - 1);
    }

    fn txMask(self: *const Port) RingIndex {
        return @intCast(self.tx.len - 1);
    }

    fn configure(self: *Port, io: std.Io, rx_dma: u64, tx_dma: u64) !void {
        const bar = self.bar;
        bar.write(.interrupt_mask_clear, std.math.maxInt(u32));
        bar.write(.extended_mask_clear0, std.math.maxInt(u32));
        bar.write(.extended_mask_clear1, std.math.maxInt(u32));
        // VFIO reset both PCI functions before enabling bus mastering.
        try bar.wait(io, .nvm_control, 1 << 9, 1 << 9, 1000); // NVM auto-read done
        try bar.wait(io, .rx_dma_control, 1 << 3, 1 << 3, 100); // DMA initialization done
        try Phy.start(bar, io);

        const low = bar.read(.station_low);
        const high = bar.read(.station_high);
        var address: [8]u8 = undefined;
        std.mem.writeInt(u32, address[0..4], low, .little);
        std.mem.writeInt(u32, address[4..8], high, .little);
        self.mac = address[0..6].*;
        if (self.mac[0] & 1 != 0 or std.mem.allEqual(u8, &self.mac, 0))
            return error.InvalidX550StationAddress;
        bar.write(.station_high, (high & 0xffff) | (1 << 31));

        // One traffic class and queue zero. Leave VLAN tags in the Ethernet frame.
        bar.write(.rx_control, 0);
        bar.write(.rx_queue_selection, 0);
        bar.write(.receive_filter, 1 << 10); // accept broadcast and station unicast
        bar.modify(.rx_filter_control, 0, 0b111 << 5); // disable receive coalescing and NFS inspection
        bar.write(.rx_coalescing, 0);
        bar.modify(.mac_control, 0, (1 << 10) | 0b111); // TX pad, long frames, RX strip FCS, TX insert FCS
        bar.modify(.max_frame, 0xffff0000, maximum_wire_bytes << 16);
        bar.write(.rx_packet_buffer, rx_packet_buffer_kib << 10);
        bar.write(.tx_packet_buffer, tx_packet_buffer_kib << 10);
        bar.write(.tx_packet_threshold, tx_packet_buffer_kib - 10);

        bar.write(.tx_flow_control, 0);
        bar.write(.rx_flow_control, 0);
        bar.write(.flow_control_pause_time, 0);
        bar.write(.flow_control_refresh, 0);
        bar.write(.flow_control_low_water, 0);
        // The threshold must be programmed even when pause frames are disabled.
        bar.write(.flow_control_high_water, (rx_packet_buffer_kib - 24) << 10);

        bar.modify(.tx_arbiter, 0, 1 << 6);
        bar.write(.tx_queue_selection, 0);
        bar.modify(.tx_arbiter, 1 << 6, 0);

        bar.write(.tx_queue_control, 0);
        bar.write(.tx_base_low, @truncate(tx_dma));
        bar.write(.tx_base_high, @truncate(tx_dma >> 32));
        bar.write(.tx_ring_bytes, @intCast(self.tx.len * @sizeOf(TxDescriptor)));
        bar.write(.tx_head, 0);
        bar.write(.tx_tail, 0);
        bar.modify(.tx_dma_control, 0, 1);
        // Per-descriptor RS requires WTHRESH (bits 22:16) to be zero.
        bar.write(.tx_queue_control, queue_enable | (1 << 8) | 32);
        try bar.wait(io, .tx_queue_control, queue_enable, queue_enable, 100);

        bar.write(.rx_queue_control, 0);
        bar.write(.rx_base_low, @truncate(rx_dma));
        bar.write(.rx_base_high, @truncate(rx_dma >> 32));
        bar.write(.rx_ring_bytes, @intCast(self.rx.len * @sizeOf(RxDescriptor)));
        bar.flush();
        bar.write(.rx_head, 0);
        bar.write(.rx_tail, 0);
        // Advanced one-buffer descriptors, 2 KiB buffers, drop when the ring is full.
        bar.write(.rx_buffer_control, (1 << 28) | (1 << 25) | (frame_bytes / 1024));
        bar.modify(.rx_dma_control, 0x003e0000, 0x06000002);
        bar.write(.rx_queue_control, queue_enable);
        try bar.wait(io, .rx_queue_control, queue_enable, queue_enable, 100);
        _ = bar.read(.missed_packets);
        _ = bar.read(.rx_queue_drops);
        bar.write(.rx_tail, self.rxMask());
        bar.write(.rx_control, 1);
        bar.modify(.control_extended, 0, 1 << 28); // driver loaded
        bar.flush();
    }

    fn stop(self: *Port, io: std.Io) void {
        const bar = self.bar;
        bar.write(.extended_mask_clear0, queue_vector_bit);
        bar.modify(.control_extended, 1 << 28, 0);
        bar.modify(.rx_queue_control, queue_enable, 0);
        bar.wait(io, .rx_queue_control, queue_enable, 0, 100) catch |err|
            log.warn("disabling RX queue: {t}", .{err});
        std.Io.sleep(io, .fromMicroseconds(100), .boot) catch {};
        bar.modify(.rx_control, 1, 0);

        bar.modify(.tx_queue_control, queue_enable, 1 << 26); // flush TX writeback
        bar.wait(io, .tx_queue_control, queue_enable, 0, 100) catch |err|
            log.warn("disabling TX queue: {t}", .{err});
        bar.modify(.tx_dma_control, 1, 0);
        bar.flush();
    }
};

pub const Nic = struct {
    alloc: std.mem.Allocator,
    io: std.Io,
    vfio: Vfio,
    frames: [][frame_bytes]u8,
    pool: Pool,
    rx_buffers: [posted_rx_frames]FrameId = undefined,
    tx_buffers: [lan_tx_descriptors + wan_tx_descriptors]FrameId = undefined,
    ports: [2]Port,
    stopping: *const std.atomic.Value(bool),

    pub fn init(
        alloc: std.mem.Allocator,
        io: std.Io,
        bdf: [2][:0]const u8,
        stopping: *const std.atomic.Value(bool),
        usable_frames: usize,
    ) !*Nic {
        const builtin = @import("builtin");
        if (comptime builtin.os.tag != .linux or builtin.cpu.arch != .x86_64)
            return error.UnsupportedX550Host;

        if (usable_frames <= tx_capacity or usable_frames > max_usable_frames)
            return error.InvalidX550BufferBudget;

        const frame_count = posted_rx_frames + usable_frames;
        const dma_size = std.mem.alignForward(
            usize,
            frame_offset + frame_count * frame_bytes,
            std.heap.page_size_min,
        );

        const self = try alloc.create(Nic);
        errdefer alloc.destroy(self);
        const pool_frames = try alloc.alloc(Frame, frame_count);
        errdefer alloc.free(pool_frames);
        const vfio = try Vfio.init(bdf, dma_size);

        const dma = vfio.dma.?;
        const rings: *DescriptorRings = @ptrCast(dma.ptr);
        const frames: [*][frame_bytes]u8 = @ptrCast(dma[frame_offset..].ptr);
        self.* = .{
            .alloc = alloc,
            .io = io,
            .vfio = vfio,
            .frames = frames[0..frame_count],
            .pool = .{ .frames = pool_frames, .free = @intCast(frame_count - 1) },
            .ports = undefined,
            .stopping = stopping,
        };
        errdefer self.vfio.deinit();

        self.initPorts(rings, .{
            .init(vfio.devices[0].bar.?),
            .init(vfio.devices[1].bar.?),
        });
        for (self.pool.frames, 0..) |*frame, frame_number| {
            frame.* = .{ .previous = if (frame_number == 0) null else @intCast(frame_number - 1) };
        }

        var configured: usize = 0;
        errdefer for (self.ports[0..configured]) |*port| port.stop(io);
        for (&self.ports, 0..) |*port, i| {
            for (port.rx_buffers, port.rx) |*slot, *descriptor| {
                slot.* = self.pool.pop(io, .rx, if (i == 0) .wan else .lan).?;
                descriptor.post(frameDma(slot.*));
            }

            try self.vfio.devices[i].enableDma();
            configured += 1;
            port.configure(
                io,
                dmaAddress(rings, port.rx.ptr),
                dmaAddress(rings, port.tx.ptr),
            ) catch |err| {
                log.err("{s} port initialization: {t}", .{ bdf[i], err });
                return err;
            };
            log.info("{s} station MAC {x}", .{ bdf[i], &port.mac });
        }
        for (&self.ports) |*port| {
            try port.bar.wait(io, .link_status, link_up, link_up, 15000);
        }
        return self;
    }

    fn initPorts(self: *Nic, rings: *DescriptorRings, bars: [2]Bar) void {
        self.ports = .{
            .{
                .bar = bars[0],
                .rx = &rings.lan_rx,
                .tx = &rings.lan_tx,
                .rx_buffers = self.rx_buffers[0..lan_rx_descriptors],
                .tx_buffers = self.tx_buffers[0..lan_tx_descriptors],
            },
            .{
                .bar = bars[1],
                .rx = &rings.wan_rx,
                .tx = &rings.wan_tx,
                .rx_buffers = self.rx_buffers[lan_rx_descriptors..],
                .tx_buffers = self.tx_buffers[lan_tx_descriptors..],
            },
        };
    }

    pub fn deinit(self: *Nic) void {
        for (&self.ports) |*port| port.stop(self.io);
        self.vfio.deinit();
        const alloc = self.alloc;
        alloc.free(self.pool.frames);
        alloc.destroy(self);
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

    pub fn reportLink(self: *Nic, iface: IFace) void {
        const port = &self.ports[@intFromEnum(iface)];
        const link = Link.decode(port.bar.read(.link_status));
        if (port.last_link) |previous| {
            if (std.meta.eql(previous, link)) return;
        }
        port.last_link = link;
        log.info("iface={t} link={s} speed_mbps={?d}", .{
            iface, if (link.up) "up" else "down", link.speed_mbps,
        });
    }

    pub fn reportRxDrops(self: *Nic, iface: IFace) void {
        const port = &self.ports[@intFromEnum(iface)];
        const missed = port.bar.read(.missed_packets); // clear on read
        const queue_drops = port.bar.read(.rx_queue_drops);
        if (missed != 0) {
            port.rx_missed += missed;
            log.warn("{t} NIC RX missed +{d}, total {d}", .{ iface, missed, port.rx_missed });
        }
        if (queue_drops != 0) {
            port.rx_queue_drops += queue_drops;
            log.warn("{t} NIC RX queue drops +{d}, total {d}", .{ iface, queue_drops, port.rx_queue_drops });
        }
    }

    pub fn wait(self: *Nic, iface: IFace, timeout_ms: i32, extra_fd: i32) !bool {
        const port_number = @intFromEnum(iface);
        const port = &self.ports[port_number];

        // Drain a notification left from the last polling interval before
        // arming. Leave any notification after the arm queued for poll().
        var interrupt_count: u64 = undefined;
        while (true) {
            const rc = linux.read(port.irq_event, std.mem.asBytes(&interrupt_count).ptr, @sizeOf(u64));
            switch (linux.errno(rc)) {
                .SUCCESS, .AGAIN => break,
                .INTR => if (self.stopping.load(.acquire)) return false,
                else => |err| return std.posix.unexpectedErrno(err),
            }
        }

        port.bar.write(.extended_mask_set0, queue_vector_bit);
        port.bar.flush();
        defer port.bar.write(.extended_mask_clear0, queue_vector_bit);

        const rx: *volatile RxDescriptor = &port.rx[port.rx_next];
        if (rx.status & descriptor_done != 0 or self.stopping.load(.acquire)) return false;

        port.tx_mutex.lockUncancelable(self.io);
        const tx: *volatile TxDescriptor = &port.tx[port.tx_head];
        const tx_ready = port.tx_head != port.tx_tail and tx.status_and_payload_length & descriptor_done != 0;
        port.tx_mutex.unlock(self.io);
        if (tx_ready) return false;

        var fds = [_]linux.pollfd{
            .{ .fd = port.irq_event, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = extra_fd, .events = linux.POLL.IN, .revents = 0 },
        };
        switch (linux.errno(linux.poll(&fds, fds.len, timeout_ms))) {
            .SUCCESS => {},
            .INTR => return false,
            else => |err| return std.posix.unexpectedErrno(err),
        }
        for (fds) |fd| {
            if (fd.revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL) != 0)
                return error.X550WakeDescriptorFailed;
        }
        return fds[0].revents & linux.POLL.IN != 0;
    }

    pub const TransmitTotals = struct {
        pending: usize = 0,
        high_water: usize = 0,
        drops: u64 = 0,
    };

    pub fn transmitTotals(self: *Nic, iface: IFace) TransmitTotals {
        const port = &self.ports[@intFromEnum(iface)];
        port.tx_mutex.lockUncancelable(self.io);
        defer port.tx_mutex.unlock(self.io);
        return .{
            .pending = (port.tx_tail -% port.tx_head) & port.txMask(),
            .high_water = port.tx_high_water,
            .drops = port.tx_drops,
        };
    }

    fn dmaAddress(rings: *DescriptorRings, object: *const anyopaque) u64 {
        return dma_base + (@intFromPtr(object) - @intFromPtr(rings));
    }

    fn frameDma(id: FrameId) u64 {
        return dma_base + frame_offset + @as(u64, id) * frame_bytes;
    }

    fn idOf(self: *Nic, bytes: []u8) FrameId {
        const address = @intFromPtr(bytes.ptr);
        const start = @intFromPtr(self.frames.ptr);
        std.debug.assert(address >= start and address < start + self.frames.len * frame_bytes);
        const offset = address - start;
        std.debug.assert(offset % frame_bytes == 0 and bytes.len <= frame_bytes);
        return @intCast(offset / frame_bytes);
    }

    fn macAddress(ctx: *anyopaque, iface: IFace) Mac {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        return self.ports[@intFromEnum(iface)].mac;
    }

    fn nextTxBuffer(ctx: *anyopaque, iface: IFace) []u8 {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        const id = self.pool.pop(self.io, .router, iface) orelse
            @panic("X550 buffer capacity invariant violated");
        return self.frames[id][0..max_frame_bytes];
    }

    fn release(ctx: *anyopaque, bytes: []u8) void {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        self.pool.push(self.io, self.idOf(bytes), .router);
    }

    fn receive(ctx: *anyopaque, iface: IFace) ?[]u8 {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        const port_number = @intFromEnum(iface);
        const port = &self.ports[port_number];
        if (port.tx_mutex.tryLock()) {
            self.reap(port_number);
            port.tx_mutex.unlock(self.io);
        }

        const index = port.rx_next;
        const desc: *volatile RxDescriptor = &port.rx[index];
        const status = desc.status;
        if (status & descriptor_done == 0) return null;

        // DD orders device writes. Keep subsequent payload reads after the DD check on x86.
        asm volatile ("" ::: .{ .memory = true });
        const length = desc.length;
        const old = port.rx_buffers[index];
        const complete = status & end_of_packet != 0;
        const usable = complete and !port.discard_chain and status & bad_rx_frame == 0 and
            length >= 14 and length <= max_frame_bytes;
        port.discard_chain = !complete;

        const replacement = if (usable)
            self.pool.pop(self.io, .rx, if (iface == .lan) .wan else .lan)
        else
            null;
        port.rx_buffers[index] = replacement orelse old;
        desc.post(frameDma(port.rx_buffers[index]));
        port.rx_next = (index +% 1) & port.rxMask();
        port.bar.write(.rx_tail, index);

        if (replacement == null) {
            port.rx_errors += 1;
            if (std.math.isPowerOfTwo(port.rx_errors))
                log.warn("{t} RX frame rejects {d}", .{ iface, port.rx_errors });
            return null;
        }

        std.debug.assert(self.pool.frames[old].owner == .rx);
        self.pool.frames[old].owner = .router;
        return self.frames[old][0..length];
    }

    /// Called with the port TX lock held by either forwarding worker.
    fn reap(self: *Nic, port_number: usize) void {
        const port = &self.ports[port_number];
        while (port.tx_head != port.tx_tail) {
            const index = port.tx_head;
            const desc: *volatile TxDescriptor = &port.tx[index];
            if (desc.status_and_payload_length & descriptor_done == 0) return;
            asm volatile ("" ::: .{ .memory = true });
            self.pool.push(self.io, port.tx_buffers[index], .tx);
            port.tx_head = (index +% 1) & port.txMask();
        }
    }

    fn transmit(ctx: *anyopaque, bytes: []u8) void {
        const self: *Nic = @ptrCast(@alignCast(ctx));
        const id = self.idOf(bytes);
        const frame = &self.pool.frames[id];
        std.debug.assert(frame.owner == .router and bytes.len >= 14 and bytes.len <= max_frame_bytes);
        if (self.stopping.load(.acquire)) return self.pool.push(self.io, id, .router);

        const iface = frame.egress;
        const port_number = @intFromEnum(iface);
        const port = &self.ports[port_number];

        port.tx_mutex.lockUncancelable(self.io);
        self.reap(port_number);
        const next = (port.tx_tail +% 1) & port.txMask();
        if (next == port.tx_head) {
            port.tx_drops += 1;
            const drops = port.tx_drops;
            port.tx_mutex.unlock(self.io);

            self.pool.push(self.io, id, .router);
            if (std.math.isPowerOfTwo(drops))
                log.warn("{t} TX queue full drops {d}", .{ iface, drops });
            return;
        }

        const index = port.tx_tail;
        const descriptor: *volatile TxDescriptor = &port.tx[index];
        frame.owner = .tx;
        port.tx_buffers[index] = id;
        descriptor.submit(frameDma(id), @intCast(bytes.len));
        port.tx_tail = next;
        port.tx_high_water = @max(port.tx_high_water, (next -% port.tx_head) & port.txMask());
        port.bar.write(.tx_tail, next);

        port.tx_mutex.unlock(self.io);
    }
};

test "X550 forwards without copying and drops arriving frames when TX is full" {
    const alloc = std.testing.allocator;
    const registers = try alloc.alignedAlloc(u8, .fromByteUnits(std.heap.page_size_min), 2 * 0x10000);
    defer alloc.free(registers);
    @memset(registers, 0);

    const rings = try alloc.create(DescriptorRings);
    defer alloc.destroy(rings);
    const frames = try alloc.alloc([frame_bytes]u8, tx_capacity + 3);
    defer alloc.free(frames);
    const pool_frames = try alloc.alloc(Frame, frames.len);
    defer alloc.free(pool_frames);

    const driver = try alloc.create(Nic);
    defer alloc.destroy(driver);
    var stopping = std.atomic.Value(bool).init(false);
    driver.* = .{
        .alloc = alloc,
        .io = std.testing.io,
        .vfio = undefined,
        .frames = frames,
        .pool = .{ .frames = pool_frames },
        .ports = undefined,
        .stopping = &stopping,
    };
    driver.initPorts(rings, .{
        .init(registers[0..0x10000]),
        .init(registers[0x10000..]),
    });

    for (0..tx_capacity + 3) |i| {
        driver.pool.frames[i] = .{ .owner = .router };
        driver.pool.push(driver.io, @intCast(i), .router);
    }
    const nic = driver.api();

    for ([_]IFace{ .lan, .wan }, 0..) |iface, ingress| {
        const egress = 1 - ingress;
        const id = driver.pool.pop(driver.io, .rx, if (iface == .lan) .wan else .lan).?;
        const rx_port = &driver.ports[ingress];
        const tx_port = &driver.ports[egress];
        const last_rx = rx_port.rxMask();
        const last_tx = tx_port.txMask();
        rx_port.rx_next = last_rx;
        rx_port.rx_buffers[last_rx] = id;
        tx_port.tx_head = last_tx;
        tx_port.tx_tail = last_tx;
        @memset(frames[id][0..60], 0x11);
        rx_port.rx[last_rx].length = 60;
        rx_port.rx[last_rx].status = descriptor_done | end_of_packet;
        rx_port.rx[0].status = 0;

        const packet = nic.receive(iface).?;
        try std.testing.expectEqual(@intFromPtr(&frames[id]), @intFromPtr(packet.ptr));
        try std.testing.expect(rx_port.rx_buffers[last_rx] != id);
        try std.testing.expectEqual(@as(u32, last_rx), rx_port.bar.read(.rx_tail));
        try std.testing.expectEqualSlices(u8, &(@as([60]u8, @splat(0x11))), packet);

        nic.transmit(packet[0..54]);
        try std.testing.expectEqual(Nic.frameDma(id), tx_port.tx[last_tx].address);
        try std.testing.expectEqual(@as(u32, 54 << 14), tx_port.tx[last_tx].status_and_payload_length);
        try std.testing.expectEqual(@as(u32, 0), tx_port.bar.read(.tx_tail));
        try std.testing.expectEqual(Owner.tx, driver.pool.frames[id].owner);

        tx_port.tx_mutex.lockUncancelable(driver.io);
        driver.reap(egress);
        const owner_before_done = driver.pool.frames[id].owner;
        tx_port.tx[last_tx].status_and_payload_length |= descriptor_done;
        driver.reap(egress);
        tx_port.tx_mutex.unlock(driver.io);

        try std.testing.expectEqual(Owner.tx, owner_before_done);
        try std.testing.expectEqual(Owner.free, driver.pool.frames[id].owner);
        const outgoing = nic.nextTxBuffer(iface);
        try std.testing.expectEqual(@intFromPtr(packet.ptr), @intFromPtr(outgoing.ptr));
        try std.testing.expectEqual(iface, driver.pool.frames[id].egress);
        try std.testing.expectEqual(@as(usize, max_frame_bytes), outgoing.len);
        nic.release(outgoing);
    }

    for ([_]IFace{ .lan, .wan }) |iface| {
        const port = &driver.ports[@intFromEnum(iface)];
        const capacity: usize = port.txMask();
        const first_descriptor = port.tx_tail;
        var rejected: FrameId = undefined;
        for (0..capacity + 1) |i| {
            const packet = nic.nextTxBuffer(iface);
            const id = driver.idOf(packet);
            if (i == capacity) rejected = id;
            nic.transmit(packet[0..60]);
        }

        try std.testing.expectEqual(capacity, driver.transmitTotals(iface).pending);
        try std.testing.expectEqual(@as(u64, 1), port.tx_drops);
        try std.testing.expectEqual(Owner.free, driver.pool.frames[rejected].owner);
        const first_hardware = port.tx_buffers[first_descriptor];
        try std.testing.expectEqual(Owner.tx, driver.pool.frames[first_hardware].owner);

        port.tx[first_descriptor].status_and_payload_length |= descriptor_done;
        try std.testing.expect(nic.receive(iface) == null);
        try std.testing.expectEqual(Owner.free, driver.pool.frames[first_hardware].owner);
        try std.testing.expectEqual(capacity - 1, driver.transmitTotals(iface).pending);
        const next = nic.nextTxBuffer(iface);
        nic.transmit(next[0..60]);
        try std.testing.expectEqual(capacity, driver.transmitTotals(iface).pending);
    }

    const port = &driver.ports[@intFromEnum(IFace.lan)];
    const irq = linux.eventfd(1, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(irq));
    defer _ = linux.close(@intCast(irq));
    const extra = linux.eventfd(1, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(extra));
    defer _ = linux.close(@intCast(extra));
    port.irq_event = @intCast(irq);

    // Ignore stale MSI-X notifications and let an already-readable DNS fd wake us.
    try std.testing.expect(!try driver.wait(.lan, 100, @intCast(extra)));
    try std.testing.expectEqual(@as(u32, queue_vector_bit), port.bar.read(.extended_mask_set0));
    try std.testing.expectEqual(@as(u32, queue_vector_bit), port.bar.read(.extended_mask_clear0));

    // A descriptor completed while we armed interrupts must keep us out of poll.
    port.rx[port.rx_next].status = descriptor_done;
    try std.testing.expect(!try driver.wait(.lan, 100, -1));
}
