//! "The world is a jungle in general, and the networking game contributes many animals" - David C. Plummer 1982 RFC #826
//! ARP packet structure:
//!         ________________________________________________________________________________________
//! Field: | Hardware | Protocol | HW Size | PRTCL Size | Opcode | Tx MAC | Tx IP | Rx MAC | Rx IP |
//!        -----------------------------------------------------------------------------------------
//! Bytes: |     2    |     2    |    1    |      1     |    2   |    6   |   4   |    6   |   4   |
//!        -----------------------------------------------------------------------------------------
//!
//! Generally the first four fields are expected to be 1, 0x0800, 6, and 4 for Ethernet, IP, MAC len, and IP len, respectively.
//!
//! An opcode of 1 indicates a request, and 2 indicates a reply.

const std = @import("std");
const Router = @import("router");

const ArpFixtures = Router.TestFixtures.Arp;
const ArpTableModule = Router.Tables.ArpTable;
const ArpWaitersTable = Router.Tables.ArpWaitersTable.ArpWaitersTable;
const Cli = Router.Debug.Cli;
const ControlLog = Router.Debug.ControlLog;
const CsvParser = ArpFixtures.CsvParser;
const DHCPv4 = Router.Protocols.DHCPv4;
const Ethernet = Router.Protocols.Ethernet;
const EthernetFrameView = Router.Protocols.Ethernet.EthernetFrameView;
const IFace = Router.Nic.Api.IFace;
const IPv4 = Router.Protocols.IPv4.IPv4;
const Mac = Router.Protocols.Ethernet.Mac;
const NicApi = Router.Nic.Api.Api;
const PacketBuffer = Router.PacketBuffer;
const PcapParser = Router.TestFixtures.PcapParser;
const TimerQueue = Router.TimerQueue;
const View = Router.Meta.View.View;
const ViewStack = Router.Protocols.ViewStack;

const arp_waiters_table = &Router.State.arp_waiters_table;
const lan_arp_table = &Router.State.lan_arp_table;
const lan_ip = &Router.State.lan_ip;
const lan_subnet_mask = &Router.State.lan_subnet_mask;
const wan_arp_table = &Router.State.wan_arp_table;
const wan_lease = &Router.State.wan_lease;

const ScheduledWork = struct {
    queue: *TimerQueue,
    device: NicApi,
    table: *ArpWaitersTable,
    timer: TimerQueue.Timer,

    fn schedule(self: *ScheduledWork) void {
        self.table.mutex.lockUncancelable(self.table.io);
        defer self.table.mutex.unlock(self.table.io);

        self.queue.schedule(&self.timer, self.table.nextDeadlineLocked());
    }

    fn run(context: *anyopaque) void {
        const self: *ScheduledWork = @ptrCast(@alignCast(context));
        self.table.expire(self.device);

        while (self.table.takeRetry()) |retry| {
            const key = retry.key;
            const sender = switch (key.iface) {
                .lan => lan_ip.*,
                .wan => if (Router.State.wanLease()) |lease| lease.ip else continue,
            };

            const frame = requestFrame(self.device, key.iface, sender, key.ip, &.{}) catch |err| {
                ControlLog.event(.arp, key.iface, "retry_error ip={f} error={t}", .{ ControlLog.ip(key.ip), err });
                continue;
            };

            self.table.mutex.lockUncancelable(self.table.io);
            const current = self.table.retryIsCurrentLocked(retry);
            if (current) self.device.transmit(frame);
            self.table.mutex.unlock(self.table.io);

            if (current) {
                ControlLog.event(.arp, key.iface, "wait_retry ip={f}", .{ControlLog.ip(key.ip)});
            } else {
                self.device.release(frame);
            }
        }

        self.schedule();
    }
};

var scheduled_work: ?ScheduledWork = null;

pub fn startTimers(queue: *TimerQueue, device: NicApi) void {
    std.debug.assert(scheduled_work == null);
    arp_waiters_table.timeout = .fromSeconds(1);
    arp_waiters_table.retry_interval = .fromMilliseconds(333);

    scheduled_work = .{
        .queue = queue,
        .device = device,
        .table = arp_waiters_table,
        .timer = undefined,
    };
    const work = &scheduled_work.?;
    work.timer = .{ .callback = ScheduledWork.run, .context = work };
}

/// Call after the timer thread and both packet workers have stopped.
pub fn stopTimers() void {
    scheduled_work = null;
}

pub const OpCode = enum(u16) {
    request = 1,
    reply = 2,
};

pub const ArpPacket = struct {
    hardware_type: u16 = 1,
    protocol_type: u16 = 0x0800,
    hardware_size: u8 = 6,
    protocol_size: u8 = 4,
    opcode: OpCode = .request,
    sender_mac: Mac = .{0} ** 6,
    sender_ip: IPv4 = .{0} ** 4,
    target_mac: Mac = .{0} ** 6,
    target_ip: IPv4 = .{0} ** 4,
};

pub const ArpPacketView = View(ArpPacket);

pub fn validate(view: ArpPacketView) !void {
    try view.validate(.hardware_type, .{ .eq = 1 });
    try view.validate(.protocol_type, .{ .eq = 0x0800 });
    try view.validate(.hardware_size, .{ .eq = 6 });
    try view.validate(.protocol_size, .{ .eq = 4 });
    try view.validate(.opcode, .any);
}

pub fn parse(buffer: []const u8) !ArpPacketView {
    var view: ArpPacketView = undefined;
    var reader: std.Io.Reader = .fixed(buffer);
    try view.takeFields(.hardware_type, .target_ip, &reader);
    try validate(view);
    return view;
}

fn senderIsOnLink(iface: IFace, my_ip: IPv4, sender_ip: IPv4) bool {
    const mask: IPv4 = switch (iface) {
        .lan => lan_subnet_mask.*,
        .wan => (wan_lease.* orelse return false).subnet_mask,
    };
    const sender_bits: u32 = @bitCast(sender_ip);
    const my_bits: u32 = @bitCast(my_ip);
    const mask_bits: u32 = @bitCast(mask);
    return (sender_bits & mask_bits) == (my_bits & mask_bits);
}

pub fn handle(
    buffer: PacketBuffer,
    device: NicApi,
    iface: IFace,
    views: *ViewStack,
) !void {
    errdefer |err| ControlLog.event(.arp, iface, "handler_error error={t}", .{err});
    const ethernet_view = views.getView(.ethernet);
    var view = try parse(ethernet_view.get(.payload));
    Cli.enter(.arp, view);

    DHCPv4.lockWork(iface);
    defer DHCPv4.unlockWork(iface);

    const table = switch (iface) {
        .lan => lan_arp_table,
        .wan => wan_arp_table,
    };
    const my_ip = switch (iface) {
        .lan => lan_ip.*,
        .wan => if (wan_lease.*) |lease|
            lease.ip
        else
            null,
    };
    const my_mac = device.macAddress(iface);

    if (my_ip == null) return buffer.release(device);
    if (view.get(.sender_mac)[0] & 1 != 0) return buffer.release(device);
    if (view.fieldCmp(.sender_mac, .{ .eq = my_mac })) return buffer.release(device);

    if (iface == .lan) {
        const sender = view.get(.sender_ip);
        const is_probe = view.get(.opcode) == .request and std.meta.eql(sender, IPv4{ 0, 0, 0, 0 });
        Router.State.dhcp_table.observeConflict(
            if (is_probe) view.get(.target_ip) else sender,
            view.get(.sender_mac),
            ethernet_view.get(.vlan_tags),
        );
    }

    if (view.fieldCmp(.sender_ip, .{ .eq = my_ip.? })) {
        const other_iface: IFace = if (iface == .lan) .wan else .lan;
        const sender = view.get(.sender_mac);
        if (std.meta.eql(sender, device.macAddress(other_iface)) or std.meta.eql(sender, [_]u8{0} ** 6))
            return buffer.release(device);

        const now = std.Io.Timestamp.now(table.io, .boot);
        const recent = now.toNanoseconds() < table.defend_after.toNanoseconds();
        if (!recent) {
            device.transmit(try requestFrame(device, iface, my_ip.?, my_ip.?, ethernet_view.get(.vlan_tags)));
            std.log.scoped(.arp).warn("iface={t} defending ip={f} peer_mac={x}", .{ iface, ControlLog.ip(my_ip), &sender });
        } else ControlLog.event(.arp, iface, "conflict ip={f} peer_mac={x} defense=recent", .{ ControlLog.ip(my_ip), &sender });
        table.defend_after = now.addDuration(.fromSeconds(10));
        return buffer.release(device);
    }

    const sender_mac = view.get(.sender_mac);
    const wan_neighbor = iface == .wan and
        Ethernet.sameVlan(ethernet_view.get(.vlan_tags), &.{}) and
        ethernet_view.fieldCmp(.src_mac, .{ .eq = sender_mac }) and
        !std.meta.eql(sender_mac, [_]u8{0} ** 6) and
        !std.meta.eql(sender_mac, device.macAddress(.lan));

    const opcode = view.get(.opcode);
    switch (opcode) {
        .request => {
            if (view.fieldCmp(.target_ip, .{ .eq = my_ip.? })) {
                const tx_buffer = device.nextTxBuffer(iface);
                errdefer device.release(tx_buffer);
                var writer: std.Io.Writer = .fixed(tx_buffer);

                try EthernetFrameView.serialize(.{
                    .dst_mac = view.get(.sender_mac),
                    .src_mac = my_mac,
                    .vlan_tags = ethernet_view.get(.vlan_tags),
                    .ethertype = .arp,
                    .payload = &.{},
                }, &writer);
                try ArpPacketView.serialize(
                    reply(my_mac, view.copy()),
                    &writer,
                );

                device.transmit(tx_buffer[0..writer.end]);
                defer buffer.release(device);

                const sender_ip = view.get(.sender_ip);
                if (view.fieldCmp(.sender_ip, .{ .eq = IPv4{ 0, 0, 0, 0 } })) return;
                if (!senderIsOnLink(iface, my_ip.?, sender_ip)) return;
                learn(device, iface, table, sender_ip, sender_mac, false);
            } else {
                defer buffer.release(device);
                if (!wan_neighbor) return;

                const gateway = wan_lease.*.?.router;
                if (!view.fieldCmp(.sender_ip, .{ .eq = gateway }) or !view.fieldCmp(.target_ip, .{ .eq = gateway })) return;
                if (!ethernet_view.fieldCmp(.dst_mac, .{ .eq = [_]u8{0xff} ** 6 })) return;

                table.mutex.lockUncancelable(table.io);
                const changed = if (table.indexOfValue(.ip, gateway)) |index| blk: {
                    if (std.meta.eql(table.table.items(.mac)[index], sender_mac)) break :blk false;
                    table.table.items(.needs_confirmation)[index] = true;
                    break :blk true;
                } else false;
                table.mutex.unlock(table.io);
                if (changed) ControlLog.event(.arp, iface, "confirmation_needed ip={f} peer_mac={x}", .{ ControlLog.ip(gateway), &sender_mac });
            }
        },
        .reply => {
            defer buffer.release(device);
            if (!view.fieldCmp(.target_mac, .{ .eq = my_mac })) return;
            if (view.fieldCmp(.sender_ip, .{ .eq = IPv4{ 0, 0, 0, 0 } })) return;
            if (view.fieldCmp(.target_ip, .{ .eq = my_ip.? })) {
                const sender_ip = view.get(.sender_ip);
                if (!senderIsOnLink(iface, my_ip.?, sender_ip)) return;
                learn(device, iface, table, sender_ip, sender_mac, iface == .lan or wan_neighbor);
            }
        },
    }
}

fn learn(device: NicApi, iface: IFace, table: *ArpTableModule.ArpTable, ip: IPv4, mac: Mac, confirming_reply: bool) void {
    var expired: ?ArpWaitersTable.Entry = null;
    defer if (expired) |entry| {
        ControlLog.event(.arp, iface, "wait_expired ip={f} packets={d}", .{ ControlLog.ip(ip), entry.len });
        for (entry.buffers[0..entry.len]) |frame| device.release(frame);
        arp_waiters_table.release(entry);
    };
    const batch = blk: {
        table.mutex.lockUncancelable(table.io);
        defer table.mutex.unlock(table.io);
        const needs_reply = if (table.entryLocked(ip)) |entry|
            entry.needs_confirmation or !std.meta.eql(entry.mac, mac)
        else
            false;
        if (needs_reply and !confirming_reply) return;
        var pending = arp_waiters_table.take(.{ .iface = iface, .ip = ip });
        if (pending) |entry| {
            if (scheduled_work) |*work| work.schedule();
            if (entry.deadline.untilNow(table.io, .boot).toNanoseconds() >= 0) {
                expired = pending;
                pending = null;
            }
        }
        if (needs_reply and pending == null) return;
        table.cacheLocked(ip, mac);
        break :blk pending;
    };
    ControlLog.event(.arp, iface, "learned ip={f} mac={x} queued_packets={d}", .{
        ControlLog.ip(ip), &mac, if (batch) |entry| entry.len else @as(usize, 0),
    });
    const pending = batch orelse return;
    defer arp_waiters_table.release(pending);

    for (pending.buffers[0..pending.len]) |buffer| {
        buffer[0..mac.len].* = mac;
        device.transmit(buffer);
    }
}

pub fn queueForArpResolution(
    buffer: []u8,
    device: NicApi,
    key: ArpWaitersTable.Key,
) !void {
    errdefer |err| ControlLog.event(.arp, key.iface, "wait_error ip={f} error={t}", .{ ControlLog.ip(key.ip), err });
    const joined_pending = try arp_waiters_table.appendIfPending(key, buffer);
    if (joined_pending) return ControlLog.event(.arp, key.iface, "wait_joined ip={f}", .{ControlLog.ip(key.ip)});

    const sender_ip = switch (key.iface) {
        .lan => lan_ip.*,
        .wan => if (Router.State.wanLease()) |lease| lease.ip else return error.NoWanLease,
    };
    const tx_buffer = try requestFrame(device, key.iface, sender_ip, key.ip, &.{});
    errdefer device.release(tx_buffer);
    const table = if (key.iface == .lan) lan_arp_table else wan_arp_table;
    if (scheduled_work == null) arp_waiters_table.expire(device);
    var expired: ?ArpWaitersTable.Entry = null;
    defer if (expired) |entry| {
        ControlLog.event(.arp, key.iface, "wait_expired ip={f} packets={d}", .{ ControlLog.ip(key.ip), entry.len });
        for (entry.buffers[0..entry.len]) |frame| device.release(frame);
        arp_waiters_table.release(entry);
    };
    var should_send_request = false;
    const mac = blk: {
        table.mutex.lockUncancelable(table.io);
        defer table.mutex.unlock(table.io);
        if (table.lookupLocked(key.ip)) |mac| break :blk mac;
        should_send_request = try arp_waiters_table.register(key, buffer, &expired);
        break :blk @as(?Mac, null);
    };
    if (mac) |resolved| {
        device.release(tx_buffer);
        buffer[0..6].* = resolved;
        return device.transmit(buffer);
    }
    ControlLog.event(.arp, key.iface, "wait_{s} ip={f}", .{ if (should_send_request) "started" else "joined", ControlLog.ip(key.ip) });
    if (!should_send_request) return device.release(tx_buffer);
    device.transmit(tx_buffer);
    if (scheduled_work) |*work| work.schedule();
}

pub fn requestFrame(device: NicApi, iface: IFace, sender_ip: IPv4, target_ip: IPv4, tags: []u8) ![]u8 {
    const sender_mac = device.macAddress(iface);
    const tx_buffer = device.nextTxBuffer(iface);
    errdefer device.release(tx_buffer);
    var writer: std.Io.Writer = .fixed(tx_buffer);

    try EthernetFrameView.serialize(.{
        .dst_mac = .{0xff} ** 6,
        .src_mac = sender_mac,
        .vlan_tags = tags,
        .ethertype = .arp,
        .payload = &.{},
    }, &writer);
    try ArpPacketView.serialize(
        request(sender_ip, sender_mac, target_ip, null),
        &writer,
    );

    return tx_buffer[0..writer.end];
}

pub fn reply(
    sender_mac: Mac, // this is me
    req: ArpPacket, // my ip is already here, that's why I'm replying
) ArpPacket {
    var packet = ArpPacket{};
    packet.opcode = .reply;
    packet.sender_ip = req.target_ip;
    packet.sender_mac = sender_mac;
    packet.target_ip = req.sender_ip;
    packet.target_mac = req.sender_mac;
    return packet;
}

pub fn request(
    sender_ip: IPv4, // this is me
    sender_mac: Mac, // this is also me
    target_ip: IPv4, // who has this? tell me
    target_mac: ?Mac, // non-null for confirmation unicast, null for broadcast
) ArpPacket {
    var packet = ArpPacket{};
    packet.opcode = .request;
    packet.sender_ip = sender_ip;
    packet.sender_mac = sender_mac;
    packet.target_ip = target_ip;
    if (target_mac != null) packet.target_mac = target_mac.?;
    return packet;
}

const test_packet = [_]u8{
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
} ++ ([_]u8{0} ** 20);

const invalid_fields = [_]struct { offset: usize, value: u8 }{
    .{ .offset = 1, .value = 2 },
    .{ .offset = 3, .value = 1 },
    .{ .offset = 4, .value = 7 },
    .{ .offset = 5, .value = 5 },
    .{ .offset = 7, .value = 3 },
};

test "parse() reads ARP fields from wire bytes" {
    const expected = ArpPacket{};
    const view = try parse(&test_packet);
    try Router.TestFixtures.Utils.expectHeaderFields(expected, view);
}

test "parse() rejects truncated packets and accepts trailing bytes" {
    const buffer = test_packet ++ [_]u8{0xff};

    for (0..test_packet.len) |len| {
        try std.testing.expectError(error.EndOfStream, parse(buffer[0..len]));
    }

    const expected = ArpPacket{};
    const view = try parse(&buffer);
    try Router.TestFixtures.Utils.expectHeaderFields(expected, view);
}

test "parse() rejects invalid metadata fields" {
    for (invalid_fields) |invalid| {
        var buffer = test_packet;
        buffer[invalid.offset] = invalid.value;
        try std.testing.expectError(error.InvalidField, parse(&buffer));
    }
}

test "parse() on wireshark captured frames matches wireshark's parsed output" {
    const pcap_file = ArpFixtures.pcap_file;
    const csv_file = ArpFixtures.csv_file;

    var parsed_pcap = try PcapParser.parse(pcap_file, std.testing.allocator);
    defer parsed_pcap.deinit(std.testing.allocator);
    const parsed_packets = try CsvParser.parse(csv_file, std.testing.allocator);
    defer std.testing.allocator.free(parsed_packets);

    try std.testing.expectEqual(parsed_packets.len, parsed_pcap.packet_bytes.len);
    for (parsed_packets, 0..) |ws_packet, i| {
        const frame = try Ethernet.parse(parsed_pcap.packet_bytes[i]);
        try std.testing.expectEqual(Ethernet.Ethertype.arp, frame.get(.ethertype));
        const view = try parse(frame.get(.payload));
        try Router.TestFixtures.Utils.expectHeaderFields(ws_packet, view);
    }
}

test "parse() then serialize() returns the original bytes" {
    const pcap_file = ArpFixtures.pcap_file;

    var parsed_pcap = try PcapParser.parse(pcap_file, std.testing.allocator);
    defer parsed_pcap.deinit(std.testing.allocator);

    for (parsed_pcap.packet_bytes) |packet| {
        const frame = try Ethernet.parse(packet);
        const arp_bytes = frame.get(.payload);
        var view = try parse(arp_bytes);
        var buffer: [@sizeOf(ArpPacket)]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&buffer);
        try ArpPacketView.serialize(view.copy(), &writer);
        try std.testing.expectEqualSlices(u8, arp_bytes[0..buffer.len], &buffer);
    }
}

test "request() returns a packet struct with valid metadata fields" {
    const default_packet = ArpPacket{};
    const request_value = request(
        default_packet.sender_ip,
        default_packet.sender_mac,
        default_packet.target_ip,
        default_packet.target_mac,
    );
    try std.testing.expectEqual(default_packet.hardware_type, request_value.hardware_type);
    try std.testing.expectEqual(default_packet.hardware_size, request_value.hardware_size);
    try std.testing.expectEqual(default_packet.protocol_type, request_value.protocol_type);
    try std.testing.expectEqual(default_packet.protocol_size, request_value.protocol_size);
    try std.testing.expectEqual(.request, request_value.opcode);
}

test "request() populates the packet struct's address fields and sets the request opcode" {
    const sender_mac: Mac = .{ 0x90, 0xca, 0xfa, 0x60, 0x3c, 0xec };
    const sender_ip: IPv4 = .{ 192, 168, 86, 1 };
    const target_mac: Mac = .{ 0xf8, 0x54, 0xf6, 0x41, 0x3a, 0xe8 };
    const target_ip: IPv4 = .{ 192, 168, 86, 198 };
    try std.testing.expectEqualDeep(
        ArpPacket{
            .sender_mac = sender_mac,
            .sender_ip = sender_ip,
            .target_mac = target_mac,
            .target_ip = target_ip,
            .opcode = .request,
        },
        request(sender_ip, sender_mac, target_ip, target_mac),
    );
}

test "request() sets target mac to 00:00:00:00:00:00 if the corresponding argument is null" {
    const sender_mac: Mac = .{ 0x90, 0xca, 0xfa, 0x60, 0x3c, 0xec };
    const sender_ip: IPv4 = .{ 192, 168, 86, 1 };
    const target_mac: Mac = .{ 0, 0, 0, 0, 0, 0 };
    const target_ip: IPv4 = .{ 192, 168, 86, 198 };
    try std.testing.expectEqualDeep(
        ArpPacket{
            .sender_mac = sender_mac,
            .sender_ip = sender_ip,
            .target_mac = target_mac,
            .target_ip = target_ip,
            .opcode = .request,
        },
        request(sender_ip, sender_mac, target_ip, null),
    );
}

test "reply() returns a packet struct with valid metadata fields" {
    const default_packet = ArpPacket{};
    const reply_value = reply(default_packet.sender_mac, default_packet);
    try std.testing.expectEqual(default_packet.hardware_type, reply_value.hardware_type);
    try std.testing.expectEqual(default_packet.hardware_size, reply_value.hardware_size);
    try std.testing.expectEqual(default_packet.protocol_type, reply_value.protocol_type);
    try std.testing.expectEqual(default_packet.protocol_size, reply_value.protocol_size);
    try std.testing.expectEqual(.reply, reply_value.opcode);
}

test "reply() swaps the request's address fields, sets the sender mac, and sets the reply opcode" {
    const sender_mac: Mac = .{ 0xf8, 0x54, 0xf6, 0x41, 0x3a, 0xe8 };
    const sender_ip: IPv4 = .{ 192, 168, 86, 198 };
    const target_mac: Mac = .{ 0x90, 0xca, 0xfa, 0x60, 0x3c, 0xec };
    const target_ip: IPv4 = .{ 192, 168, 86, 1 };
    const expected = ArpPacket{
        .sender_mac = sender_mac,
        .sender_ip = sender_ip,
        .target_mac = target_mac,
        .target_ip = target_ip,
        .opcode = .reply,
    };
    const request_packet = request(target_ip, target_mac, sender_ip, null);
    try std.testing.expectEqualDeep(expected, reply(sender_mac, request_packet));

    var buffer: [@sizeOf(ArpPacket)]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try ArpPacketView.serialize(request_packet, &writer);
    var request_view = try parse(&buffer);
    try std.testing.expectEqualDeep(expected, reply(sender_mac, request_view.copy()));
}

const HandlerTestNic = struct {
    const LAN_MAC: Mac = .{ 0x02, 0, 0, 0, 0, 1 };
    const WAN_MAC: Mac = .{ 0x02, 0, 0, 0, 0, 2 };

    rx: [256]u8 = undefined,
    tx: [256]u8 = .{0xa5} ** 256,
    tx_capacity: usize = 256,
    tx_requests: usize = 0,
    rx_releases: usize = 0,
    tx_releases: usize = 0,
    tx_iface: ?IFace = null,
    tx_len: ?usize = null,
    forwarded_lengths: [2]?usize = .{ null, null },
    forwarded_count: usize = 0,

    fn api(self: *HandlerTestNic) NicApi {
        return .{
            .ptr = self,
            .vtable = &.{
                .receive = receive,
                .nextTxBuffer = nextTxBuffer,
                .macAddress = macAddress,
                .release = releaseBuffer,
                .transmit = transmit,
            },
        };
    }

    fn receive(_: *anyopaque, _: IFace) ?[]u8 {
        unreachable;
    }

    fn nextTxBuffer(ctx: *anyopaque, iface: IFace) []u8 {
        const self: *HandlerTestNic = @ptrCast(@alignCast(ctx));
        self.tx_requests += 1;
        self.tx_iface = iface;
        return self.tx[0..self.tx_capacity];
    }

    fn macAddress(_: *anyopaque, iface: IFace) Mac {
        return switch (iface) {
            .lan => LAN_MAC,
            .wan => WAN_MAC,
        };
    }

    fn releaseBuffer(ctx: *anyopaque, buffer: []u8) void {
        const self: *HandlerTestNic = @ptrCast(@alignCast(ctx));
        if (self.isRxBuffer(buffer)) {
            self.rx_releases += 1;
        } else if (buffer.ptr == self.tx[0..].ptr) {
            self.tx_releases += 1;
        } else {
            @panic("unexpected test NIC buffer");
        }
    }

    fn isRxBuffer(self: *HandlerTestNic, buffer: []u8) bool {
        const start = @intFromPtr(self.rx[0..].ptr);
        const address = @intFromPtr(buffer.ptr);
        return address >= start and address - start < self.rx.len;
    }

    fn transmit(ctx: *anyopaque, buffer: []u8) void {
        const self: *HandlerTestNic = @ptrCast(@alignCast(ctx));
        if (self.isRxBuffer(buffer)) {
            self.forwarded_lengths[self.forwarded_count] = buffer.len;
            self.forwarded_count += 1;
            return;
        }
        std.debug.assert(buffer.ptr == self.tx[0..].ptr);
        std.debug.assert(self.tx_len == null);
        self.tx_len = buffer.len;
    }
};

fn testArpFrame(
    nic: *HandlerTestNic,
    dst_mac: Mac,
    tags: []u8,
    arp: ArpPacket,
) ![]u8 {
    var writer: std.Io.Writer = .fixed(&nic.rx);
    try EthernetFrameView.serialize(.{
        .dst_mac = dst_mac,
        .src_mac = arp.sender_mac,
        .vlan_tags = tags,
        .ethertype = .arp,
        .payload = &.{},
    }, &writer);
    try ArpPacketView.serialize(arp, &writer);
    return nic.rx[0..writer.end];
}

fn testHandle(
    frame: []u8,
    ethernet_view: EthernetFrameView,
    device: NicApi,
    iface: IFace,
) !void {
    Router.State.dhcp_table = try Router.Tables.DhcpTable.DhcpTable.init(std.testing.allocator, std.testing.io, .empty);
    defer Router.State.dhcp_table.deinit(std.testing.allocator);
    var parent_view = ethernet_view;
    var views: ViewStack = .{};
    views.setView(.ethernet, &parent_view);
    try handle(.{ .nic = frame }, device, iface, &views);
}

test "handle() replies to LAN requests and probes with the incoming VLAN tags" {
    arp_waiters_table.* = try ArpWaitersTable.init(std.testing.allocator, std.testing.io, 8, .fromSeconds(2));
    defer arp_waiters_table.deinit(std.testing.allocator);
    const my_ip: IPv4 = .{ 192, 168, 86, 1 };
    const peer_ip: IPv4 = .{ 192, 168, 86, 42 };
    const peer_mac: Mac = .{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };

    for ([_]struct { sender_ip: IPv4, tag_count: usize }{
        .{ .sender_ip = peer_ip, .tag_count = 0 },
        .{ .sender_ip = .{ 0, 0, 0, 0 }, .tag_count = 5 },
    }) |case| {
        lan_ip.* = my_ip;
        lan_subnet_mask.* = .{ 255, 255, 255, 0 };
        lan_subnet_mask.* = .{ 255, 255, 255, 0 };
        lan_arp_table.* = try ArpTableModule.ArpTable.init(
            std.testing.allocator,
            std.testing.io,
            8,
            .fromSeconds(60),
        );
        defer lan_arp_table.*.deinit(std.testing.allocator);

        var nic: HandlerTestNic = .{};
        var tag_storage: [20]u8 = undefined;
        for (0..case.tag_count) |i| {
            tag_storage[i * 4 + 0] = 0x81;
            tag_storage[i * 4 + 1] = 0x00;
            tag_storage[i * 4 + 2] = 0x00;
            tag_storage[i * 4 + 3] = @intCast(i + 1);
        }
        const tags = tag_storage[0 .. case.tag_count * 4];
        const frame = try testArpFrame(
            &nic,
            .{0xff} ** 6,
            tags,
            request(case.sender_ip, peer_mac, my_ip, null),
        );
        const ethernet_view = try Ethernet.parse(frame);
        try testHandle(frame, ethernet_view, nic.api(), .lan);

        const arp_start = 14 + tags.len;
        const arp_end = arp_start + 28;
        try std.testing.expectEqual(@as(usize, 1), nic.rx_releases);
        try std.testing.expectEqual(@as(usize, 0), nic.tx_releases);
        try std.testing.expectEqual(IFace.lan, nic.tx_iface.?);
        try std.testing.expectEqual(arp_end, nic.tx_len.?);
        try std.testing.expectEqualSlices(u8, &peer_mac, nic.tx[0..6]);
        try std.testing.expectEqualSlices(u8, &HandlerTestNic.LAN_MAC, nic.tx[6..12]);
        try std.testing.expectEqualSlices(u8, tags, nic.tx[12 .. 12 + tags.len]);
        try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x06 }, nic.tx[12 + tags.len .. arp_start]);
        try std.testing.expectEqualSlices(u8, &.{ 0, 1, 8, 0, 6, 4, 0, 2 }, nic.tx[arp_start .. arp_start + 8]);
        try std.testing.expectEqualSlices(u8, &HandlerTestNic.LAN_MAC, nic.tx[arp_start + 8 .. arp_start + 14]);
        try std.testing.expectEqualSlices(u8, &my_ip, nic.tx[arp_start + 14 .. arp_start + 18]);
        try std.testing.expectEqualSlices(u8, &peer_mac, nic.tx[arp_start + 18 .. arp_start + 24]);
        try std.testing.expectEqualSlices(u8, &case.sender_ip, nic.tx[arp_start + 24 .. arp_end]);
        if (std.meta.eql(case.sender_ip, IPv4{ 0, 0, 0, 0 })) {
            try std.testing.expectEqual(null, lan_arp_table.*.lookup(case.sender_ip));
        } else {
            try std.testing.expectEqual(peer_mac, lan_arp_table.*.lookup(case.sender_ip).?);
        }
    }
}

test "handle() learns WAN replies addressed to this interface and drops ARP without a lease" {
    const wan_ip: IPv4 = .{ 136, 48, 33, 52 };
    const gateway_ip: IPv4 = .{ 136, 48, 32, 1 };
    const gateway_mac: Mac = .{ 0x02, 0x21, 0x22, 0x23, 0x24, 0x25 };
    const now = std.Io.Timestamp.now(std.testing.io, .boot);

    wan_lease.* = .{
        .ip = wan_ip,
        .subnet_mask = .{ 255, 255, 240, 0 },
        .router = gateway_ip,
        .server_id = gateway_ip,
        .renewal_deadline = now,
        .rebinding_deadline = now,
        .expiration_deadline = now,
    };
    defer wan_lease.* = null;
    wan_arp_table.* = try ArpTableModule.ArpTable.init(
        std.testing.allocator,
        std.testing.io,
        8,
        .fromSeconds(60),
    );
    defer wan_arp_table.*.deinit(std.testing.allocator);
    arp_waiters_table.* = try ArpWaitersTable.init(std.testing.allocator, std.testing.io, 8, .fromSeconds(2));
    defer arp_waiters_table.*.deinit(std.testing.allocator);

    var nic: HandlerTestNic = .{};
    const frame = try testArpFrame(&nic, HandlerTestNic.WAN_MAC, &.{}, .{
        .opcode = .reply,
        .sender_mac = gateway_mac,
        .sender_ip = gateway_ip,
        .target_mac = HandlerTestNic.WAN_MAC,
        .target_ip = wan_ip,
    });
    const ethernet_view = try Ethernet.parse(frame);
    try testHandle(frame, ethernet_view, nic.api(), .wan);
    try std.testing.expectEqual(gateway_mac, wan_arp_table.*.lookup(gateway_ip).?);
    try std.testing.expectEqual(@as(usize, 1), nic.rx_releases);
    try std.testing.expectEqual(null, nic.tx_len);

    wan_lease.* = null;
    var unconfigured: HandlerTestNic = .{};
    const unconfigured_frame = try testArpFrame(
        &unconfigured,
        .{0xff} ** 6,
        &.{},
        request(gateway_ip, gateway_mac, wan_ip, null),
    );
    const unconfigured_view = try Ethernet.parse(unconfigured_frame);
    try testHandle(unconfigured_frame, unconfigured_view, unconfigured.api(), .wan);
    try std.testing.expectEqual(@as(usize, 1), unconfigured.rx_releases);
    try std.testing.expectEqual(null, unconfigured.tx_len);
}

test "handle() releases unrelated requests and transmit buffers on serialization failure" {
    const my_ip: IPv4 = .{ 192, 168, 86, 1 };
    const peer_ip: IPv4 = .{ 192, 168, 86, 42 };
    const peer_mac: Mac = .{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    lan_ip.* = my_ip;
    lan_subnet_mask.* = .{ 255, 255, 255, 0 };
    lan_arp_table.* = try ArpTableModule.ArpTable.init(
        std.testing.allocator,
        std.testing.io,
        8,
        .fromSeconds(60),
    );
    defer lan_arp_table.*.deinit(std.testing.allocator);

    var unrelated: HandlerTestNic = .{};
    const unrelated_frame = try testArpFrame(
        &unrelated,
        .{0xff} ** 6,
        &.{},
        request(peer_ip, peer_mac, .{ 192, 168, 86, 99 }, null),
    );
    const unrelated_view = try Ethernet.parse(unrelated_frame);
    try testHandle(unrelated_frame, unrelated_view, unrelated.api(), .lan);
    try std.testing.expectEqual(@as(usize, 1), unrelated.rx_releases);
    try std.testing.expectEqual(null, unrelated.tx_len);
    try std.testing.expectEqual(null, lan_arp_table.*.lookup(peer_ip));

    var failing: HandlerTestNic = .{ .tx_capacity = 8 };
    const frame = try testArpFrame(
        &failing,
        .{0xff} ** 6,
        &.{},
        request(peer_ip, peer_mac, my_ip, null),
    );
    const ethernet_view = try Ethernet.parse(frame);
    try std.testing.expectError(
        error.WriteFailed,
        testHandle(frame, ethernet_view, failing.api(), .lan),
    );
    try std.testing.expectEqual(@as(usize, 1), failing.tx_releases);
    try std.testing.expectEqual(@as(usize, 0), failing.rx_releases);
    try std.testing.expectEqual(null, failing.tx_len);
    failing.api().release(frame); // The caller releases RX when handle returns an error.
    try std.testing.expectEqual(@as(usize, 1), failing.rx_releases);
}

test "ARP reply forwards all queued frames for its neighbor" {
    const peer_ip: IPv4 = .{ 192, 168, 86, 42 };
    const peer_mac: Mac = .{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const key: ArpWaitersTable.Key = .{ .iface = .lan, .ip = peer_ip };
    lan_ip.* = .{ 192, 168, 86, 1 };
    lan_subnet_mask.* = .{ 255, 255, 255, 0 };
    lan_arp_table.* = try ArpTableModule.ArpTable.init(std.testing.allocator, std.testing.io, 8, .fromSeconds(60));
    defer lan_arp_table.deinit(std.testing.allocator);
    arp_waiters_table.* = try ArpWaitersTable.init(std.testing.allocator, std.testing.io, 8, .fromSeconds(30));
    defer arp_waiters_table.deinit(std.testing.allocator);

    var nic: HandlerTestNic = .{};
    const device = nic.api();
    const first = nic.rx[64..124];
    const second = nic.rx[128..200];
    @memset(first, 0xa1);
    @memset(second, 0xb2);
    defer arp_waiters_table.expireAll(device);
    try queueForArpResolution(first, device, key);
    try queueForArpResolution(second, device, key);
    try std.testing.expectEqual(@as(usize, 1), nic.tx_requests);
    try std.testing.expectEqual(@as(usize, 0), nic.tx_releases);
    try std.testing.expectEqual(IFace.lan, nic.tx_iface.?);
    const request_frame = try Ethernet.parse(nic.tx[0..nic.tx_len.?]);
    const request_packet = try parse(request_frame.get(.payload));
    try std.testing.expectEqual(OpCode.request, request_packet.get(.opcode));
    try std.testing.expectEqual(peer_ip, request_packet.get(.target_ip));
    try std.testing.expectEqual(@as(usize, 0), nic.forwarded_count);

    const frame = try testArpFrame(&nic, HandlerTestNic.LAN_MAC, &.{}, .{
        .opcode = .reply,
        .sender_mac = peer_mac,
        .sender_ip = peer_ip,
        .target_mac = HandlerTestNic.LAN_MAC,
        .target_ip = lan_ip.*,
    });
    try testHandle(frame, try Ethernet.parse(frame), device, .lan);
    try std.testing.expectEqual(peer_mac, lan_arp_table.lookup(peer_ip).?);
    try std.testing.expectEqual(@as(usize, 2), nic.forwarded_count);
    try std.testing.expectEqual([2]?usize{ first.len, second.len }, nic.forwarded_lengths);
    try std.testing.expectEqual(peer_mac, first[0..6].*);
    try std.testing.expectEqual(peer_mac, second[0..6].*);
    try std.testing.expectEqualSlices(u8, &(.{0xa1} ** 54), first[6..]);
    try std.testing.expectEqualSlices(u8, &(.{0xb2} ** 66), second[6..]);
}

test "ARP pending frames are released on expiry and stay with the caller on request failure" {
    lan_arp_table.* = try ArpTableModule.ArpTable.init(std.testing.allocator, std.testing.io, 1, .fromSeconds(60));
    defer lan_arp_table.deinit(std.testing.allocator);
    lan_ip.* = .{ 192, 168, 86, 1 };
    lan_subnet_mask.* = .{ 255, 255, 255, 0 };
    const key: ArpWaitersTable.Key = .{ .iface = .lan, .ip = .{ 192, 168, 86, 42 } };

    for ([_]usize{ 256, 8 }) |tx_capacity| {
        var nic: HandlerTestNic = .{ .tx_capacity = tx_capacity };
        arp_waiters_table.* = try ArpWaitersTable.init(std.testing.allocator, std.testing.io, 1, .zero);
        defer arp_waiters_table.deinit(std.testing.allocator);
        const buffer = nic.rx[0..60];
        if (tx_capacity == 8) {
            try std.testing.expectError(error.WriteFailed, queueForArpResolution(buffer, nic.api(), key));
        } else {
            try queueForArpResolution(buffer, nic.api(), key);
        }
        arp_waiters_table.expire(nic.api());
        try std.testing.expectEqual(@as(usize, if (tx_capacity == 8) 0 else 1), nic.rx_releases);
        try std.testing.expectEqual(@as(usize, 0), nic.forwarded_count);
        try std.testing.expectEqual(@as(usize, if (tx_capacity == 8) 1 else 0), nic.tx_releases);
    }
}

test "ARP queue rechecks a binding learned after the forwarding cache miss" {
    const ip: IPv4 = .{ 192, 168, 86, 42 };
    const mac: Mac = .{ 2, 0, 0, 0, 0, 42 };
    lan_ip.* = .{ 192, 168, 86, 1 };
    lan_arp_table.* = try ArpTableModule.ArpTable.init(std.testing.allocator, std.testing.io, 1, .fromSeconds(60));
    defer lan_arp_table.deinit(std.testing.allocator);
    arp_waiters_table.* = try ArpWaitersTable.init(std.testing.allocator, std.testing.io, 1, .fromSeconds(2));
    defer arp_waiters_table.deinit(std.testing.allocator);

    var nic: HandlerTestNic = .{};
    try std.testing.expectEqual(null, lan_arp_table.lookup(ip));
    lan_arp_table.cache(ip, mac);
    const packet = nic.rx[0..60];
    try queueForArpResolution(packet, nic.api(), .{ .iface = .lan, .ip = ip });
    try std.testing.expectEqual(1, nic.forwarded_count);
    try std.testing.expectEqual(mac, packet[0..6].*);
    try std.testing.expectEqual(0, arp_waiters_table.table.count());
}

test "ARP timer retries the original queue twice and stops after resolution or expiry" {
    const Harness = Router.TestFixtures.Synthetic;
    const Clock = struct {
        var timestamp: std.Io.Timestamp = .zero;

        fn now(_: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
            return timestamp;
        }
    };
    const alloc = std.testing.allocator;
    const testing_io = std.testing.io;
    var vtable = testing_io.vtable.*;
    vtable.now = Clock.now;
    const io: std.Io = .{ .vtable = &vtable, .userdata = testing_io.userdata };

    Clock.timestamp = .fromNanoseconds(50 * std.time.ns_per_s);
    var h = try Harness.Harness.init(alloc, io, .{});
    defer h.deinit();
    const table = arp_waiters_table;
    const device = h.nic.api();
    var timers: TimerQueue = .{ .io = io };
    startTimers(&timers, device);
    defer {
        timers.stop();
        stopTimers();
    }

    const key: ArpWaitersTable.Key = .{ .iface = .lan, .ip = .{ 192, 168, 86, 42 } };
    try queueForArpResolution(device.nextTxBuffer(.lan), device, key);
    try std.testing.expectEqual(1, h.txCount());
    const generation = table.table.get(key).?.generation;

    for ([_]i64{ 332, 333, 666, 999, 1000 }, [_]usize{ 1, 2, 3, 3, 3 }) |ms, count| {
        Clock.timestamp = .fromNanoseconds(50 * std.time.ns_per_s + @as(i96, ms) * std.time.ns_per_ms);
        ScheduledWork.run(&scheduled_work.?);
        try std.testing.expectEqual(count, h.txCount());
        if (ms < 1000) {
            const entry = table.table.get(key).?;
            try std.testing.expectEqual(generation, entry.generation);
            try std.testing.expectEqual(1, entry.len);
        }
    }
    try std.testing.expectEqual(null, table.take(key));

    try queueForArpResolution(device.nextTxBuffer(.lan), device, key);
    const resolved = table.take(key).?;
    try std.testing.expect(resolved.generation != generation);
    device.release(resolved.buffers[0]);
    table.release(resolved);
    Clock.timestamp = Clock.timestamp.addDuration(.fromSeconds(1));
    ScheduledWork.run(&scheduled_work.?);
    try std.testing.expectEqual(4, h.txCount());
}
