const std = @import("std");
const Router = @import("router");

const Cli = Router.Debug.Cli;
const CsvParser = IPv4Fixtures.CsvParser;
const Ethernet = Router.Protocols.Ethernet;
const Format = Router.Meta.Format;
const ICMPv4 = Router.Protocols.ICMPv4;
const IFace = Router.Nic.Api.IFace;
const IPv4Fixtures = Router.TestFixtures.IPv4;
const IPv4FragmentTable = Router.Tables.IPv4FragmentTable.IPv4FragmentTable;
const NatTable = Router.Tables.NatTable.NatTable;
const NicApi = Router.Nic.Api.Api;
const PacketBuffer = Router.PacketBuffer;
const PcapParser = Router.TestFixtures.PcapParser;
const PortAllocator = Router.Tables.NatTable.PortAllocator;
const Tcp = Router.Protocols.Tcp;
const Udp = Router.Protocols.Udp;
const View = Router.Meta.View.View;
const ViewStack = Router.Protocols.ViewStack;
const WanIngress = Router.Debug.WanIngress;

const queueForArpResolution = Router.Protocols.Arp.queueForArpResolution;
const sendTtlExceeded = Router.Protocols.ICMPv4Messages.TimeExceeded.sendTtlExceeded;

const lan_arp_table = &Router.State.lan_arp_table;
const lan_fragment_table = &Router.State.lan_fragment_table;
const lan_ip = &Router.State.lan_ip;
const lan_subnet_mask = &Router.State.lan_subnet_mask;
const nat_table = &Router.State.nat_table;
const wan_arp_table = &Router.State.wan_arp_table;
const wan_fragment_table = &Router.State.wan_fragment_table;
const wan_lease = &Router.State.wan_lease;

pub const IPv4 = [4]u8;

pub const Protocol = enum(u8) {
    icmp = 1, // internet control message protocol
    igmp = 2, // internet group management protocol
    tcp = 6, // transmission control protocol
    udp = 17, // user datagram protocol
    encap = 41, // IPv6 encapsulation
    ospf = 89, // open shortest path first
    sctp = 132, // stream control transmission protocol
    _,
};

pub const IPv4Packet = struct {
    version: u4,
    ihl: u4, // internet header length
    dscp: u6, // differentiated services code point
    ecn: u2, // explicit congestion notification
    total_length: u16,
    identification: u16,
    reserved: u1,
    dont_fragment: bool,
    more_fragments: bool,
    fragment_offset: u13,
    ttl: u8,
    protocol: Protocol,
    header_checksum: u16,
    src: IPv4,
    dst: IPv4,
    options: []u8,
    payload: []u8,
};

pub const IPv4PacketView = View(IPv4Packet);

pub fn validate(view: IPv4PacketView) !void {
    try view.validate(.version, .{ .eq = 4 });
    try view.validate(.ihl, .{ .gte = 5 });
    try view.validate(.reserved, .{ .eq = 0 });

    const ihl: usize = view.get(.ihl);
    try view.validate(.total_length, .{ .gte = @intCast(ihl * 4) });

    const more_fragments = view.get(.more_fragments);
    const offset = @as(usize, view.get(.fragment_offset)) * 8;
    const payload_bytes = view.get(.total_length) - (ihl * 4);
    if (more_fragments or offset != 0) {
        if (view.get(.dont_fragment) or payload_bytes == 0) return error.InvalidField;
        if (offset + payload_bytes > std.math.maxInt(u16) - 20) return error.InvalidField;
    }
    if (more_fragments and payload_bytes % 8 != 0) return error.InvalidField;

    var checksum = view.checksum();
    checksum.addFields(.version, .options);
    try checksum.validate();
}

pub fn parse(buffer: []const u8) !IPv4PacketView {
    return parsePacket(buffer, false);
}

pub fn parseQuoted(buffer: []const u8) !IPv4PacketView {
    return parsePacket(buffer, true);
}

fn parsePacket(buffer: []const u8, comptime quoted: bool) !IPv4PacketView {
    var view: IPv4PacketView = undefined;
    var reader: std.Io.Reader = .fixed(buffer);

    try view.takeFields(.version, .dst, &reader);

    try view.validate(.ihl, .{ .gte = 5 });
    const header_bytes = @as(usize, view.get(.ihl)) * 4;
    const options_bytes = header_bytes - 20;
    try view.takeBytes(.options, options_bytes, &reader);

    // validate before taking the payload to verify the header checksum
    try validate(view);

    const declared_payload_bytes = view.get(.total_length) - header_bytes;
    const payload_bytes = if (quoted)
        @min(declared_payload_bytes, reader.bufferedLen())
    else
        declared_payload_bytes;
    try view.takeBytes(.payload, payload_bytes, &reader);

    return view;
}

pub const Ingress = union(enum) {
    nic: IFace,
    resolver,

    pub fn iface(self: Ingress) IFace {
        return switch (self) {
            .nic => |port| port,
            .resolver => .lan,
        };
    }
};

pub fn handle(
    buffer: PacketBuffer,
    device: NicApi,
    ingress: Ingress,
    views: *ViewStack,
) !void {
    const iface = ingress.iface();
    const packet = views.getView(.ethernet).get(.payload);
    var view = try parse(packet);
    Cli.enter(.ipv4, view);
    views.setView(.ipv4, &view);

    const protocol = view.get(.protocol);
    const offset = view.get(.fragment_offset);

    if (iface == .lan and Router.Protocols.Dns.resolver != null and ingress != .resolver and
        view.fieldCmp(.src, .{ .eq = lan_ip.* })) return buffer.release(device);

    if (ingress == .resolver) {
        if (!view.fieldCmp(.src, .{ .eq = lan_ip.* })) return buffer.release(device);
        if (classifyDestination(view.get(.dst)) == .lan)
            return forward(buffer, device, .lan, view.get(.dst), views);

        const resolvers = Router.Protocols.Dns.resolvers;
        if (!view.fieldCmp(.dst, .{ .eq = resolvers[0] }) and
            !view.fieldCmp(.dst, .{ .eq = resolvers[1] })) return buffer.release(device);
    }

    // Let the resolver kernel reassemble tails. Only a port-53 head is delivered.
    if (iface == .lan and offset != 0 and view.fieldCmp(.dst, .{ .eq = lan_ip.* }) and
        (protocol == .udp or protocol == .tcp))
    {
        if (Router.Protocols.Dns.resolver) |link| {
            if (validLanSource(views) and views.getView(.ethernet).get(.vlan_tags).len == 0)
                link.send(buffer.bytes());
            return buffer.release(device);
        }
    }

    const table = if (iface == .lan) lan_fragment_table else wan_fragment_table;
    const key = IPv4FragmentTable.Key.from(view);
    const local_icmp = protocol == .icmp and switch (iface) {
        .lan => view.fieldCmp(.dst, .{ .eq = lan_ip.* }),
        .wan => if (Router.State.wanLease()) |lease| view.fieldCmp(.dst, .{ .eq = lease.ip }) else false,
    };

    if (local_icmp and (offset != 0 or view.get(.more_fragments))) {
        const reassemble = if (offset == 0) switch (@as(ICMPv4.MessageType, @enumFromInt(view.get(.payload)[0]))) {
            .echo_request, .destination_unreachable, .time_exceeded => true,
            else => false,
        } else iface == .lan or table.get(key) == null;

        if (reassemble) {
            // An early WAN tail may also belong to NAT. Once the head identifies a
            // message for reassembly, release the NIC buffers held for that possibility.
            if (iface == .wan and offset == 0) table.removeEntry(key, device);

            const reassembly = &Router.State.reassembly_tables[@intFromEnum(iface)];
            switch (try reassembly.append(buffer.bytes(), views.getView(.ethernet).*, view)) {
                .complete => |frame| {
                    var ethernet = try Ethernet.parse(frame);
                    var header = try parse(ethernet.get(.payload));

                    var assembled: ViewStack = .{};
                    assembled.setView(.ethernet, &ethernet);
                    assembled.setView(.ipv4, &header);

                    try ICMPv4.handle(.{ .reassembly = frame }, device, ingress, &assembled);
                    return buffer.release(device);
                },
                .assembling => |pending| if (iface == .lan or pending.has_first) return buffer.release(device),
            }
        }
    }

    if (offset != 0) {
        if (view.get(.ttl) <= 1) return buffer.release(device);

        const lease = Router.State.wanLease() orelse return buffer.release(device);
        const should_forward = switch (iface) {
            .lan => classifyDestination(view.get(.dst)) == .wan or
                ((protocol == .udp or protocol == .tcp) and view.fieldCmp(.dst, .{ .eq = lan_ip.* }) and
                    validLanSource(views)),
            .wan => view.fieldCmp(.dst, .{ .eq = lease.ip }) and
                classifyDestination(view.get(.src)) == .wan,
        };
        if (!should_forward) {
            if (iface == .wan) WanIngress.record(
                if (!view.fieldCmp(.dst, .{ .eq = lease.ip })) .foreign_destination else .invalid_source,
                view,
            );
            return buffer.release(device);
        }

        // The pending-fragment queue owns each NIC buffer until the head arrives.
        if (buffer != .nic) return error.InvalidField;
        const pending = table.append(key, buffer.nic, device) catch |err| {
            if (local_icmp and err == error.FragmentBatchFull) return buffer.release(device);
            return err;
        };
        switch (pending) {
            .queued => return,
            .resolved => |translation| return forwardFragment(
                buffer,
                device,
                iface,
                views,
                translation,
            ),
        }
    }

    switch (protocol) {
        .icmp => try ICMPv4.handle(buffer, device, ingress, views),
        .tcp => try Tcp.handle(buffer, device, ingress, views),
        .udp => try Udp.handle(buffer, device, ingress, views),
        else => {
            if (iface == .wan) WanIngress.record(.unsupported_protocol, view);
            Router.Debug.Unhandled.report(
                iface,
                "IPv4: packet with protocol: {f} unhandled",
                .{Format.enumLabel(protocol)},
            );
            buffer.release(device);
        },
    }
}

// When an ARP binding exists, only that MAC may send for the LAN address.
pub fn validLanSource(views: *ViewStack) bool {
    const ip = views.getView(.ipv4).get(.src);
    if (classifyDestination(ip) != .lan) return false;
    const mac = lan_arp_table.lookup(ip) orelse return true;
    return std.meta.eql(mac, views.getView(.ethernet).get(.src_mac));
}

pub fn forwardNat(
    buffer: PacketBuffer,
    device: NicApi,
    ingress: Ingress,
    views: *ViewStack,
    transport_view: anytype,
    comptime fields: struct {
        lan: @TypeOf(transport_view.*).Field,
        wan: @TypeOf(transport_view.*).Field,
        service_peer: ?NatTable.Peer = null,
    },
    port_allocator: *PortAllocator,
    timeout: std.Io.Duration,
) !void {
    const iface = ingress.iface();
    const ip_view = views.getView(.ipv4);
    const first_fragment = ip_view.get(.more_fragments);

    const lease = Router.State.wanLease() orelse return buffer.release(device);

    switch (iface) {
        .lan => {
            const destination = if (fields.service_peer) |peer| peer.ip else ip_view.get(.dst);
            if (classifyDestination(destination) != .wan)
                return buffer.release(device);

            if (ingress != .resolver and !validLanSource(views)) return buffer.release(device);

            if (ip_view.get(.ttl) <= 1) {
                return sendTtlExceeded(buffer, device, iface, views);
            }

            const key: NatTable.Key = .{
                .protocol = ip_view.get(.protocol),
                .ip = ip_view.get(.src),
                .port = transport_view.get(fields.lan),
                .service_peer = fields.service_peer,
            };

            const mapping = try nat_table.mapOutbound(port_allocator, key, lease.ip, timeout, .{
                .ip = destination,
                .port = transport_view.get(fields.wan),
            });

            transport_view.setUpdateChecksum(fields.lan, mapping.outside.port, views);

            if (first_fragment) {
                return forwardFirstFragment(
                    buffer,
                    device,
                    .wan,
                    lease.router,
                    views,
                    key,
                    mapping.generation,
                    mapping.outside.ip,
                    fields.service_peer,
                );
            }

            rewriteServiceAddress(views, .wan, fields.service_peer);
            ip_view.setUpdateChecksum(.src, mapping.outside.ip, views);
            return forward(buffer, device, .wan, lease.router, views);
        },
        .wan => {
            if (!ip_view.fieldCmp(.dst, .{ .eq = lease.ip })) {
                WanIngress.record(.foreign_destination, ip_view.*);
                return buffer.release(device);
            }

            // A source on the LAN, on the router itself, or in non-routable
            // space cannot legitimately arrive from the WAN (RFC 2827/BCP 38).
            if (classifyDestination(ip_view.get(.src)) != .wan) {
                WanIngress.record(.invalid_source, ip_view.*);
                return buffer.release(device);
            }

            const key: NatTable.Key = .{
                .protocol = ip_view.get(.protocol),
                .ip = ip_view.get(.dst),
                .port = transport_view.get(fields.wan),
            };

            const inside, const mapping = nat_table.inboundEntry(key) orelse {
                WanIngress.record(.no_mapping, ip_view.*);
                return buffer.release(device);
            };

            const source_peer: NatTable.Peer = .{
                .ip = ip_view.get(.src),
                .port = if (inside.protocol == .icmp) inside.port else transport_view.get(fields.lan),
            };
            if (!inside.permitsReply(mapping, source_peer)) {
                WanIngress.record(.peer_filtered, ip_view.*);
                return buffer.release(device);
            }

            if (ip_view.get(.ttl) <= 1) {
                return sendTtlExceeded(buffer, device, iface, views);
            }

            transport_view.setUpdateChecksum(fields.wan, inside.port, views);

            if (first_fragment) {
                return forwardFirstFragment(
                    buffer,
                    device,
                    .lan,
                    inside.ip,
                    views,
                    key,
                    mapping.generation,
                    inside.ip,
                    inside.service_peer,
                );
            }

            rewriteServiceAddress(views, .lan, inside.service_peer);
            ip_view.setUpdateChecksum(.dst, inside.ip, views);
            return forward(buffer, device, .lan, inside.ip, views);
        },
    }
}

fn rewriteServiceAddress(views: *ViewStack, egress: IFace, service_peer: ?NatTable.Peer) void {
    const peer = service_peer orelse return;
    const ip = views.getView(.ipv4);
    switch (egress) {
        .wan => ip.setUpdateChecksum(.dst, peer.ip, views),
        .lan => ip.setUpdateChecksum(.src, lan_ip.*, views),
    }
}

fn forwardFirstFragment(
    buffer: PacketBuffer,
    device: NicApi,
    egress: IFace,
    next_hop: IPv4,
    views: *ViewStack,
    nat_key: NatTable.Key,
    generation: u64,
    translated_ip: IPv4,
    service_peer: ?NatTable.Peer,
) !void {
    const ip_view = views.getView(.ipv4);
    const ingress: IFace = if (egress == .wan) .lan else .wan;
    const table = switch (ingress) {
        .lan => lan_fragment_table,
        .wan => wan_fragment_table,
    };
    const key = IPv4FragmentTable.Key.from(ip_view.*);

    const payload_len = ip_view.get(.payload).len;
    const translation = if (table.get(key)) |existing| blk: {
        if (existing.nat_generation != generation or existing.first_payload_len != payload_len)
            return buffer.release(device);

        break :blk existing;
    } else IPv4FragmentTable.Translation{
        .nat_key = nat_key,
        .nat_generation = generation,
        .identification = try table.allocateIdentification(),
        .first_payload_len = payload_len,
    };

    const batch = try table.resolve(key, translation, device);
    errdefer for (batch.buffers[0..batch.len]) |queued_buffer| device.release(queued_buffer);

    rewriteServiceAddress(views, egress, service_peer);
    ip_view.setUpdateChecksum(.identification, translation.identification, views);
    switch (egress) {
        .wan => ip_view.setUpdateChecksum(.src, translated_ip, views),
        .lan => ip_view.setUpdateChecksum(.dst, translated_ip, views),
    }
    try forward(buffer, device, egress, next_hop, views);

    for (batch.buffers[0..batch.len]) |queued_buffer| {
        var ethernet_view = Ethernet.parse(queued_buffer) catch {
            device.release(queued_buffer);
            continue;
        };
        var queued_ip = parse(ethernet_view.get(.payload)) catch {
            device.release(queued_buffer);
            continue;
        };

        var queued_views: ViewStack = .{};
        queued_views.setView(.ethernet, &ethernet_view);
        queued_views.setView(.ipv4, &queued_ip);

        forwardFragment(.{ .nic = queued_buffer }, device, ingress, &queued_views, translation) catch {
            device.release(queued_buffer);
        };
    }
}

pub fn forwardFragment(
    buffer: PacketBuffer,
    device: NicApi,
    iface: IFace,
    views: *ViewStack,
    translation: IPv4FragmentTable.Translation,
) !void {
    const ip_view = views.getView(.ipv4);
    const offset = @as(usize, ip_view.get(.fragment_offset)) * 8;

    if (offset < translation.first_payload_len) return buffer.release(device);

    const lease = Router.State.wanLease() orelse return buffer.release(device);

    const ip, const generation, const service_peer = switch (iface) {
        .lan => blk: {
            const entry = nat_table.outboundEntry(translation.nat_key, lease.ip) orelse
                return buffer.release(device);

            break :blk .{ entry.outside.ip, entry.generation, translation.nat_key.service_peer };
        },
        .wan => blk: {
            if (!ip_view.fieldCmp(.dst, .{ .eq = lease.ip }))
                return buffer.release(device);

            const inside, const entry = nat_table.inboundEntry(translation.nat_key) orelse
                return buffer.release(device);

            if (!entry.acceptsPeerIp(ip_view.get(.src)))
                return buffer.release(device);

            break :blk .{ inside.ip, entry.generation, inside.service_peer };
        },
    };

    if (generation != translation.nat_generation) return buffer.release(device);

    ip_view.setUpdateChecksum(.identification, translation.identification, views);
    switch (iface) {
        .lan => {
            rewriteServiceAddress(views, .wan, service_peer);
            ip_view.setUpdateChecksum(.src, ip, views);
            return forward(buffer, device, .wan, lease.router, views);
        },
        .wan => {
            rewriteServiceAddress(views, .lan, service_peer);
            ip_view.setUpdateChecksum(.dst, ip, views);
            return forward(buffer, device, .lan, ip, views);
        },
    }
}

pub fn forward(
    buffer: PacketBuffer,
    device: NicApi,
    egress: IFace,
    next_hop: IPv4,
    views: *ViewStack,
) !void {
    const ethernet_view = views.getView(.ethernet);

    if (ethernet_view.get(.vlan_tags).len != 0)
        return buffer.release(device);

    const ip_view = views.getView(.ipv4);
    if (egress == .lan and std.meta.eql(next_hop, lan_ip.*)) {
        if (Router.Protocols.Dns.resolver) |link| {
            link.send(buffer.bytes());
            return buffer.release(device);
        }
    }
    ip_view.setUpdateChecksum(.ttl, ip_view.get(.ttl) - 1, views);

    const arp_table = switch (egress) {
        .lan => lan_arp_table,
        .wan => wan_arp_table,
    };
    ethernet_view.set(.src_mac, device.macAddress(egress));

    const bytes = buffer.bytes();
    const l2_header_len = bytes.len - ethernet_view.get(.payload).len;
    const frame_len = @min(bytes.len, l2_header_len + ip_view.get(.total_length));

    const mac = arp_table.lookup(next_hop);
    if (mac) |dst| ethernet_view.set(.dst_mac, dst);

    switch (buffer) {
        .nic => |frame| {
            if (mac == null)
                return queueForArpResolution(frame[0..frame_len], device, .{ .iface = egress, .ip = next_hop });
            device.transmit(frame[0..frame_len]);
        },
        .reassembly => |frame| {
            const unresolved = if (mac == null) next_hop else null;
            try transmitDatagram(frame[0..frame_len], device, egress, ip_view, unresolved);
        },
    }
}

// Copy into NIC-owned frames before transmitting or queueing for ARP.
pub fn transmitDatagram(
    frame: []const u8,
    device: NicApi,
    iface: IFace,
    ip_view: *IPv4PacketView,
    unresolved: ?IPv4,
) !void {
    const payload = ip_view.get(.payload);
    const prefix = frame[0 .. frame.len - payload.len];

    const header_len = @as(usize, ip_view.get(.ihl)) * 4;
    const max_chunk = (Ethernet.PAYLOAD_LEN_MAX - header_len) & ~@as(usize, 7);
    const split = ip_view.get(.total_length) > Ethernet.PAYLOAD_LEN_MAX and !ip_view.get(.dont_fragment);

    const options = ip_view.get(.options);
    var scratch: [40]u8 = undefined;
    const copied_options = scratch[0..options.len];
    if (split) {
        @memcpy(copied_options, options);
        try keepCopiedOptions(copied_options);
    }

    var offset: usize = 0;
    while (offset < payload.len) {
        const len = if (split) @min(max_chunk, payload.len - offset) else payload.len;
        if (split) {
            if (offset == max_chunk) @memcpy(options, copied_options);
            ip_view.set(.total_length, @intCast(header_len + len));
            ip_view.set(.more_fragments, offset + len < payload.len);
            ip_view.set(.fragment_offset, @intCast(offset / 8));

            ip_view.set(.header_checksum, 0);
            var checksum = ip_view.checksum();
            checksum.addFields(.version, .options);
            ip_view.set(.header_checksum, checksum.finish());
        }

        const tx_buffer = device.nextTxBuffer(iface);
        errdefer device.release(tx_buffer);

        var writer: std.Io.Writer = .fixed(tx_buffer);
        try writer.writeAll(prefix);
        try writer.writeAll(payload[offset..][0..len]);

        const packet = tx_buffer[0..writer.end];
        if (unresolved) |ip| {
            try queueForArpResolution(packet, device, .{ .iface = iface, .ip = ip });
        } else {
            device.transmit(packet);
        }

        offset += len;
    }
}

// Preserve option alignment while removing first-fragment-only options.
fn keepCopiedOptions(options: []u8) !void {
    var i: usize = 0;
    while (i < options.len) {
        const kind = options[i];
        if (kind == 0) break;
        if (kind == 1) {
            i += 1;
            continue;
        }

        if (i + 1 >= options.len) return error.InvalidField;
        const len = options[i + 1];
        if (len < 2 or i + len > options.len) return error.InvalidField;
        if (kind & 0x80 == 0) @memset(options[i..][0..len], 1);
        i += len;
    }
}

pub const DstClass = enum {
    local, // router's LAN or leased WAN IP
    broadcast, // 255.255.255.255 or this LAN's directed broadcast
    multicast, // 224.0.0.0/4
    lan, // another address on the LAN subnet
    drop, // non-routable; must never be forwarded off-link
    wan, // everything else
};

pub fn classifyDestination(dst: IPv4) DstClass {
    const dst_bits: u32 = @bitCast(dst);
    const lan_bits: u32 = @bitCast(lan_ip.*);
    const mask_bits: u32 = @bitCast(lan_subnet_mask.*);

    if (dst_bits == 0xffff_ffff) return .broadcast;
    // /31 and /32 networks have no directed broadcast address.
    if (@popCount(~mask_bits) >= 2 and
        dst_bits == ((lan_bits & mask_bits) | ~mask_bits)) return .broadcast;

    if (dst[0] >= 224 and dst[0] <= 239) return .multicast;

    // RFC 1122 3.2.1.3, RFC 1812 3.3.6, RFC 3927 7: 0/8, 127/8,
    // 169.254/16 and 240/4 are never valid off-link destinations.
    if (dst[0] == 0 or dst[0] == 127 or
        (dst[0] == 169 and dst[1] == 254) or dst[0] >= 240)
        return .drop;

    if (dst_bits == lan_bits) return .local;
    if (Router.State.wanLease()) |lease| {
        const wan_bits: u32 = @bitCast(lease.ip);
        if (dst_bits == wan_bits) return .local;
    }

    if ((dst_bits & mask_bits) == (lan_bits & mask_bits)) return .lan;
    return .wan;
}

test "classifyDestination distinguishes local, LAN, WAN, broadcast, multicast, and non-routable destinations" {
    lan_ip.* = .{ 192, 168, 86, 1 };
    lan_subnet_mask.* = .{ 255, 255, 255, 0 };
    wan_lease.* = null;

    try std.testing.expectEqual(DstClass.local, classifyDestination(.{ 192, 168, 86, 1 }));
    try std.testing.expectEqual(DstClass.lan, classifyDestination(.{ 192, 168, 86, 42 }));
    try std.testing.expectEqual(DstClass.broadcast, classifyDestination(.{ 192, 168, 86, 255 }));
    try std.testing.expectEqual(DstClass.broadcast, classifyDestination(.{ 255, 255, 255, 255 }));
    try std.testing.expectEqual(DstClass.multicast, classifyDestination(.{ 224, 0, 0, 251 }));
    try std.testing.expectEqual(DstClass.multicast, classifyDestination(.{ 239, 255, 255, 250 }));
    try std.testing.expectEqual(DstClass.wan, classifyDestination(.{ 8, 8, 8, 8 }));
    try std.testing.expectEqual(DstClass.drop, classifyDestination(.{ 0, 0, 0, 0 }));
    try std.testing.expectEqual(DstClass.drop, classifyDestination(.{ 127, 0, 0, 1 }));
    try std.testing.expectEqual(DstClass.drop, classifyDestination(.{ 169, 254, 1, 1 }));
    try std.testing.expectEqual(DstClass.drop, classifyDestination(.{ 240, 0, 0, 1 }));

    const now = std.Io.Timestamp.now(std.testing.io, .boot);
    wan_lease.* = .{
        .ip = .{ 136, 48, 33, 52 },
        .subnet_mask = .{ 255, 255, 240, 0 },
        .router = .{ 136, 48, 32, 1 },
        .server_id = .{ 136, 48, 32, 1 },
        .renewal_deadline = now,
        .rebinding_deadline = now,
        .expiration_deadline = now,
    };
    defer wan_lease.* = null;

    try std.testing.expectEqual(DstClass.local, classifyDestination(.{ 136, 48, 33, 52 }));
    try std.testing.expectEqual(DstClass.wan, classifyDestination(.{ 136, 48, 32, 1 }));
}

const test_packet = [_]u8{
    0x45, 0x00, 0x00, 0x18, 0x12, 0x34, 0x40, 0x00,
    0x40, 0x11, 0xa5, 0x4d, 0xc0, 0xa8, 0x01, 0x01,
    0xc0, 0xa8, 0x01, 0x02, 0xde, 0xad, 0xbe, 0xef,
};

const test_packet_with_options = [_]u8{
    0x46, 0x00, 0x00, 0x18, 0x12, 0x34, 0x40, 0x00,
    0x40, 0x11, 0xa0, 0x47, 0xc0, 0xa8, 0x01, 0x01,
    0xc0, 0xa8, 0x01, 0x02, 0x01, 0x02, 0x03, 0x04,
};

test "parse() reads IPv4 fields from wire bytes" {
    const view = try parse(&test_packet);

    try std.testing.expectEqual(@as(u4, 4), view.get(.version));
    try std.testing.expectEqual(@as(u4, 5), view.get(.ihl));
    try std.testing.expectEqual(@as(u6, 0), view.get(.dscp));
    try std.testing.expectEqual(@as(u2, 0), view.get(.ecn));
    try std.testing.expectEqual(@as(u16, 24), view.get(.total_length));
    try std.testing.expectEqual(@as(u16, 0x1234), view.get(.identification));
    try std.testing.expectEqual(@as(u1, 0), view.get(.reserved));
    try std.testing.expectEqual(true, view.get(.dont_fragment));
    try std.testing.expectEqual(false, view.get(.more_fragments));
    try std.testing.expectEqual(@as(u13, 0), view.get(.fragment_offset));
    try std.testing.expectEqual(@as(u8, 64), view.get(.ttl));
    try std.testing.expectEqual(Protocol.udp, view.get(.protocol));
    try std.testing.expectEqual(@as(u16, 0xa54d), view.get(.header_checksum));
    try std.testing.expectEqualDeep(IPv4{ 192, 168, 1, 1 }, view.get(.src));
    try std.testing.expectEqualDeep(IPv4{ 192, 168, 1, 2 }, view.get(.dst));
    try std.testing.expectEqual(@as(usize, 0), view.get(.options).len);
    try std.testing.expectEqualSlices(u8, test_packet[20..24], view.get(.payload));
}

test "parse() rejects truncated packets and accepts trailing bytes" {
    const buffer = test_packet ++ [_]u8{0xff};

    for (0..test_packet.len) |len| {
        try std.testing.expectError(error.EndOfStream, parse(buffer[0..len]));
    }

    const view = try parse(&buffer);
    try std.testing.expectEqualSlices(u8, test_packet[20..24], view.get(.payload));
    try std.testing.expectEqual(@as(usize, 4), view.get(.payload).len);
}

test "parse() reads header options according to the IHL" {
    const view = try parse(&test_packet_with_options);
    try std.testing.expectEqual(@as(u4, 6), view.get(.ihl));
    try std.testing.expectEqualSlices(u8, test_packet_with_options[20..24], view.get(.options));
    try std.testing.expectEqual(@as(usize, 0), view.get(.payload).len);
    try std.testing.expectError(
        error.EndOfStream,
        parse(test_packet_with_options[0 .. test_packet_with_options.len - 1]),
    );
}

test "parse() reads a nonzero fragment offset" {
    var packet = test_packet;
    packet[6] = 0x00;
    packet[7] = 0x01;
    packet[10] = 0xe5;
    packet[11] = 0x4c;

    var view = try parse(&packet);
    try std.testing.expectEqual(@as(u13, 1), view.get(.fragment_offset));
    try std.testing.expect(!view.get(.dont_fragment));
    try std.testing.expect(!view.get(.more_fragments));

    var buffer: [packet.len]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try IPv4PacketView.serialize(view.copy(), &writer);
    try std.testing.expectEqualSlices(u8, &packet, &buffer);
}

test "parse() rejects invalid metadata fields" {
    const invalid_fields = [_]struct { offset: usize, value: u8 }{
        .{ .offset = 0, .value = 0x65 }, // version 6
        .{ .offset = 0, .value = 0x44 }, // IHL below five words
        .{ .offset = 6, .value = 0xc0 }, // reserved flag set
        .{ .offset = 3, .value = 0x13 }, // total length below header length
        .{ .offset = 6, .value = 0x20 }, // more fragments with a four-byte payload
        .{ .offset = 7, .value = 0x01 },
    };

    for (invalid_fields) |invalid| {
        var buffer = test_packet;
        buffer[invalid.offset] = invalid.value;
        try std.testing.expectError(error.InvalidField, parse(&buffer));
    }
}

test "parse() rejects invalid header checksums" {
    var buffer = test_packet;
    buffer[8] = 0x41;
    try std.testing.expectError(error.BadChecksum, parse(&buffer));
}

test "parse() on wireshark captured frames matches wireshark's parsed output" {
    const pcap_file = IPv4Fixtures.pcap_file;
    const csv_file = IPv4Fixtures.csv_file;

    var parsed_pcap = try PcapParser.parse(pcap_file, std.testing.allocator);
    defer parsed_pcap.deinit(std.testing.allocator);
    const parsed_packets = try CsvParser.parse(csv_file, std.testing.allocator);
    defer std.testing.allocator.free(parsed_packets);

    try std.testing.expectEqual(parsed_packets.len, parsed_pcap.packet_bytes.len);
    for (parsed_packets, 0..) |ws_packet, i| {
        const frame = try Ethernet.parse(parsed_pcap.packet_bytes[i]);
        try std.testing.expectEqual(Ethernet.Ethertype.ipv4, frame.get(.ethertype));
        const view = try parse(frame.get(.payload));
        try Router.TestFixtures.Utils.expectHeaderFields(ws_packet, view);
    }
}

test "parse() then serialize() returns the original bytes" {
    const pcap_file = IPv4Fixtures.pcap_file;

    var parsed_pcap = try PcapParser.parse(pcap_file, std.testing.allocator);
    defer parsed_pcap.deinit(std.testing.allocator);

    for (parsed_pcap.packet_bytes) |packet| {
        const frame = try Ethernet.parse(packet);
        try std.testing.expectEqual(Ethernet.Ethertype.ipv4, frame.get(.ethertype));
        const ipv4_bytes = frame.get(.payload);
        var view = try parse(ipv4_bytes);
        const parsed_len = view.get(.total_length);
        const buffer = try std.testing.allocator.alloc(u8, parsed_len);
        defer std.testing.allocator.free(buffer);
        var writer: std.Io.Writer = .fixed(buffer);

        try IPv4PacketView.serialize(view.copy(), &writer);
        try std.testing.expectEqual(parsed_len, writer.end);
        try std.testing.expectEqualSlices(u8, ipv4_bytes[0..parsed_len], buffer);
    }
}
