//! Ethernet frame layout:
//!         ________________________________________________________________________
//! Field: | Preamble | Dest MAC | Src MAC | 802.1Q Tag | Type/Len | Payload | FCS |
//!        -------------------------------------------------------------------------
//! Bytes: |    8     |    6     |    6    |    (4)     |    2     | 42-1.5k |  4  |
//!        -------------------------------------------------------------------------
//!
//! Generally, NICs will trim the preamble and the FCS (Frame Check Sequence).
//!
//! Ethernet packets are expected to be a minimum of 64 bytes, so packets with
//! a payload less than 46 bytes (64 - (6 + 6 + 2 + 4)) will be padded to 46.
//!
//! The 802.1Q tag, or VLAN tag, is 4 bytes, and is optional. With it, the
//! minimum payload size is 42. When the VLAN tag is present, the 2 bytes
//! following the src MAC, known as the tag protocol identifier (TPID) will
//! be 0x8100, the following 2 bytes, known as the tag control information
//! (TCI), are further broken down into 3 more fields. The first 3 bits are
//! the priority code point (PCP), the next bit is the drop eligible indicator
//! (DEI), and the final 12 bits are the VLAN identifier (VID). The expected
//! Type/Len field follows the VLAN tag.
//!
//! 802.1Q tag layout:
//!         _________________________
//! Field: | TPID | PCP | DEI | VID |
//!        --------------------------
//! Bits:  |  16  |  3  |  1  | 12  |
//!        --------------------------
//!
//! An Ethernet host is addressed by its Ethernet MAC address, a 6 byte number such
//! as 08:00:08:15:ca:fe. The first three bytes of the address are assigned to a
//! specific vendor or organization; referred to as an Organizationally Unique
//! Identifier, or an OUI.
//!
//! A destination MAC address of ff:ff:ff:ff:ff:ff indicates a Broadcast, meaning
//! the packet is sent from one host to any other on that network.
//!
//! A destination MAC address where the low-order bit of the first byte is set,
//! which is to say, the byte is an odd integer, indicates a Multicast, meaning
//! the packet is sent from one host to all hosts on the network interested in
//! packets sent to that MAC address.
//!
//! The Type/Len field depends on if it's an IEEE 802.3 frame (Len) or an Ethernet
//! version 2 frame format (Type/Ethertype). The field is interpreted as a length
//! field if it has a value <= 1500 and as a type field if it has a value > 1500.
//!
//! Examples of values in the Type/Len field:
//!   - 0-1500 Len,  IEEE 802.3 and/or 802.2
//!   - 0x0800 IPv4, Internet Protocol version 4
//!   - 0x0806 ARP,  Address Resolution Protocol
//!   - 0x8137 IPX,  Internet Packet eXchange
//!   - 0x86dd IPv6, Internet Protocol version 6

const std = @import("std");
const Router = @import("router");

const Arp = Router.Protocols.Arp;
const Cli = Router.Debug.Cli;
const CsvParser = EthernetFixtures.CsvParser;
const EthernetFixtures = Router.TestFixtures.Ethernet;
const Format = Router.Meta.Format;
const IFace = Router.Nic.Api.IFace;
const IPv4 = Router.Protocols.IPv4;
const NicApi = Router.Nic.Api.Api;
const PacketBuffer = Router.PacketBuffer;
const PcapParser = Router.TestFixtures.PcapParser;
const View = Router.Meta.View.View;
const ViewStack = Router.Protocols.ViewStack;

pub const PAYLOAD_LEN_MAX = 1500;
pub const VALID_ETHERTYPE_MIN = 1535;

pub const TagProtocol = enum(u16) {
    dot1q = 0x8100, //  802.1q  customer tag
    dot1ad = 0x88A8, // 802.1ad service tag
    _,
};

pub const VlanTag = struct {
    tpid: TagProtocol, // tag protocol identifier
    // tag control information
    pcp: u3, // priority code point
    dei: bool, // drop eligible indicator
    vid: u12, // VLAN identifier
};

pub const VlanTagView = View(VlanTag);

pub const Ethertype = enum(u16) {
    ipv4 = 0x0800,
    arp = 0x0806,
    _,
};

pub const Mac = [6]u8;

pub const EthernetFrame = struct {
    dst_mac: Mac,
    src_mac: Mac,
    vlan_tags: []u8,
    ethertype: Ethertype,
    payload: []u8,
};

pub const EthernetFrameView = View(EthernetFrame);

pub fn validate(view: EthernetFrameView) !void {
    const is_ethernet_II_frame = view.fieldCmp(.ethertype, .{ .gt = PAYLOAD_LEN_MAX });
    const ethertype_invalid = is_ethernet_II_frame and view.fieldCmp(.ethertype, .{ .lte = VALID_ETHERTYPE_MIN });
    if (ethertype_invalid) {
        return error.InvalidEthertype;
    }
}

fn isTpid(tpid: u16) bool {
    inline for (std.meta.tags(TagProtocol)) |tag| {
        if (tpid == @intFromEnum(tag)) return true;
    } else return false;
}

pub fn parse(buffer: []const u8) !EthernetFrameView {
    var frame_view: EthernetFrameView = undefined;
    var reader: std.Io.Reader = .fixed(buffer);

    try frame_view.takeFields(.dst_mac, .src_mac, &reader);

    var tpid_seek: std.Io.Reader = .fixed(buffer[reader.seek..]);
    var tag_bytes: usize = 0;
    while (isTpid(try tpid_seek.peekInt(u16, .big))) {
        try tpid_seek.discardAll(@sizeOf(u32));
        tag_bytes += @sizeOf(u32);
    }
    try frame_view.takeBytes(.vlan_tags, tag_bytes, &reader);

    try frame_view.takeField(.ethertype, &reader);
    const payload_len = if (frame_view.fieldCmp(.ethertype, .{ .lte = PAYLOAD_LEN_MAX }))
        @intFromEnum(frame_view.get(.ethertype))
    else
        reader.bufferedLen();
    try frame_view.takeBytes(.payload, payload_len, &reader);

    try validate(frame_view);
    return frame_view;
}

pub fn parseVlanTag(reader: *std.Io.Reader) !VlanTagView {
    var view: VlanTagView = undefined;
    try view.takeFields(.tpid, .vid, reader);
    return view;
}

fn nextVlan(tags: *[]const u8) ?u32 {
    while (tags.len >= 4) {
        const tag = std.mem.readInt(u32, tags.*[0..4], .big) & 0xffff_0fff;
        tags.* = tags.*[4..];
        if (tag & 0xfff != 0) return tag;
    }
    return null;
}

/// Compare parsed VLAN stacks by TPID and VID, ignoring priority-only tags.
pub fn sameVlan(first: []const u8, second: []const u8) bool {
    var a = first;
    var b = second;
    while (nextVlan(&a)) |tag| {
        if (nextVlan(&b) != tag) return false;
    }
    return nextVlan(&b) == null;
}

pub fn handle(
    buffer: PacketBuffer,
    device: NicApi,
    iface: IFace,
    views: *ViewStack,
) !void {
    var view = try parse(buffer.bytes());
    Cli.enter(.ethernet, view);
    views.setView(.ethernet, &view);
    const ethertype = view.get(.ethertype);
    switch (ethertype) {
        .ipv4 => try IPv4.handle(buffer, device, .{ .nic = iface }, views),
        .arp => try Arp.handle(buffer, device, iface, views),
        else => {
            Router.Debug.Unhandled.report(
                iface,
                "Ethernet: packet with ethertype {f} unhandled",
                .{Format.enumLabel(ethertype)},
            );
            buffer.release(device);
        },
    }
}

const test_frame = [_]u8{
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
    0x08, 0x06,
};

test "parse() rejects insufficient sized buffers" {
    for (0..14) |invalid_size| {
        const buffer = try std.testing.allocator.alloc(u8, invalid_size);
        defer std.testing.allocator.free(buffer);
        try std.testing.expectError(
            error.EndOfStream,
            parse(buffer),
        );
    }
}

test "parse() rejects invalid ethertypes" {
    for (1501..1536) |invalid_ethertype| {
        var packet = test_frame;
        packet[12] = @intCast(invalid_ethertype >> 8);
        packet[13] = @intCast(invalid_ethertype & 0xff);
        try std.testing.expectError(error.InvalidEthertype, parse(&packet));
    }
}

test "parse() uses the 802.3 length field and excludes padding" {
    const payload = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    const untagged = [_]u8{
        0, 1, 2,    3,    4,    5,    6, 7, 8, 9, 10, 11,
        0, 4, 0xaa, 0xbb, 0xcc, 0xdd,
    };
    const tagged = [_]u8{
        0,    1,    2,    3,    4, 5, 6,    7,    8,    9,    10, 11,
        0x81, 0x00, 0x60, 0x64, 0, 4, 0xaa, 0xbb, 0xcc, 0xdd,
    };

    for ([_][]const u8{ &untagged, &tagged }) |packet| {
        var buffer: [64]u8 = .{0xee} ** 64;
        @memcpy(buffer[0..packet.len], packet);

        const view = try parse(&buffer);
        try std.testing.expectEqual(@as(u16, payload.len), @intFromEnum(view.get(.ethertype)));
        try std.testing.expectEqualSlices(u8, &payload, view.get(.payload));
        try std.testing.expectEqual(
            @intFromPtr(&buffer[packet.len - payload.len]),
            @intFromPtr(view.get(.payload).ptr),
        );
        try std.testing.expectError(error.EndOfStream, parse(buffer[0 .. packet.len - 1]));
    }
}

test "parse() reads two and four stacked VLAN tags" {
    const macs = [_]u8{
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
    };
    const type_and_payload = [_]u8{ 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef };
    const two_tags = [_]u8{
        0x81, 0x00, 0x0f, 0xfa, // VLAN 4090
        0x81, 0x00, 0x03, 0xe7, // VLAN 999
    };
    const four_tags = [_]u8{
        0x81, 0x00, 0x00, 0x64, // VLAN 100
        0x81, 0x00, 0x00, 0xc8, // VLAN 200
        0x81, 0x00, 0x01, 0x2c, // VLAN 300
        0x81, 0x00, 0x01, 0x90, // VLAN 400
    };

    inline for (.{ two_tags, four_tags }) |tags| {
        const padding = [_]u8{0} ** (60 - macs.len - tags.len - type_and_payload.len);
        const frame = macs ++ tags ++ type_and_payload ++ padding;
        const view = try parse(&frame);
        try std.testing.expectEqualSlices(u8, &tags, view.get(.vlan_tags));
        try std.testing.expectEqual(Ethertype.ipv4, view.get(.ethertype));
        try std.testing.expectEqualSlices(u8, frame[macs.len + tags.len + 2 ..], view.get(.payload));
    }
}

test "parseVlanTag() reads VLAN bit fields" {
    const bytes = [_]u8{ 0x81, 0x00, 0x60, 0x64 };
    var reader: std.Io.Reader = .fixed(&bytes);
    const view = try parseVlanTag(&reader);
    try std.testing.expectEqual(TagProtocol.dot1q, view.get(.tpid));
    try std.testing.expectEqual(@as(u3, 3), view.get(.pcp));
    try std.testing.expectEqual(false, view.get(.dei));
    try std.testing.expectEqual(@as(u12, 100), view.get(.vid));
}

test "parse() on captured frames matches Wireshark's Ethernet fields" {
    var parsed_pcap = try PcapParser.parse(EthernetFixtures.pcap_file, std.testing.allocator);
    defer parsed_pcap.deinit(std.testing.allocator);
    const parsed_frames = try CsvParser.parse(EthernetFixtures.csv_file, std.testing.allocator);
    defer std.testing.allocator.free(parsed_frames);

    try std.testing.expectEqual(parsed_pcap.packet_bytes.len, parsed_frames.len);
    for (parsed_frames, parsed_pcap.packet_bytes, 0..) |expected, packet, i| {
        try std.testing.expectEqual(i + 1, expected.number);
        const view = try parse(packet);
        try std.testing.expectEqualDeep(expected.dst_mac, view.get(.dst_mac));
        try std.testing.expectEqualDeep(expected.src_mac, view.get(.src_mac));
        try std.testing.expectEqual(expected.ethertype, view.get(.ethertype));

        const tags = view.get(.vlan_tags);
        if (expected.vlan) |vlan| {
            try std.testing.expectEqual(@as(usize, 4), tags.len);
            var reader: std.Io.Reader = .fixed(tags);
            const tag = try parseVlanTag(&reader);
            try std.testing.expectEqual(vlan.tpid, tag.get(.tpid));
            try std.testing.expectEqual(vlan.pcp, tag.get(.pcp));
            try std.testing.expectEqual(vlan.dei, tag.get(.dei));
            try std.testing.expectEqual(vlan.vid, tag.get(.vid));
        } else {
            try std.testing.expectEqual(@as(usize, 0), tags.len);
        }
    }
}

test "parse() then serialize() returns the original bytes" {
    const pcap_file = EthernetFixtures.pcap_file;

    var parsed_pcap = try PcapParser.parse(pcap_file, std.testing.allocator);
    defer parsed_pcap.deinit(std.testing.allocator);

    for (parsed_pcap.packet_bytes) |packet| {
        const buffer = try std.testing.allocator.alloc(u8, packet.len);
        defer std.testing.allocator.free(buffer);
        var writer: std.Io.Writer = .fixed(buffer);

        var frame_view = try parse(packet);
        const copy = frame_view.copy();
        try EthernetFrameView.serialize(copy, &writer);
        const header_len: usize = 14 + copy.vlan_tags.len;
        try std.testing.expectEqual(header_len + copy.payload.len, writer.end);
        try std.testing.expectEqualSlices(u8, packet[0..writer.end], buffer[0..writer.end]);
    }
}
