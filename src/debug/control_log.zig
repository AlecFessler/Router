//! Cutover diagnostics for the v1 packet sockets and protocol state transitions.
const std = @import("std");
const Router = @import("router");
const IFace = Router.Nic.Api.IFace;
const Arp = Router.Protocols.Arp;
const Dhcp = Router.Protocols.DHCPv4;
const IPv4 = Router.Protocols.IPv4;
const Udp = Router.Protocols.Udp;
const Format = Router.Meta.Format;

pub const filename = "router-events.log";
var output: ?std.Io.File = null;
var mutex: std.Io.Mutex = .init;
var write_failed = false;

pub fn open() !void {
    const fd = try std.posix.openat(std.posix.AT.FDCWD, filename, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0o600);
    output = .{ .handle = fd, .flags = .{ .nonblocking = false } };
}

pub fn close(io: std.Io) void {
    output.?.close(io);
    output = null;
}

pub fn logFn(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime fmt: []const u8, args: anytype) void {
    if (scope != .dhcp and scope != .arp and scope != .cutover)
        return std.log.defaultLog(level, scope, fmt, args);
    const file = output orelse return std.log.defaultLog(level, scope, fmt, args);
    const io = Router.State.io;

    mutex.lockUncancelable(io);
    defer mutex.unlock(io);

    var storage: [1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&storage);
    const now = std.Io.Timestamp.now(io, .real).toMilliseconds();
    writer.print("unix_ms={d} {t} " ++ fmt ++ "\n", .{ now, scope } ++ args) catch
        return std.log.defaultLog(level, scope, fmt, args);
    file.writeStreamingAll(io, writer.buffered()) catch |err| {
        if (!write_failed) std.log.defaultLog(.err, .cutover, "writing " ++ filename ++ ": {t}", .{err});
        write_failed = true;
        return std.log.defaultLog(level, scope, fmt, args);
    };
    write_failed = false;
    if (level == .warn or level == .err) std.log.defaultLog(level, scope, fmt, args);
}

pub fn event(comptime scope: @EnumLiteral(), iface: IFace, comptime fmt: []const u8, args: anytype) void {
    if (output != null) std.log.scoped(scope).info("iface={t} " ++ fmt, .{iface} ++ args);
}

const Address = struct {
    bytes: ?[4]u8,

    pub fn format(self: Address, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const b = self.bytes orelse return writer.writeByte('-');
        try writer.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
    }
};

pub fn ip(bytes: ?[4]u8) Address {
    return .{ .bytes = bytes };
}

pub const Direction = enum { rx, tx, rx_drop, tx_failed };

/// Called while the NIC still owns the bytes, including a DHCP request sent after an ARP wait.
pub fn frame(iface: IFace, direction: Direction, bytes: []const u8, result: []const u8) void {
    if (output == null or bytes.len < 14) return;
    var offset: usize = 12;
    var kind = std.mem.readInt(u16, bytes[offset..][0..2], .big);
    var vlan: ?u16 = null;
    while (kind == 0x8100 or kind == 0x88a8) {
        if (bytes.len < offset + 6) return;
        if (vlan == null) vlan = std.mem.readInt(u16, bytes[offset + 2 ..][0..2], .big) & 0xfff;
        offset += 4;
        kind = std.mem.readInt(u16, bytes[offset..][0..2], .big);
    }

    const payload = bytes[offset + 2 ..];
    if (kind == 0x0806) {
        const arp = Arp.parse(payload) catch |err| return event(.arp, iface, "{t} malformed={t} result={s} src_mac={x} vlan={?d}", .{ direction, err, result, bytes[6..12], vlan });
        event(.arp, iface, "{t} {t} sender={f} sender_mac={x} target={f} target_mac={x} vlan={?d} result={s}", .{
            direction,
            arp.get(.opcode),
            ip(arp.get(.sender_ip)),
            &arp.get(.sender_mac),
            ip(arp.get(.target_ip)),
            &arp.get(.target_mac),
            vlan,
            result,
        });
        return;
    }

    // Only decode IPv4/UDP and DHCP options for packets carrying the DHCP ports.
    if (kind != 0x0800 or payload.len < 20 or payload[9] != 17 or
        std.mem.readInt(u16, payload[6..8], .big) & 0x1fff != 0) return;
    const ihl = @as(usize, payload[0] & 15) * 4;
    if (ihl < 20 or payload.len < ihl + 4) return;
    const src = std.mem.readInt(u16, payload[ihl..][0..2], .big);
    const dst = std.mem.readInt(u16, payload[ihl + 2 ..][0..2], .big);
    if (!((src == 68 and dst == 67) or (src == 67 and (dst == 68 or dst == 67)))) return;

    dhcpFrame(iface, direction, payload, vlan, result) catch |err| event(.dhcp, iface, "{t} malformed={t} src={f}:{d} dst={f}:{d} vlan={?d} result={s}", .{
        direction, err, ip(payload[12..16].*), src, ip(payload[16..20].*), dst, vlan, result,
    });
}

fn dhcpFrame(iface: IFace, direction: Direction, payload: []const u8, vlan: ?u16, result: []const u8) !void {
    const ipv4 = try IPv4.parse(payload);
    if (ipv4.get(.more_fragments)) return event(.dhcp, iface, "{t} first_fragment id={d} src={f} dst={f} vlan={?d} result={s}", .{
        direction, ipv4.get(.identification), ip(ipv4.get(.src)), ip(ipv4.get(.dst)), vlan, result,
    });
    const udp = try Udp.parse(ipv4.get(.payload), ipv4);
    const dhcp = try Dhcp.parse(udp.get(.payload));
    const options = try Dhcp.parseOptions(dhcp.get(.options));
    const kind = options.message_type orelse return error.MissingMessageType;
    event(.dhcp, iface, "{t} {f} xid=0x{x:0>8} mac={x} src={f} dst={f} ciaddr={f} yiaddr={f} " ++
        "requested={f} server={f} mask={f} gateway={f} lease_s={?d} t1_s={?d} t2_s={?d} vlan={?d} result={s}", .{
        direction,
        Format.enumLabel(kind),
        dhcp.get(.xid),
        dhcp.get(.client_hw_addr)[0..6],
        ip(ipv4.get(.src)),
        ip(ipv4.get(.dst)),
        ip(dhcp.get(.client_ip)),
        ip(dhcp.get(.your_ip)),
        ip(options.requested_ip_address),
        ip(options.server_id),
        ip(options.subnet_mask),
        ip(options.router),
        if (options.lease_time) |time| time.toSeconds() else null,
        if (options.renewal_time) |time| time.toSeconds() else null,
        if (options.rebinding_time) |time| time.toSeconds() else null,
        vlan,
        result,
    });
}
