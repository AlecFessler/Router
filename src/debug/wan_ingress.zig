const std = @import("std");
const Router = @import("router");

const IPv4PacketView = Router.Protocols.IPv4.IPv4PacketView;

const formatIp = Router.Debug.ControlLog.ip;

const log = std.log.scoped(.wan_ingress);
const details_per_interval = 3;

pub const Reason = enum {
    no_mapping,
    peer_filtered,
    foreign_destination,
    invalid_source,
    unsupported_protocol,
    unsupported_icmp,
    local_echo,
};

// Only the WAN worker updates these counters in the packet-socket runtime.
pub threadlocal var enabled = false;
threadlocal var counts: [std.meta.fields(Reason).len]Counts = @splat(.{});

const Counts = struct {
    interval: u64 = 0,
    total: u64 = 0,
};

pub fn record(reason: Reason, ip: IPv4PacketView) void {
    if (!enabled) return;

    const count = &counts[@intFromEnum(reason)];
    count.interval += 1;
    count.total += 1;
    if (count.interval > details_per_interval) return;

    const protocol = ip.get(.protocol);
    const payload = ip.get(.payload);
    const offset = ip.get(.fragment_offset);
    const ports = offset == 0 and payload.len >= 4 and (protocol == .tcp or protocol == .udp);
    const tcp_flags: ?u9 = if (offset == 0 and payload.len >= 14 and protocol == .tcp)
        (@as(u9, payload[12] & 1) << 8) | payload[13]
    else
        null;
    const icmp_type: ?u8 = if (offset == 0 and payload.len >= 1 and protocol == .icmp)
        payload[0]
    else
        null;
    log.info(
        "reason={t} protocol={d} src={f} dst={f} src_port={?d} dst_port={?d} " ++
            "tcp_flags={?x} icmp_type={?d} ip_id={d} fragment_offset={d} more_fragments={} total={d}",
        .{
            reason,
            @intFromEnum(protocol),
            formatIp(ip.get(.src)),
            formatIp(ip.get(.dst)),
            if (ports) std.mem.readInt(u16, payload[0..2], .big) else @as(?u16, null),
            if (ports) std.mem.readInt(u16, payload[2..4], .big) else @as(?u16, null),
            tcp_flags,
            icmp_type,
            ip.get(.identification),
            @as(u16, offset) * 8,
            ip.get(.more_fragments),
            count.total,
        },
    );
}

pub fn flush() void {
    for (&counts, 0..) |*count, i| {
        if (count.interval > details_per_interval) {
            const reason: Reason = @enumFromInt(i);
            log.info("reason={t} suppressed={d} total={d}", .{
                reason,
                count.interval - details_per_interval,
                count.total,
            });
        }
        count.interval = 0;
    }
}
