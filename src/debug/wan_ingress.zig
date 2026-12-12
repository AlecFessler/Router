const std = @import("std");

const log = std.log.scoped(.wan_ingress);
const report_interval_ms = 60 * std.time.ms_per_s;

pub const Reason = enum {
    no_mapping,
    peer_filtered,
    foreign_destination,
    invalid_source,
    unsupported_protocol,
    unsupported_icmp,
    local_echo,
};

// Only the WAN worker updates these counters.
pub threadlocal var enabled = false;
threadlocal var next_report_ms: i64 = 0;
threadlocal var counts: [std.meta.fields(Reason).len]Counts = @splat(.{});

const Counts = struct {
    interval: u64 = 0,
    total: u64 = 0,
};

pub fn record(reason: Reason) void {
    if (!enabled) return;

    const count = &counts[@intFromEnum(reason)];
    count.interval += 1;
    count.total += 1;
}

pub fn report(now_ms: i64) void {
    if (next_report_ms == 0) next_report_ms = now_ms + report_interval_ms;
    if (now_ms < next_report_ms) return;

    next_report_ms = now_ms + report_interval_ms;
    flush();
}

pub fn flush() void {
    for (&counts, 0..) |*count, i| {
        if (count.interval == 0) continue;

        const reason: Reason = @enumFromInt(i);
        log.info("reason={t} packets={d} total={d}", .{ reason, count.interval, count.total });
        count.interval = 0;
    }
}
