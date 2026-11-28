const std = @import("std");
const Router = @import("router");
const IFace = Router.Nic.Api.IFace;

const log = std.log.scoped(.unhandled);
const max_bytes = 4 * 1024 * 1024;

pub const Sink = struct {
    io: std.Io,
    dir: std.Io.Dir,
    file: ?std.Io.File = null,
    size: usize = 0,
    mutex: std.Io.Mutex = .init,
    failed: bool = false,

    pub fn open(io: std.Io, path: []const u8) !Sink {
        const dir = try std.Io.Dir.cwd().openDir(io, path, .{});
        errdefer dir.close(io);
        return .{ .io = io, .dir = dir, .file = try create(dir, io) };
    }

    fn create(dir: std.Io.Dir, io: std.Io) !std.Io.File {
        return dir.createFile(io, "unhandled.log", .{ .permissions = .fromMode(0o600), .exclusive = true });
    }

    pub fn close(self: *Sink) void {
        if (self.file) |file| file.close(self.io);
        self.dir.close(self.io);
    }

    fn write(self: *Sink, line: []const u8) !void {
        if (self.size + line.len > max_bytes) {
            self.file.?.close(self.io);
            self.file = null;
            try self.dir.rename("unhandled.log", self.dir, "unhandled.log.1", self.io);
            self.file = try create(self.dir, self.io);
            self.size = 0;
        }
        try self.file.?.writeStreamingAll(self.io, line);
        self.size += line.len;
    }
};

pub var sink: ?*Sink = null;
pub threadlocal var packet_id: ?u64 = null;
pub threadlocal var seen: bool = false;

pub const Observation = struct {
    count: usize = 0,
    line: [256]u8 = undefined,
    len: usize = 0,
};
pub threadlocal var observation: ?*Observation = null;

const max_per_second = 5;
const max_reasons = 16;
const clock_check_interval = 8;

const Bucket = struct {
    reason: []const u8 = "",
    tokens: u8 = 0,
    last_refill_ms: i64 = 0,
    suppressed: usize = 0,
    checks: u8 = 0,
};

threadlocal var buckets: [max_reasons]Bucket = [_]Bucket{.{}} ** max_reasons;
threadlocal var overflow: Bucket = .{};

fn bucketFor(reason: []const u8) *Bucket {
    for (&buckets) |*bucket| {
        if (bucket.reason.len == 0 or std.mem.eql(u8, bucket.reason, reason)) {
            if (bucket.reason.len == 0) {
                bucket.reason = reason;
                bucket.tokens = max_per_second;
            }
            return bucket;
        }
    }
    if (overflow.reason.len == 0) {
        overflow.reason = reason;
        overflow.tokens = max_per_second;
    }
    return &overflow;
}

fn allowLog(io: std.Io, comptime reason: []const u8) bool {
    const bucket = bucketFor(reason);
    if (bucket.tokens > 0) {
        bucket.tokens -= 1;
        return true;
    }

    bucket.suppressed += 1;
    bucket.checks +%= 1;
    if (bucket.checks < clock_check_interval) return false;
    bucket.checks = 0;

    const now_ms = std.Io.Timestamp.now(io, .awake).toMilliseconds();
    if (bucket.last_refill_ms == 0) {
        // Start the window when the burst first exceeds the budget.
        bucket.last_refill_ms = now_ms;
        return false;
    }
    if (now_ms < bucket.last_refill_ms or now_ms - bucket.last_refill_ms < 1000) return false;

    bucket.last_refill_ms = now_ms;
    if (bucket.suppressed > 0) {
        log.warn("suppressed {d} unhandled reports for {s}", .{ bucket.suppressed, reason });
        bucket.suppressed = 0;
    }
    bucket.tokens = max_per_second - 1;
    return true;
}

fn warn(comptime format: []const u8, args: anytype) void {
    if (comptime @import("builtin").is_test or @hasDecl(@import("root"), "trace_router_handlers")) {
        if (observation) |report_line| {
            report_line.count += 1;
            const line = std.fmt.bufPrint(&report_line.line, format, args) catch report_line.line[0..0];
            report_line.len = line.len;
            return;
        }
    }
    log.warn(format, args);
}

pub fn report(iface: IFace, comptime format: []const u8, args: anytype) void {
    seen = true;
    if (observation == null and !allowLog(Router.State.io, format)) return;
    if (packet_id) |id| {
        warn("packet={} ingress={s} " ++ format, .{ id, @tagName(iface) } ++ args);
    } else {
        warn("ingress={s} " ++ format, .{@tagName(iface)} ++ args);
    }
    if (sink) |output| {
        const now = std.Io.Timestamp.now(output.io, .real).toMilliseconds();
        var buffer: [1024]u8 = undefined;
        const line = std.fmt.bufPrint(
            &buffer,
            "unix_ms={} packet={?d} ingress={s} " ++ format ++ "\n",
            .{ now, packet_id, @tagName(iface) } ++ args,
        ) catch unreachable;
        output.mutex.lockUncancelable(output.io);
        defer output.mutex.unlock(output.io);
        if (output.failed) return;
        output.write(line) catch |err| {
            output.failed = true;
            log.err("file write failed: {t}", .{err});
        };
    }
}
