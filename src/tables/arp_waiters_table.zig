const std = @import("std");
const Router = @import("router");
const Buddy = Router.Allocators.Buddy([]u8);
const ControlLog = Router.Debug.ControlLog;

const IFace = Router.Nic.Api.IFace;
const IPv4 = Router.Protocols.IPv4.IPv4;
const NicApi = Router.Nic.Api.Api;

pub const ArpWaitersTable = struct {
    pub const max_queue_capacity = 1024;
    pub const queue_block_count = 2;
    pub const buffer_capacity = max_queue_capacity * queue_block_count;

    pub const Key = struct {
        iface: IFace,
        ip: IPv4,
    };

    pub const Retry = struct {
        key: Key,
        generation: u64,
    };

    pub const Entry = struct {
        deadline: std.Io.Timestamp,
        generation: u64 = 0,
        retry_at: ?std.Io.Timestamp = null,
        retries_left: u2 = 2,
        buffers: [][]u8,
        len: usize = 1,

        fn append(self: *Entry, buddy: Buddy, buffer: []u8) !void {
            if (self.len == self.buffers.len) {
                self.buffers = buddy.resize(self.buffers, .double) orelse
                    return error.ArpWaitersFull;
            }

            self.buffers[self.len] = buffer;
            self.len += 1;
        }
    };

    buddy: Buddy,

    io: std.Io,
    timeout: std.Io.Duration,
    capacity: usize,
    mutex: std.Io.Mutex = .init,
    generation: u64 = 0,
    retry_interval: ?std.Io.Duration = null,
    table: std.AutoArrayHashMapUnmanaged(Key, Entry) = .empty,

    pub fn init(
        alloc: std.mem.Allocator,
        io: std.Io,
        capacity: usize,
        timeout: std.Io.Duration,
    ) !ArpWaitersTable {
        const buddy = try Buddy.init(alloc, max_queue_capacity, queue_block_count);
        errdefer buddy.deinit(alloc);

        var self: ArpWaitersTable = .{
            .buddy = buddy,
            .io = io,
            .timeout = timeout,
            .capacity = capacity,
        };
        try self.table.ensureTotalCapacity(alloc, capacity);
        return self;
    }

    pub fn deinit(self: *ArpWaitersTable, alloc: std.mem.Allocator) void {
        std.debug.assert(self.table.count() == 0);
        self.table.deinit(alloc);
        self.buddy.deinit(alloc);
    }

    pub fn nextDeadlineLocked(self: *const ArpWaitersTable) ?std.Io.Timestamp {
        var next: ?std.Io.Timestamp = null;
        for (self.table.values()) |entry| {
            const at = entry.retry_at orelse entry.deadline;
            if (next == null or at.nanoseconds < next.?.nanoseconds) next = at;
        }
        return next;
    }

    pub fn takeRetry(self: *ArpWaitersTable) ?Retry {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const interval = self.retry_interval orelse return null;
        const now = std.Io.Timestamp.now(self.io, .boot);
        for (self.table.keys(), self.table.values()) |key, *entry| {
            const at = entry.retry_at orelse continue;
            if (at.nanoseconds > now.nanoseconds or now.nanoseconds >= entry.deadline.nanoseconds) continue;

            entry.retries_left -= 1;
            const next = now.addDuration(interval);
            entry.retry_at = if (entry.retries_left != 0 and next.nanoseconds < entry.deadline.nanoseconds)
                next
            else
                null;

            return .{ .key = key, .generation = entry.generation };
        }
        return null;
    }

    pub fn retryIsCurrentLocked(self: *const ArpWaitersTable, retry: Retry) bool {
        const entry = self.table.getPtr(retry.key) orelse return false;
        const now = std.Io.Timestamp.now(self.io, .boot);
        return entry.generation == retry.generation and now.nanoseconds < entry.deadline.nanoseconds;
    }

    pub fn expire(self: *ArpWaitersTable, device: NicApi) void {
        const now = std.Io.Timestamp.now(self.io, .boot);
        self.mutex.lockUncancelable(self.io);
        var i: usize = 0;
        while (i < self.table.count()) {
            const entry = self.table.values()[i];
            if (entry.deadline.durationTo(now).toNanoseconds() < 0) {
                i += 1;
                continue;
            }
            const key = self.table.keys()[i];
            self.table.swapRemoveAt(i);
            self.mutex.unlock(self.io);
            ControlLog.event(.arp, key.iface, "wait_expired ip={f} packets={d}", .{ ControlLog.ip(key.ip), entry.len });
            for (entry.buffers[0..entry.len]) |buffer| device.release(buffer);
            self.release(entry);
            self.mutex.lockUncancelable(self.io);
            i = 0; // Another worker may have moved a neighbor while the lock was released.
        }
        self.mutex.unlock(self.io);
    }

    /// Call when the interface workers are stopped and the runtime is being reset.
    pub fn expireAll(self: *ArpWaitersTable, device: NicApi) void {
        for (self.table.values()) |entry| {
            for (entry.buffers[0..entry.len]) |buffer| device.release(buffer);
            self.release(entry);
        }
        self.table.clearRetainingCapacity();
    }

    pub fn appendIfPending(self: *ArpWaitersTable, key: Key, buffer: []u8) !bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const entry = self.table.getPtr(key) orelse return false;
        const now = std.Io.Timestamp.now(self.io, .boot);
        if (entry.deadline.durationTo(now).toNanoseconds() >= 0) return false;

        try entry.append(self.buddy, buffer);
        return true;
    }

    pub fn register(
        self: *ArpWaitersTable,
        key: Key,
        buffer: []u8,
        expired: *?Entry,
    ) !bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const now = std.Io.Timestamp.now(self.io, .boot);

        if (self.table.getPtr(key)) |entry| {
            if (entry.deadline.durationTo(now).toNanoseconds() < 0) {
                try entry.append(self.buddy, buffer);
                return false;
            }
            expired.* = entry.*;
            _ = self.table.swapRemove(key);
        }

        if (self.table.count() == self.capacity) return error.ArpWaitersTableFull;

        const buffers = self.buddy.alloc(1) orelse return error.ArpWaitersFull;
        buffers[0] = buffer;
        self.generation +%= 1;
        self.table.putAssumeCapacityNoClobber(key, .{
            .deadline = now.addDuration(self.timeout),
            .generation = self.generation,
            .retry_at = if (self.retry_interval) |interval| now.addDuration(interval) else null,
            .buffers = buffers,
        });
        return true;
    }

    pub fn release(self: *ArpWaitersTable, entry: Entry) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        self.buddy.free(entry.buffers);
    }

    pub fn take(self: *ArpWaitersTable, key: Key) ?Entry {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const removed = self.table.fetchSwapRemove(key) orelse return null;
        return removed.value;
    }
};

test "ARP queue grows past a production burst beside another neighbor and releases after handoff" {
    const Key = ArpWaitersTable.Key;
    const Entry = ArpWaitersTable.Entry;
    const max_queue_capacity = ArpWaitersTable.max_queue_capacity;
    var table = try ArpWaitersTable.init(std.testing.allocator, std.testing.io, 2, .fromSeconds(30));
    defer table.deinit(std.testing.allocator);

    const first: Key = .{ .iface = .lan, .ip = .{ 192, 168, 86, 42 } };
    const second: Key = .{ .iface = .wan, .ip = .{ 192, 0, 2, 1 } };
    var frames: [max_queue_capacity]u8 = undefined;
    var other: [1]u8 = undefined;
    var expired: ?Entry = null;
    try std.testing.expect(try table.register(first, frames[0..1], &expired));
    try std.testing.expect(try table.register(second, &other, &expired));
    for (1..frames.len) |i| {
        try std.testing.expect(try table.appendIfPending(first, frames[i..][0..1]));
    }
    try std.testing.expectError(error.ArpWaitersFull, table.appendIfPending(first, &other));

    const resolved = table.take(first).?;
    defer table.release(resolved);
    try std.testing.expectEqual(frames.len, resolved.len);
    for (resolved.buffers, 0..) |frame, i| {
        try std.testing.expectEqual(frames[i..][0..1].ptr, frame.ptr);
    }

    const pending = table.take(second).?;
    table.release(pending);
    const available = table.buddy.alloc(max_queue_capacity).?;
    defer table.buddy.free(available);
    try std.testing.expect(table.buddy.alloc(max_queue_capacity) == null);
}
