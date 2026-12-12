const std = @import("std");
const Router = @import("router");

const IPv4 = Router.Protocols.IPv4.IPv4;
const NatTable = Router.Tables.NatTable.NatTable;
const NicApi = Router.Nic.Api.Api;
const Protocol = Router.Protocols.IPv4.Protocol;

pub const IPv4FragmentTable = struct {
    pub const MAX_PENDING_FRAGMENTS = 16;

    pub const Key = struct {
        src: IPv4,
        dst: IPv4,
        identification: u16,
        protocol: Protocol,

        pub fn from(ip: Router.Protocols.IPv4.IPv4PacketView) Key {
            return .{
                .src = ip.get(.src),
                .dst = ip.get(.dst),
                .identification = ip.get(.identification),
                .protocol = ip.get(.protocol),
            };
        }
    };

    pub const Translation = struct {
        nat_key: NatTable.Key,
        nat_generation: u64,
        identification: u16,
        first_payload_len: usize,
    };

    pub const Batch = struct {
        buffers: [MAX_PENDING_FRAGMENTS][]u8 = undefined,
        len: usize = 0,

        fn release(self: *const Batch, device: NicApi) void {
            for (self.buffers[0..self.len]) |buffer| device.release(buffer);
        }
    };

    pub const AppendResult = union(enum) {
        queued,
        resolved: Translation,
    };

    const Entry = struct {
        deadline: std.Io.Timestamp,
        state: union(enum) {
            waiting: Batch,
            resolved: Translation,
        } = .{ .waiting = .{} },
    };

    pub const Stats = struct {
        entries_high_water: usize = 0,
        queued_high_water: usize = 0,
        batch_high_water: usize = 0,
        expired_packets: u64 = 0,
        evicted_entries: u64 = 0,
        evicted_packets: u64 = 0,
        batch_full_drops: u64 = 0,
    };

    stats: Stats = .{},
    queued: usize = 0,
    io: std.Io,
    capacity: u32,
    timeout: std.Io.Duration,
    next_identification: u16 = 0,
    used_identifications: std.StaticBitSet(1 << 16) = .initEmpty(),
    table: std.AutoHashMapUnmanaged(Key, Entry) = .empty,

    pub fn init(
        alloc: std.mem.Allocator,
        io: std.Io,
        capacity: u32,
        timeout: std.Io.Duration,
    ) !IPv4FragmentTable {
        var self: IPv4FragmentTable = .{
            .io = io,
            .capacity = capacity,
            .timeout = timeout,
        };

        try self.table.ensureTotalCapacity(alloc, capacity);
        return self;
    }

    pub fn deinit(
        self: *IPv4FragmentTable,
        alloc: std.mem.Allocator,
        device: NicApi,
    ) void {
        var entries = self.table.valueIterator();
        while (entries.next()) |entry| {
            if (entry.state == .waiting) entry.state.waiting.release(device);
        }

        self.table.deinit(alloc);
    }

    pub fn append(
        self: *IPv4FragmentTable,
        key: Key,
        buffer: []u8,
        device: NicApi,
    ) !AppendResult {
        const entry = try self.getOrCreate(key, device);

        switch (entry.state) {
            .resolved => |translation| return .{ .resolved = translation },
            .waiting => |*batch| {
                if (batch.len == MAX_PENDING_FRAGMENTS) {
                    self.stats.batch_full_drops += 1;
                    return error.FragmentBatchFull;
                }

                batch.buffers[batch.len] = buffer;
                batch.len += 1;
                self.queued += 1;
                self.stats.queued_high_water = @max(self.stats.queued_high_water, self.queued);
                self.stats.batch_high_water = @max(self.stats.batch_high_water, batch.len);
                return .queued;
            },
        }
    }

    pub fn resolve(
        self: *IPv4FragmentTable,
        key: Key,
        translation: Translation,
        device: NicApi,
    ) !Batch {
        const entry = try self.getOrCreate(key, device);
        const batch: Batch = switch (entry.state) {
            .waiting => |waiting| waiting,
            .resolved => .{},
        };

        if (entry.state == .resolved and entry.state.resolved.identification != translation.identification)
            self.used_identifications.unset(entry.state.resolved.identification);
        self.queued -= batch.len;
        entry.state = .{ .resolved = translation };
        self.used_identifications.set(translation.identification);
        return batch;
    }

    pub fn get(self: *const IPv4FragmentTable, key: Key) ?Translation {
        const entry = self.table.getPtr(key) orelse return null;
        const now = std.Io.Timestamp.now(self.io, .boot);
        if (entry.deadline.durationTo(now).toNanoseconds() >= 0) return null;

        return switch (entry.state) {
            .waiting => null,
            .resolved => |translation| translation,
        };
    }

    /// Return an identification not used by any resolved translation. The ID is
    /// marked in `resolve()` so a failed resolve does not leak it.
    pub fn allocateIdentification(self: *IPv4FragmentTable) !u16 {
        var candidate = self.next_identification;
        for (0..1 << 16) |_| {
            if (!self.used_identifications.isSet(candidate)) {
                self.next_identification = candidate +% 1;
                return candidate;
            }
            candidate +%= 1;
        }
        return error.FragmentIdentificationExhausted;
    }

    pub fn removeEntry(self: *IPv4FragmentTable, key: Key, device: NicApi) void {
        const entry = self.table.get(key) orelse return;
        switch (entry.state) {
            .waiting => |batch| {
                self.queued -= batch.len;
                batch.release(device);
            },
            .resolved => |translation| self.used_identifications.unset(translation.identification),
        }
        _ = self.table.remove(key);
    }

    fn getOrCreate(self: *IPv4FragmentTable, key: Key, device: NicApi) !*Entry {
        const now = std.Io.Timestamp.now(self.io, .boot);
        var entries = self.table.iterator();
        while (entries.next()) |item| {
            const entry = item.value_ptr;
            if (entry.deadline.durationTo(now).toNanoseconds() < 0) continue;

            switch (entry.state) {
                .waiting => |batch| {
                    self.queued -= batch.len;
                    self.stats.expired_packets += batch.len;
                    batch.release(device);
                },
                .resolved => |translation| self.used_identifications.unset(translation.identification),
            }
            self.table.removeByPtr(item.key_ptr);
        }

        if (self.table.getPtr(key)) |entry| return entry;

        if (self.table.count() == self.capacity) {
            // Live capacity is full. Reclaim the entry closest to expiry and
            // release its queued buffers instead of denying every other flow.
            var victim: ?Key = null;
            var victim_deadline: i96 = 0;
            var candidates = self.table.iterator();
            while (candidates.next()) |item| {
                const deadline = item.value_ptr.deadline.toNanoseconds();
                if (victim == null or deadline < victim_deadline) {
                    victim = item.key_ptr.*;
                    victim_deadline = deadline;
                }
            }
            const evicted = victim orelse return error.FragmentTableFull;
            self.stats.evicted_entries += 1;
            switch (self.table.get(evicted).?.state) {
                .waiting => |batch| self.stats.evicted_packets += batch.len,
                .resolved => {},
            }
            self.removeEntry(evicted, device);
        }

        const entry = self.table.getOrPutAssumeCapacity(key).value_ptr;
        entry.* = .{ .deadline = now.addDuration(self.timeout) };
        self.stats.entries_high_water = @max(self.stats.entries_high_water, self.table.count());
        return entry;
    }
};

test "fragment table drains queued buffers and reclaims expired entries" {
    const TestNic = struct {
        released: [3][]u8 = undefined,
        len: usize = 0,

        fn release(ctx: *anyopaque, buffer: []u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.released[self.len] = buffer;
            self.len += 1;
        }
    };

    var nic: TestNic = .{};
    const device: NicApi = .{
        .ptr = &nic,
        .vtable = &.{
            .receive = undefined,
            .nextTxBuffer = undefined,
            .macAddress = undefined,
            .release = TestNic.release,
            .transmit = undefined,
        },
    };

    const alloc = std.testing.allocator;
    var table = try IPv4FragmentTable.init(alloc, std.testing.io, 1, .fromSeconds(30));
    defer table.deinit(alloc, device);

    const key: IPv4FragmentTable.Key = .{
        .src = .{ 192, 168, 86, 2 },
        .dst = .{ 203, 0, 113, 2 },
        .identification = 1,
        .protocol = .tcp,
    };
    var next_key = key;
    next_key.identification += 1;

    const translation: IPv4FragmentTable.Translation = .{
        .nat_key = .{ .ip = key.src, .protocol = .tcp, .port = 50000 },
        .nat_generation = 1,
        .identification = 42,
        .first_payload_len = 24,
    };

    var first: [1]u8 = undefined;
    var second: [1]u8 = undefined;
    try std.testing.expect((try table.append(key, &first, device)) == .queued);
    try std.testing.expect((try table.append(key, &second, device)) == .queued);
    const batch = try table.resolve(key, translation, device);
    try std.testing.expectEqual(@as(usize, 2), batch.len);
    try std.testing.expect(batch.buffers[0].ptr == first[0..].ptr);
    try std.testing.expect(batch.buffers[1].ptr == second[0..].ptr);

    const result = try table.append(key, &first, device);
    try std.testing.expectEqualDeep(translation, result.resolved);
    try std.testing.expectEqual(@as(usize, 0), nic.len);

    table.table.getPtr(key).?.deadline = .zero;
    try std.testing.expect((try table.append(next_key, &first, device)) == .queued);
    table.table.getPtr(next_key).?.deadline = .zero;
    try std.testing.expect((try table.append(key, &second, device)) == .queued);

    try std.testing.expectEqual(@as(usize, 1), nic.len);
    try std.testing.expect(nic.released[0].ptr == first[0..].ptr);
    try std.testing.expect((try table.append(next_key, &first, device)) == .queued);
    try std.testing.expect(nic.released[1].ptr == second[0..].ptr);
    try std.testing.expectEqual(@as(usize, 1), table.queued);
    try std.testing.expectEqualDeep(IPv4FragmentTable.Stats{
        .entries_high_water = 1,
        .queued_high_water = 2,
        .batch_high_water = 2,
        .expired_packets = 1,
        .evicted_entries = 1,
        .evicted_packets = 1,
    }, table.stats);
}
