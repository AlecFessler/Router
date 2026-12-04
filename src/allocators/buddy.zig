//! ARP waiter queues are usually tiny, but an occasional burst can leave
//! hundreds of frames waiting on one neighbor. In 24 hours of production logs,
//! 32,554 ARP learns had no queued frames. Of 2,280 actual waits, 1,723 needed
//! one slot and 32 exceeded the old 16-slot limit. One LAN neighbor answered
//! with 298 frames having arrived during the wait. Two waits saw more than 512
//! arrivals (569 and 574), and both timed out. Reconstructing the queues from
//! the log, peak simultaneous demand was 1,025 slots after rounding each queue
//! up to a power of two.
//!
//! A queue starts with one slot and doubles only when full, so a neighbor with
//! no wait uses no slots and a burst can grow to the next power of two. For
//! the observed traffic, 1,024 is the first power of two that covers the
//! largest queue. Two such blocks give the pool 2,048 slots, above the
//! observed peak of 1,025 slots. First fit searches from the front at the
//! requested block size, packing small allocations toward the front and keeping
//! the second large block available while requests still fit in the first.
//!
//! Queues give their slots back as soon as they drain or expire. One occupancy
//! bitmap handles those frequent frees. A larger aligned block is available as
//! soon as all its slots are free. All storage is reserved at startup, and
//! growing a queue moves only frame slices if it cannot grow in place.

const std = @import("std");

pub fn Buddy(comptime T: type) type {
    return struct {
        const Self = @This();
        const Resize = enum { double, half };

        slots: []T,
        occupied: []u64,
        max_block_capacity: usize,

        pub fn init(allocator: std.mem.Allocator, max_block_capacity: usize, block_count: usize) !Self {
            if (max_block_capacity == 0 or !std.math.isPowerOfTwo(max_block_capacity) or block_count == 0)
                return error.InvalidBuddyCapacity;

            const capacity = try std.math.mul(usize, max_block_capacity, block_count);
            const slots = try allocator.alloc(T, capacity);
            errdefer allocator.free(slots);

            const occupied = try allocator.alloc(u64, std.math.divCeil(usize, capacity, 64) catch unreachable);
            @memset(occupied, 0);
            return .{ .slots = slots, .occupied = occupied, .max_block_capacity = max_block_capacity };
        }

        pub fn deinit(self: Self, allocator: std.mem.Allocator) void {
            for (self.occupied) |word| std.debug.assert(word == 0);
            allocator.free(self.occupied);
            allocator.free(self.slots);
        }

        pub fn alloc(self: Self, size: usize) ?[]T {
            std.debug.assert(std.math.isPowerOfTwo(size));
            if (size > self.max_block_capacity) return null;

            var index: usize = 0;
            while (index < self.slots.len) : (index += size) {
                if (!self.isFree(index, size)) continue;
                self.mark(index, size, true);
                return self.slots[index..][0..size];
            }

            return null;
        }

        pub fn free(self: Self, buffer: []T) void {
            self.mark(buffer.ptr - self.slots.ptr, buffer.len, false);
        }

        /// Shrinking keeps the first half. A failed resize leaves the original allocation intact.
        pub fn resize(self: Self, buffer: []T, direction: Resize) ?[]T {
            const size = buffer.len;
            const index = buffer.ptr - self.slots.ptr;

            switch (direction) {
                .half => {
                    if (size == 1) return null;
                    self.free(buffer[size / 2 ..]);
                    return buffer[0 .. size / 2];
                },
                .double => {
                    if (size >= self.max_block_capacity) return null;

                    const new_size = 2 * size;
                    if (index % new_size == 0 and self.isFree(index + size, size)) {
                        self.mark(index + size, size, true);
                        return self.slots[index..][0..new_size];
                    }

                    const larger = self.alloc(new_size) orelse return null;
                    @memcpy(larger[0..size], buffer);
                    self.free(buffer);
                    return larger;
                },
            }
        }

        fn mask(index: usize, size: usize) u64 {
            if (size >= 64) return std.math.maxInt(u64);
            return ((@as(u64, 1) << @as(u6, @intCast(size))) - 1) << @as(u6, @truncate(index));
        }

        fn isFree(self: Self, index: usize, size: usize) bool {
            const bits = mask(index, size);
            for (self.occupied[index / 64 .. (index + size - 1) / 64 + 1]) |word| {
                if (word & bits != 0) return false;
            }
            return true;
        }

        fn mark(self: Self, index: usize, size: usize, in_use: bool) void {
            const bits = mask(index, size);
            for (self.occupied[index / 64 .. (index + size - 1) / 64 + 1]) |*word| {
                if (in_use) {
                    word.* |= bits;
                } else {
                    word.* &= ~bits;
                }
            }
        }
    };
}

test "small blocks pack into the first root and free buddies coalesce" {
    const buddy = try Buddy(u8).init(std.testing.allocator, 1024, 2);
    defer buddy.deinit(std.testing.allocator);

    var first = buddy.alloc(1).?;
    const second = buddy.alloc(1).?;
    const large = buddy.alloc(1024).?;
    try std.testing.expectEqual(buddy.slots.ptr, first.ptr);
    try std.testing.expectEqual(buddy.slots[1024..].ptr, large.ptr);
    first[0] = 42;
    const moved = buddy.resize(first, .double).?;
    try std.testing.expectEqual(@as(u8, 42), moved[0]);
    buddy.free(moved);
    first = buddy.alloc(1).?;
    try std.testing.expect(buddy.alloc(1024) == null);

    buddy.free(second);
    while (first.len < 1024) first = buddy.resize(first, .double).?;
    try std.testing.expect(buddy.resize(first, .double) == null);

    const small = buddy.resize(first, .half).?;
    const released = buddy.alloc(512).?;
    try std.testing.expectEqual(first[512..].ptr, released.ptr);
    buddy.free(released);
    buddy.free(small);
    buddy.free(large);
}

test "init rejects invalid arena dimensions and frees storage if bitmap allocation fails" {
    const Arena = Buddy(u8);
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidBuddyCapacity, Arena.init(allocator, 0, 2));
    try std.testing.expectError(error.InvalidBuddyCapacity, Arena.init(allocator, 3, 2));
    try std.testing.expectError(error.InvalidBuddyCapacity, Arena.init(allocator, 8, 0));
    try std.testing.expectError(error.Overflow, Arena.init(allocator, 2, std.math.maxInt(usize)));

    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 1 });
    try std.testing.expectError(error.OutOfMemory, Arena.init(failing.allocator(), 8, 1));
}

test "first fit respects bitmap word boundaries and the end of a partial word" {
    const buddy = try Buddy(u8).init(std.testing.allocator, 32, 3);
    defer buddy.deinit(std.testing.allocator);

    const first = buddy.alloc(32).?;
    const middle = buddy.alloc(32).?;
    const last = buddy.alloc(32).?;
    try std.testing.expectEqual(first.ptr + 32, middle.ptr);
    try std.testing.expectEqual(first.ptr + 64, last.ptr);
    try std.testing.expect(buddy.alloc(1) == null);
    try std.testing.expect(buddy.alloc(64) == null);

    buddy.free(middle);
    var singles: [32][]u8 = undefined;
    for (&singles, 0..) |*slot, i| {
        slot.* = buddy.alloc(1).?;
        try std.testing.expectEqual(middle.ptr + i, slot.ptr);
    }
    try std.testing.expect(buddy.alloc(1) == null);

    for (singles) |slot| buddy.free(slot);
    const reused = buddy.alloc(32).?;
    try std.testing.expectEqual(middle.ptr, reused.ptr);
    buddy.free(reused);
    buddy.free(first);
    buddy.free(last);
}

test "an occupied second word prevents reuse of a multiword block" {
    const buddy = try Buddy(u8).init(std.testing.allocator, 128, 2);
    defer buddy.deinit(std.testing.allocator);

    const low = buddy.alloc(64).?;
    const high = buddy.alloc(64).?;
    buddy.free(low);

    const other_root = buddy.alloc(128).?;
    defer buddy.free(other_root);
    try std.testing.expectEqual(high.ptr + 64, other_root.ptr);
    try std.testing.expect(buddy.alloc(128) == null);

    buddy.free(high);
    const first_root = buddy.alloc(128).?;
    defer buddy.free(first_root);
    try std.testing.expectEqual(low.ptr, first_root.ptr);
}

test "adjacent free blocks must be aligned buddies to satisfy a larger allocation" {
    const buddy = try Buddy(u8).init(std.testing.allocator, 8, 1);
    defer buddy.deinit(std.testing.allocator);

    const first = buddy.alloc(2).?;
    const left = buddy.alloc(2).?;
    const right = buddy.alloc(2).?;
    const last = buddy.alloc(2).?;
    defer buddy.free(last);
    buddy.free(left);
    buddy.free(right);
    try std.testing.expect(buddy.alloc(4) == null);

    buddy.free(first);
    const merged = buddy.alloc(4).?;
    defer buddy.free(merged);
    try std.testing.expectEqual(first.ptr, merged.ptr);
}

test "resize failure preserves contents and ownership and shrinking returns the tail" {
    const buddy = try Buddy(u16).init(std.testing.allocator, 4, 1);
    defer buddy.deinit(std.testing.allocator);

    const blocker = buddy.alloc(2).?;
    const data = buddy.alloc(2).?;
    data[0..2].* = .{ 0x1234, 0x5678 };
    try std.testing.expect(buddy.resize(data, .double) == null);
    try std.testing.expect(buddy.alloc(1) == null);
    try std.testing.expectEqualSlices(u16, &.{ 0x1234, 0x5678 }, data);

    const prefix = buddy.resize(data, .half).?;
    defer buddy.free(prefix);
    try std.testing.expectEqual(data.ptr, prefix.ptr);
    try std.testing.expectEqualSlices(u16, &.{0x1234}, prefix);
    try std.testing.expect(buddy.resize(prefix, .half) == null);

    const tail = buddy.alloc(1).?;
    defer buddy.free(tail);
    try std.testing.expectEqual(data.ptr + 1, tail.ptr);
    buddy.free(blocker);
}
