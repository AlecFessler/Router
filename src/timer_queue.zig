//! Scheduled callbacks run on one I/O thread. Producers own their timer nodes
//! and keep their contexts alive until the callback finishes or the queue stops.
const std = @import("std");

pub const TimerQueue = struct {
    pub const Timer = struct {
        callback: *const fn (*anyopaque) void,
        context: *anyopaque,
        deadline: std.Io.Timestamp = .zero,
        next: ?*Timer = null,
    };

    io: std.Io,
    mutex: std.Io.Mutex = .init,
    changed: std.Io.Event = .unset,
    first: ?*Timer = null,
    stopping: bool = false,

    /// Replace an existing deadline or remove the timer with null. A callback
    /// already taken by the worker can still run.
    pub fn schedule(self: *TimerQueue, timer: *Timer, deadline: ?std.Io.Timestamp) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping) return;

        const was_first = self.first == timer;
        var link = &self.first;
        while (link.*) |node| : (link = &node.next) {
            if (node != timer) continue;
            link.* = node.next;
            node.next = null;
            break;
        }

        if (deadline) |at| {
            timer.deadline = at;
            link = &self.first;
            while (link.*) |node| : (link = &node.next) {
                if (node.deadline.nanoseconds > at.nanoseconds) break;
            }
            timer.next = link.*;
            link.* = timer;
        }
        if (was_first or self.first == timer) self.changed.set(self.io);
    }

    pub fn stop(self: *TimerQueue) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.stopping = true;
        self.changed.set(self.io);
    }

    pub fn run(self: *TimerQueue) void {
        while (true) {
            self.mutex.lockUncancelable(self.io);
            if (self.stopping) {
                self.mutex.unlock(self.io);
                return;
            }
            const now = std.Io.Timestamp.now(self.io, .boot);
            if (self.first) |timer| {
                if (timer.deadline.nanoseconds <= now.nanoseconds) {
                    self.first = timer.next;
                    timer.next = null;
                    self.mutex.unlock(self.io);
                    timer.callback(timer.context);
                    continue;
                }
            }
            const deadline: std.Io.Timeout = if (self.first) |timer|
                .{ .deadline = timer.deadline.withClock(.boot) }
            else
                .none;
            self.changed.reset();
            self.mutex.unlock(self.io);
            self.changed.waitTimeout(self.io, deadline) catch |err| switch (err) {
                error.Timeout => {},
                error.Canceled => return,
            };
        }
    }
};

test "an earlier timer wakes the worker and can schedule the next callback" {
    const Context = struct {
        queue: *TimerQueue,
        done: std.Io.Event = .unset,
        count: usize = 0,
        timer: TimerQueue.Timer = undefined,

        fn callback(raw: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.count += 1;
            if (self.count == 1) {
                self.queue.schedule(&self.timer, .zero);
            } else {
                self.done.set(self.queue.io);
            }
        }
    };
    var queue: TimerQueue = .{ .io = std.testing.io };
    var context: Context = .{ .queue = &queue };
    context.timer = .{ .callback = Context.callback, .context = &context };
    const far = std.Io.Timestamp.now(queue.io, .boot).addDuration(.fromSeconds(60));
    queue.schedule(&context.timer, far);
    const worker = try std.Thread.spawn(.{}, TimerQueue.run, .{&queue});
    defer {
        queue.stop();
        worker.join();
    }
    queue.schedule(&context.timer, .zero);
    try context.done.waitTimeout(queue.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .boot } });
    try std.testing.expectEqual(@as(usize, 2), context.count);
}
