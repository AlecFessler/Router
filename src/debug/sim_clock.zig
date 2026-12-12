const std = @import("std");
const Router = @import("router");

const Sim = Router.Nic.Simulation;

pub const Entropy = struct {
    word: u32 = 0x12345678,

    pub fn fill(self: *Entropy, buffer: []u8) void {
        for (buffer, 0..) |*byte, i| byte.* = std.mem.asBytes(&self.word)[i % 4];
        self.word +%= 1;
    }
};
threadlocal var entropy: Entropy = .{};

pub fn resetWorker() void {
    entropy = .{};
}

fn random(_: ?*anyopaque, buffer: []u8) void {
    // Each worker has its own deterministic source of DHCP transaction IDs and probe jitter.
    entropy.fill(buffer);
}

fn now(_: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
    return .fromNanoseconds(100 * std.time.ns_per_s + @as(i96, Sim.phase) * std.time.ns_per_ms);
}

pub fn vtable(io: std.Io) std.Io.VTable {
    var v = io.vtable.*;
    v.now = now;
    v.random = random;
    return v;
}
