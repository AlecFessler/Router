//! Runtime router configuration and the RX-buffer capacity invariant.

const std = @import("std");
const Router = @import("router");
const ArpWaitersTable = Router.Tables.ArpWaitersTable.ArpWaitersTable;
const IPv4FragmentTable = Router.Tables.IPv4FragmentTable.IPv4FragmentTable;

pub const Config = struct {
    lan_rx_buffer_count: usize = 0,
    wan_rx_buffer_count: usize = 0,
    shared_nic_buffer_count: ?usize = null,
    tx_queue_capacity: usize = 1024,
    hardware_tx_buffer_count: ?usize = null,
    timer_buffer_count: usize = 0,

    fragment_capacity: u32 = 127,
    arp_waiters_capacity: usize = 127,
    arp_capacity: u32 = 256,
    nat_capacity: u32 = 16_384,
    arp_ttl_seconds: u32 = 300,
    arp_waiters_timeout_seconds: u32 = 2,
    fragment_timeout_seconds: u32 = 30,

    // Reassembly can hold the ingress frame while emitting a fragment and
    // allocating an ARP request for that fragment.
    pub const transient_buffers: usize = 3;

    pub fn fragmentBuffers(self: Config) !usize {
        return std.math.mul(usize, self.fragment_capacity, IPv4FragmentTable.MAX_PENDING_FRAGMENTS);
    }

    /// RX descriptors already have their own posted buffers in a shared NIC.
    pub fn requiredSharedNicBuffers(self: Config) !usize {
        const tx = self.hardware_tx_buffer_count orelse try std.math.mul(usize, 2, self.tx_queue_capacity);
        if (tx == 0) return error.InvalidConfig;

        const per_worker = try std.math.add(usize, try self.fragmentBuffers(), transient_buffers);
        const workers = try std.math.mul(usize, 2, per_worker);
        const held = try std.math.add(usize, workers, ArpWaitersTable.buffer_capacity);
        const needed = try std.math.add(usize, tx, held);
        return std.math.add(usize, needed, self.timer_buffer_count);
    }

    pub fn validate(self: Config) !void {
        if (self.fragment_capacity == 0 or
            self.arp_waiters_capacity == 0 or
            self.arp_capacity == 0 or
            self.nat_capacity == 0)
            return error.InvalidConfig;

        if (self.arp_ttl_seconds == 0 or
            self.arp_waiters_timeout_seconds == 0 or
            self.fragment_timeout_seconds == 0)
            return error.InvalidTimeout;

        if (self.shared_nic_buffer_count) |available| {
            if (try self.requiredSharedNicBuffers() > available) return error.InsufficientSharedNicBuffers;
            return;
        }

        const needed = try std.math.add(
            usize,
            try std.math.add(usize, try self.fragmentBuffers(), ArpWaitersTable.buffer_capacity),
            transient_buffers,
        );
        if (needed > self.lan_rx_buffer_count) return error.InsufficientLanRxBuffers;
        if (needed > self.wan_rx_buffer_count) return error.InsufficientWanRxBuffers;
    }
};

const ConfigFile = struct {
    shared_nic_buffer_count: ?usize = null,
    tx_queue_capacity: ?usize = null,
    fragment_capacity: ?u32 = null,
    arp_waiters_capacity: ?usize = null,
    arp_capacity: ?u32 = null,
    nat_capacity: ?u32 = null,
    arp_ttl_seconds: ?u32 = null,
    arp_waiters_timeout_seconds: ?u32 = null,
    fragment_timeout_seconds: ?u32 = null,
};

pub fn load(
    alloc: std.mem.Allocator,
    io: std.Io,
    path: ?[]const u8,
    base: Config,
) !Config {
    const file = path orelse return base;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, file, alloc, .limited(64 * 1024));
    defer alloc.free(bytes);

    var parsed = try std.json.parseFromSlice(ConfigFile, alloc, bytes, .{
        .ignore_unknown_fields = true,
    });
    defer parsed.deinit();

    return .{
        .lan_rx_buffer_count = base.lan_rx_buffer_count,
        .wan_rx_buffer_count = base.wan_rx_buffer_count,
        .shared_nic_buffer_count = if (base.shared_nic_buffer_count) |count|
            parsed.value.shared_nic_buffer_count orelse count
        else
            null,
        .tx_queue_capacity = parsed.value.tx_queue_capacity orelse base.tx_queue_capacity,
        .hardware_tx_buffer_count = base.hardware_tx_buffer_count,
        .timer_buffer_count = base.timer_buffer_count,
        .fragment_capacity = parsed.value.fragment_capacity orelse base.fragment_capacity,
        .arp_waiters_capacity = parsed.value.arp_waiters_capacity orelse base.arp_waiters_capacity,
        .arp_capacity = parsed.value.arp_capacity orelse base.arp_capacity,
        .nat_capacity = parsed.value.nat_capacity orelse base.nat_capacity,
        .arp_ttl_seconds = parsed.value.arp_ttl_seconds orelse base.arp_ttl_seconds,
        .arp_waiters_timeout_seconds = parsed.value.arp_waiters_timeout_seconds orelse base.arp_waiters_timeout_seconds,
        .fragment_timeout_seconds = parsed.value.fragment_timeout_seconds orelse base.fragment_timeout_seconds,
    };
}

test "default capacities fit a 4096-buffer RX ring" {
    const cfg: Config = .{
        .lan_rx_buffer_count = 4096,
        .wan_rx_buffer_count = 4096,
    };
    try cfg.validate();
}

test "over-capacity table settings are rejected at startup" {
    const cfg: Config = .{
        .lan_rx_buffer_count = 4096,
        .wan_rx_buffer_count = 4096,
        .fragment_capacity = 256,
        .arp_waiters_capacity = 256,
    };
    try std.testing.expectError(error.InsufficientLanRxBuffers, cfg.validate());
}

test "load reads JSON and keeps defaults for missing fields" {
    const path = "zig-router-config-test.json";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = path,
        .data = "{\"fragment_capacity\": 64, \"arp_ttl_seconds\": 60}",
    });
    defer std.Io.Dir.cwd().deleteFile(std.testing.io, path) catch {};

    const base: Config = .{
        .lan_rx_buffer_count = 4096,
        .wan_rx_buffer_count = 4096,
    };
    const cfg = try load(std.testing.allocator, std.testing.io, path, base);
    try std.testing.expectEqual(@as(u32, 64), cfg.fragment_capacity);
    try std.testing.expectEqual(@as(u32, 60), cfg.arp_ttl_seconds);
    try std.testing.expectEqual(base.arp_waiters_capacity, cfg.arp_waiters_capacity);
}

test "shared NIC budget charges both TX rings to the same packet pool" {
    var cfg: Config = .{ .shared_nic_buffer_count = 8166 };
    try cfg.validate();
    cfg.shared_nic_buffer_count = 8165;
    try std.testing.expectError(error.InsufficientSharedNicBuffers, cfg.validate());

    cfg.shared_nic_buffer_count = 8192;
    cfg.tx_queue_capacity = 2048;
    try std.testing.expectError(error.InsufficientSharedNicBuffers, cfg.validate());
    cfg.shared_nic_buffer_count = 10_214;
    try cfg.validate();
    cfg.tx_queue_capacity = 0;
    try std.testing.expectError(error.InvalidConfig, cfg.validate());
}

test "shared NIC budget uses the combined hardware TX capacities" {
    var cfg: Config = .{
        .shared_nic_buffer_count = 0,
        .hardware_tx_buffer_count = 4095 + 63,
    };
    const needed = try cfg.requiredSharedNicBuffers();
    try std.testing.expectEqual(10_276, needed);
    cfg.shared_nic_buffer_count = needed;
    try cfg.validate();
    cfg.shared_nic_buffer_count = needed - 1;
    try std.testing.expectError(error.InsufficientSharedNicBuffers, cfg.validate());
}
