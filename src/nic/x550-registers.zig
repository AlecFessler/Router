//! X550 BAR0 registers used by the queue-zero polling backend.
const std = @import("std");

pub const Register = enum(u32) {
    status = 0x00008,
    control_extended = 0x00018,
    interrupt_auto_clear = 0x00810,
    interrupt_throttle0 = 0x00820,
    interrupt_mask_clear = 0x00888,
    interrupt_control = 0x00898,
    interrupt_vector0 = 0x00900,
    extended_mask_set0 = 0x00aa0,
    extended_mask_clear0 = 0x00ab0,
    extended_mask_clear1 = 0x00ab4,
    extended_auto_mask0 = 0x00ad0,
    rx_base_low = 0x01000,
    rx_base_high = 0x01004,
    rx_ring_bytes = 0x01008,
    rx_head = 0x01010,
    rx_tail = 0x01018,
    rx_queue_control = 0x01028,
    rx_coalescing = 0x0102c,
    rx_queue_drops = 0x01430,
    rx_buffer_control = 0x02100,
    rx_dma_control = 0x02f00,
    rx_control = 0x03000,
    flow_control_pause_time = 0x03200,
    flow_control_low_water = 0x03220,
    flow_control_high_water = 0x03260,
    flow_control_refresh = 0x032a0,
    rx_packet_buffer = 0x03c00,
    tx_flow_control = 0x03d00,
    missed_packets = 0x03fa0,
    mac_control = 0x04240,
    mdio_command = 0x0425c,
    mdio_data = 0x04260,
    max_frame = 0x04268,
    rx_flow_control = 0x04294,
    link_status = 0x042a4,
    manageability_control = 0x042d0,
    tx_arbiter = 0x04900,
    tx_packet_threshold = 0x04950,
    tx_dma_control = 0x04a80,
    rx_filter_control = 0x05008,
    receive_filter = 0x05080,
    station_low = 0x05400,
    station_high = 0x05404,
    rx_queue_selection = 0x05818,
    tx_base_low = 0x06000,
    tx_base_high = 0x06004,
    tx_ring_bytes = 0x06008,
    tx_head = 0x06010,
    tx_tail = 0x06018,
    tx_queue_control = 0x06028,
    tx_queue_selection = 0x08120,
    tx_packet_buffer = 0x0cc00,
    nvm_control = 0x10010,
    software_semaphore = 0x10140,
    firmware_status = 0x10148,
    firmware_semaphore = 0x10160,
};

pub const Bar = struct {
    words: [*]volatile u32,

    pub fn init(bytes: []align(std.heap.page_size_min) u8) Bar {
        return .{ .words = @ptrCast(bytes.ptr) };
    }

    pub fn read(self: Bar, reg: Register) u32 {
        return self.words[@intFromEnum(reg) / 4];
    }

    pub fn write(self: Bar, reg: Register, value: u32) void {
        // Coherent x86 DMA and uncached PCI MMIO. Publish descriptors before doorbells.
        asm volatile ("" ::: .{ .memory = true });
        self.words[@intFromEnum(reg) / 4] = value;
    }

    pub fn modify(self: Bar, reg: Register, clear: u32, set: u32) void {
        self.write(reg, (self.read(reg) & ~clear) | set);
    }

    pub fn flush(self: Bar) void {
        _ = self.read(.status);
    }

    pub fn wait(self: Bar, io: std.Io, reg: Register, mask: u32, value: u32, ms: i64) !void {
        const deadline = std.Io.Timestamp.now(io, .boot).addDuration(.fromMilliseconds(ms));
        while (self.read(reg) & mask != value) {
            if (deadline.untilNow(io, .boot).toNanoseconds() >= 0) {
                std.log.scoped(.x550).warn("register {t} did not reach {x} (mask {x})", .{ reg, value, mask });
                return error.X550RegisterTimeout;
            }
            try std.Io.sleep(io, .fromMilliseconds(1), .boot);
        }
    }
};
