//! X550-T copper PHY power and Clause 45 autonegotiation.
const std = @import("std");
const Router = @import("router");

const Bar = Router.Nic.X550.Registers.Bar;

const driver_semaphore = 1;
const register_semaphore = 1 << 31;
const mdio_busy = 1 << 30;
const firmware_recovery = 1 << 5;
const low_power = 1 << 11;
const autoneg_enable = 1 << 12;
const autoneg_restart = 1 << 9;

const Mmd = enum(u5) {
    physical_medium = 1,
    autonegotiation = 7,
    vendor = 30,
};

const MdioOperation = enum(u2) {
    address = 0,
    write = 1,
    read = 3,
};

pub fn start(bar: Bar, io: std.Io) !void {
    const lan_id = (bar.read(.status) >> 2) & 3;
    if (lan_id > 1) return error.InvalidX550Port;
    const firmware = bar.read(.firmware_status);
    if (firmware & firmware_recovery != 0) return error.X550FirmwareRecovery;

    const phy_owner = @as(u32, 1) << @intCast(1 + lan_id);
    try takePhy(bar, io, phy_owner);
    defer releasePhy(bar, io, phy_owner);
    try std.Io.sleep(io, .fromMilliseconds(5), .boot);

    const preferred_address: u5 = @intCast(lan_id);
    var found: ?u5 = null;
    // Try the LAN ID first, then check the other Clause 45 addresses as ixgbe does.
    for (0..32) |offset| {
        const address = preferred_address +% @as(u5, @intCast(offset));
        const id = try read(bar, io, address, .physical_medium, 2);
        if (id != 0x0154) continue;
        const model = try read(bar, io, address, .physical_medium, 3);
        if (model & 0xfff0 != 0x0220) continue;
        found = address;
        std.log.scoped(.x550).info("MAC LAN ID {d} found copper PHY at MDIO address {d} (ID {x:0>4}:{x:0>4})", .{
            lan_id, address, id, model,
        });
        break;
    }
    const address = found orelse return error.X550CopperPhyNotFound;

    const power = try read(bar, io, address, .vendor, 0);
    if (power & low_power != 0)
        try write(bar, io, address, .vendor, 0, power & ~@as(u16, low_power));

    // Retain the PHY's provisioned speed advertisements and honor firmware's link veto.
    if (bar.read(.manageability_control) & 1 == 0) {
        const control = try read(bar, io, address, .autonegotiation, 0);
        try write(bar, io, address, .autonegotiation, 0, control | autoneg_enable | autoneg_restart);
    }
}

fn takePhy(bar: Bar, io: std.Io, mask: u32) !void {
    const deadline = std.Io.Timestamp.now(io, .boot).addDuration(.fromSeconds(1));
    while (true) {
        try lockRegisters(bar, io);
        const ownership = bar.read(.firmware_semaphore);
        const available = ownership & (mask | (mask << 5)) == 0;
        if (available) bar.write(.firmware_semaphore, ownership | mask);
        unlockRegisters(bar);
        if (available) return;
        if (deadline.untilNow(io, .boot).toNanoseconds() >= 0) return error.X550PhyBusy;
        try std.Io.sleep(io, .fromMilliseconds(5), .boot);
    }
}

fn lockRegisters(bar: Bar, io: std.Io) !void {
    // Reading a clear semaphore claims it in hardware.
    try bar.wait(io, .software_semaphore, driver_semaphore, 0, 100);
    errdefer {
        bar.modify(.software_semaphore, driver_semaphore, 0);
        bar.flush();
    }
    try bar.wait(io, .firmware_semaphore, register_semaphore, 0, 100);
}

fn releasePhy(bar: Bar, io: std.Io, mask: u32) void {
    lockRegisters(bar, io) catch |err| {
        std.log.scoped(.x550).warn("releasing PHY semaphore: {t}", .{err});
        return;
    };
    bar.modify(.firmware_semaphore, mask, 0);
    unlockRegisters(bar);
}

fn unlockRegisters(bar: Bar) void {
    bar.modify(.firmware_semaphore, register_semaphore, 0);
    bar.modify(.software_semaphore, driver_semaphore, 0);
    bar.flush();
}

fn command(bar: Bar, io: std.Io, address: u5, mmd: Mmd, register: u16, op: MdioOperation) !void {
    bar.write(.mdio_command, mdio_busy |
        (@as(u32, @intFromEnum(op)) << 26) |
        (@as(u32, address) << 21) |
        (@as(u32, @intFromEnum(mmd)) << 16) |
        register);
    try bar.wait(io, .mdio_command, mdio_busy, 0, 20);
}

fn read(bar: Bar, io: std.Io, address: u5, mmd: Mmd, register: u16) !u16 {
    try bar.wait(io, .mdio_command, mdio_busy, 0, 20);
    try command(bar, io, address, mmd, register, .address);
    try command(bar, io, address, mmd, register, .read);
    return @truncate(bar.read(.mdio_data) >> 16);
}

fn write(bar: Bar, io: std.Io, address: u5, mmd: Mmd, register: u16, value: u16) !void {
    try bar.wait(io, .mdio_command, mdio_busy, 0, 20);
    try command(bar, io, address, mmd, register, .address);
    bar.write(.mdio_data, value);
    try command(bar, io, address, mmd, register, .write);
}
