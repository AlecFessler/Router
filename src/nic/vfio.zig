//! VFIO Type1 DMA mapping for two PCI functions in separate IOMMU groups.
const std = @import("std");

const linux = std.os.linux;

const Command = enum(u32) {
    get_api_version = 0x3b64,
    check_extension = 0x3b65,
    set_iommu = 0x3b66,
    group_status = 0x3b67,
    group_attach = 0x3b68,
    group_detach = 0x3b69,
    device_fd = 0x3b6a,
    device_info = 0x3b6b,
    region_info = 0x3b6c,
    set_irqs = 0x3b6e,
    device_reset = 0x3b6f,
    map_dma = 0x3b71,
    unmap_dma = 0x3b72,
};
const type1_v2 = 3;
const msix_irq_index = 2;
const irq_data_none = 1;
const irq_data_eventfd = 1 << 2;
const irq_action_trigger = 1 << 5;
const dma_cache_coherent = 4;
const pci_config_region = 7;
const pci_command_offset = 4;
const pci_command_memory = 1 << 1;
const pci_command_master = 1 << 2;
const group_viable = 1;
const device_reset_supported = 1;
const device_is_pci = 1 << 1;
const bar0_bytes = 0x12000; // spans the MAC, queue and firmware semaphore registers
const region_access = 0b111; // readable, writable, mappable
pub const dma_base: u64 = 0x1_0000_0000;

const GroupStatus = extern struct {
    size: u32 = @sizeOf(GroupStatus),
    flags: u32 = 0,
};
const DeviceInfo = extern struct {
    size: u32 = @sizeOf(DeviceInfo),
    flags: u32 = 0,
    regions: u32 = 0,
    irqs: u32 = 0,
};
const Region = extern struct {
    size: u32 = @sizeOf(Region),
    flags: u32 = 0,
    index: u32,
    cap_offset: u32 = 0,
    length: u64 = 0,
    offset: u64 = 0,
};
const MapDma = extern struct {
    size: u32 = @sizeOf(MapDma),
    flags: u32 = 0b11, // device read and write
    vaddr: u64,
    iova: u64 = dma_base,
    length: u64,
};
const UnmapDma = extern struct {
    size: u32 = @sizeOf(UnmapDma),
    flags: u32 = 0,
    iova: u64 = dma_base,
    length: u64,
};

const IrqSet = extern struct {
    size: u32 = @sizeOf(IrqSet),
    flags: u32,
    index: u32 = msix_irq_index,
    start: u32 = 0,
    count: u32,
};

const IrqEvent = extern struct {
    request: IrqSet,
    event: i32,
};

pub const Device = struct {
    fd: i32 = -1,
    irq_event: i32 = -1,
    group: i32 = -1,
    attached: bool = false,
    config_offset: i64 = 0,
    bar: ?[]align(std.heap.page_size_min) u8 = null,
    mastering: bool = false,
    restore_command: u16 = 0,

    fn openGroup(self: *Device, container: *i32, bdf: [:0]const u8) !void {
        if (bdf.len != 12 or bdf[4] != ':' or bdf[7] != ':' or bdf[10] != '.')
            return error.InvalidPciAddress;
        for (bdf, 0..) |c, i| {
            if (i != 4 and i != 7 and i != 10 and !std.ascii.isHex(c))
                return error.InvalidPciAddress;
        }

        var sys_path: [80]u8 = undefined;
        const link = try std.fmt.bufPrintZ(&sys_path, "/sys/bus/pci/devices/{s}/iommu_group", .{bdf});
        var target: [128]u8 = undefined;
        const count = try result(linux.readlinkat(linux.AT.FDCWD, link, &target, target.len));
        if (count == target.len) return error.InvalidIommuGroup;
        const group = try std.fmt.parseInt(u32, std.fs.path.basename(target[0..count]), 10);

        var dev_path: [32]u8 = undefined;
        const path = try std.fmt.bufPrintZ(&dev_path, "/dev/vfio/{d}", .{group});
        self.group = try open(path);
        var status: GroupStatus = .{};
        _ = try ioctl(self.group, .group_status, @intFromPtr(&status));
        if (status.flags & group_viable == 0) return error.VfioGroupUnavailable;
        _ = try ioctl(self.group, .group_attach, @intFromPtr(container));
        self.attached = true;
    }

    fn openDevice(self: *Device, bdf: [:0]const u8) !void {
        self.fd = @intCast(try ioctl(self.group, .device_fd, @intFromPtr(bdf.ptr)));
        var info: DeviceInfo = .{};
        _ = try ioctl(self.fd, .device_info, @intFromPtr(&info));
        if (info.flags & device_is_pci == 0 or info.regions <= pci_config_region)
            return error.ExpectedPciDevice;
        if (info.flags & device_reset_supported == 0) return error.VfioResetUnavailable;
        var config: Region = .{ .index = pci_config_region };
        _ = try ioctl(self.fd, .region_info, @intFromPtr(&config));
        if (config.flags & 0b11 != 0b11 or config.length < 6)
            return error.InvalidPciConfigRegion;
        self.config_offset = std.math.cast(i64, config.offset) orelse return error.InvalidPciConfigRegion;
        var id: [4]u8 = undefined;
        if (try result(linux.pread(self.fd, &id, id.len, self.config_offset)) != id.len)
            return error.ShortPciConfigRead;
        // The X550-T2 copper physical function. Management ports are excluded.
        if (std.mem.readInt(u16, id[0..2], .little) != 0x8086 or
            std.mem.readInt(u16, id[2..4], .little) != 0x1563)
            return error.ExpectedIntelX550;
        _ = try ioctl(self.fd, .device_reset, 0);

        var region: Region = .{ .index = 0 };
        _ = try ioctl(self.fd, .region_info, @intFromPtr(&region));
        if (region.flags & region_access != region_access or region.length < bar0_bytes)
            return error.InvalidX550Bar;
        const offset = std.math.cast(i64, region.offset) orelse return error.InvalidX550Bar;
        self.bar = try mmap(bar0_bytes, self.fd, offset);
    }

    pub fn enableDma(self: *Device) !void {
        var command: [2]u8 = undefined;
        const offset = self.config_offset + pci_command_offset;
        if (try result(linux.pread(self.fd, &command, command.len, offset)) != command.len)
            return error.ShortPciConfigRead;
        self.restore_command = std.mem.readInt(u16, &command, .little) & ~@as(u16, pci_command_master);
        // Mark before attempting the write so a partial failure still disables DMA.
        self.mastering = true;
        try self.writeCommand(self.restore_command | pci_command_memory | pci_command_master);
    }

    pub fn enableInterrupt(self: *Device) !i32 {
        const event: i32 = @intCast(try result(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC)));
        errdefer _ = linux.close(event);

        var request: IrqEvent = .{
            .request = .{
                .size = @sizeOf(IrqEvent),
                .flags = irq_data_eventfd | irq_action_trigger,
                .count = 1,
            },
            .event = event,
        };
        _ = try ioctl(self.fd, .set_irqs, @intFromPtr(&request));
        self.irq_event = event;
        return event;
    }

    fn writeCommand(self: Device, command: u16) !void {
        var bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &bytes, command, .little);
        if (try result(linux.pwrite(self.fd, &bytes, bytes.len, self.config_offset + pci_command_offset)) != bytes.len)
            return error.ShortPciConfigWrite;
    }

    fn closeDevice(self: *Device) void {
        if (self.fd < 0) return;
        if (self.irq_event >= 0) {
            var request: IrqSet = .{ .flags = irq_data_none | irq_action_trigger, .count = 0 };
            _ = ioctl(self.fd, .set_irqs, @intFromPtr(&request)) catch |err| blk: {
                std.log.scoped(.vfio).warn("disabling MSI-X: {t}", .{err});
                break :blk 0;
            };
            _ = linux.close(self.irq_event);
        }
        if (self.mastering) {
            self.writeCommand(self.restore_command) catch |err|
                std.log.scoped(.vfio).warn("disabling PCI bus mastering: {t}", .{err});
            _ = ioctl(self.fd, .device_reset, 0) catch |err| blk: {
                std.log.scoped(.vfio).warn("resetting PCI function: {t}", .{err});
                break :blk 0;
            };
        }
        if (self.bar) |bar| _ = linux.munmap(bar.ptr, bar.len);
        _ = linux.close(self.fd);
    }
};

pub const Vfio = struct {
    container: i32,
    devices: [2]Device = @splat(.{}),
    dma: ?[]align(std.heap.page_size_min) u8 = null,
    mapped: bool = false,

    pub fn init(bdf: [2][:0]const u8, dma_size: usize) !Vfio {
        if (std.mem.eql(u8, bdf[0], bdf[1])) return error.ExpectedDistinctPciFunctions;
        var self: Vfio = .{ .container = try open("/dev/vfio/vfio") };
        errdefer self.deinit();
        if (try ioctl(self.container, .get_api_version, 0) != 0)
            return error.UnsupportedVfioApi;
        if (try ioctl(self.container, .check_extension, type1_v2) == 0)
            return error.IommuUnavailable;

        for (&self.devices, bdf) |*device, address| try device.openGroup(&self.container, address);
        _ = try ioctl(self.container, .set_iommu, type1_v2);
        if (try ioctl(self.container, .check_extension, dma_cache_coherent) == 0)
            return error.NonCoherentDma;

        for (&self.devices, bdf) |*device, address| try device.openDevice(address);
        self.dma = try mmap(dma_size, -1, 0);
        const map: MapDma = .{ .vaddr = @intFromPtr(self.dma.?.ptr), .length = dma_size };
        _ = try ioctl(self.container, .map_dma, @intFromPtr(&map));
        self.mapped = true;
        return self;
    }

    pub fn deinit(self: *Vfio) void {
        for (&self.devices) |*device| device.closeDevice();
        if (self.mapped) {
            var unmap: UnmapDma = .{ .length = self.dma.?.len };
            if (ioctl(self.container, .unmap_dma, @intFromPtr(&unmap))) |_| {
                if (unmap.length != self.dma.?.len)
                    std.log.scoped(.vfio).warn("partial DMA unmap: {d} bytes", .{unmap.length});
            } else |err| {
                std.log.scoped(.vfio).warn("unmapping DMA: {t}", .{err});
            }
        }
        for (self.devices) |device| {
            if (device.attached) _ = linux.ioctl(device.group, @intFromEnum(Command.group_detach), 0);
            if (device.group >= 0) _ = linux.close(device.group);
        }
        _ = linux.close(self.container);
        if (self.dma) |dma| _ = linux.munmap(dma.ptr, dma.len);
    }
};

fn open(path: [:0]const u8) !i32 {
    return @intCast(try result(linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0)));
}

fn mmap(length: usize, fd: i32, offset: i64) ![]align(std.heap.page_size_min) u8 {
    const flags: linux.MAP = if (fd < 0) .{ .TYPE = .PRIVATE, .ANONYMOUS = true } else .{ .TYPE = .SHARED };
    const address = try result(linux.mmap(null, length, .{ .READ = true, .WRITE = true }, flags, fd, offset));
    const bytes: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(address);
    return bytes[0..length];
}

fn ioctl(fd: i32, command: Command, argument: usize) !usize {
    return result(linux.ioctl(fd, @intFromEnum(command), argument));
}

fn result(rc: usize) !usize {
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .ACCES, .PERM => error.AccessDenied,
        .BUSY => error.VfioBusy,
        .NOENT, .NODEV => error.VfioDeviceUnavailable,
        .NOMEM => error.OutOfMemory,
        else => |err| std.posix.unexpectedErrno(err),
    };
}
