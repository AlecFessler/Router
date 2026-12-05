const std = @import("std");
const Router = @import("router");

const ArpTable = Router.Tables.ArpTable.ArpTable;
const ArpWaitersTable = Router.Tables.ArpWaitersTable.ArpWaitersTable;
const DHCPv4Lease = Router.Protocols.DHCPv4.DHCPv4Lease;
const DhcpTable = Router.Tables.DhcpTable.DhcpTable;
const IPv4 = Router.Protocols.IPv4.IPv4;
const IPv4FragmentTable = Router.Tables.IPv4FragmentTable.IPv4FragmentTable;
const Mac = Router.Protocols.Ethernet.Mac;
const NatFilteringMode = Router.Tables.NatTable.NatTable.FilteringMode;
const NatTable = Router.Tables.NatTable.NatTable;
const WanTransaction = Router.Protocols.DHCPv4.WanTransaction;

pub var lan_arp_table: ArpTable = undefined;
pub var wan_arp_table: ArpTable = undefined;
pub var dhcp_table: DhcpTable = undefined;
pub var nat_table: NatTable = undefined;

pub var nat_filtering_mode: NatFilteringMode = .address_restricted;
pub var arp_waiters_table: ArpWaitersTable = undefined;

pub var lan_fragment_table: IPv4FragmentTable = undefined;
pub var wan_fragment_table: IPv4FragmentTable = undefined;
pub var reassembly_tables: [2]Router.Tables.ReassemblyTable.ReassemblyTable = undefined;

pub var wan_lease: ?DHCPv4Lease = null;
pub var io: std.Io = if (@import("builtin").is_test) std.testing.io else undefined;
var lease_mutex: std.Io.Mutex = .init;
var lease_map: ?std.Io.File.MemoryMap = null;

pub fn loadPersistent(parent: std.Io.Dir, lan_mac: Mac) !void {
    std.debug.assert(lease_map == null);
    const dir = try parent.openDir(io, ".", .{ .iterate = true });
    defer dir.close(io);

    const Header = extern struct {
        magic: [8]u8 = "DHCPAB01".*,
        lan_ip: IPv4,
        lan_mac: Mac,
    };
    const header: Header = .{ .lan_ip = lan_ip, .lan_mac = lan_mac };
    const header_bytes = std.mem.asBytes(&header);

    const filename = "dhcp-leases.v1";
    const header_size = 4096;
    const bank_size = DhcpTable.lease_bank_size;
    const size = header_size + 2 * bank_size;
    const options: std.Io.Dir.OpenFileOptions = .{
        .mode = .read_write,
        .lock = .exclusive,
        .lock_nonblocking = true,
        .follow_symlinks = false,
    };
    const file = dir.openFile(io, filename, options) catch |err| blk: {
        if (err != error.FileNotFound) return err;
        var atomic = try dir.createFileAtomic(io, filename, .{ .permissions = .fromMode(0o600) });
        defer atomic.deinit(io);

        try atomic.file.setLength(io, size);
        try atomic.file.writePositionalAll(io, header_bytes, 0);
        try atomic.file.sync(io);
        atomic.link(io) catch |link_err| if (link_err != error.PathAlreadyExists) return link_err;
        break :blk try dir.openFile(io, filename, options);
    };
    errdefer file.close(io);

    // The file's directory entry must be durable before an ACK can depend on it.
    const dir_file: std.Io.File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    try dir_file.sync(io);

    if (try file.length(io) != size) return error.InvalidLeaseFile;
    var map = try file.createMemoryMap(io, .{ .len = size });
    errdefer map.destroy(io);
    if (map.section == null) return error.SharedStateMappingRequired;
    if (!std.mem.eql(u8, map.memory[0..header_bytes.len], header_bytes))
        return error.InvalidLeaseFile;

    try dhcp_table.attachLeaseStore(file, .{
        map.memory[header_size..][0..bank_size],
        map.memory[header_size + bank_size ..],
    }, lan_ip);
    lease_map = map;
}

/// Call after both interface workers and the tables have shut down.
pub fn closePersistent() void {
    if (lease_map) |*map| {
        const file = map.file;
        file.sync(io) catch |err| {
            std.log.scoped(.cutover).err("syncing DHCP leases failed ({t})", .{err});
        };
        map.destroy(io);
        file.close(io);
        lease_map = null;
    }
}

pub fn wanLease() ?DHCPv4Lease {
    lease_mutex.lockUncancelable(io);
    defer lease_mutex.unlock(io);
    return wan_lease;
}

pub fn setWanLease(lease: ?DHCPv4Lease) void {
    lease_mutex.lockUncancelable(io);
    defer lease_mutex.unlock(io);
    wan_lease = lease;
}

pub var wan_transaction: ?WanTransaction = null;

pub var lan_ip: IPv4 = undefined;
pub var lan_subnet_mask: IPv4 = undefined;
