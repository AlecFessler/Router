//! Router state setup and teardown shared by production and test entry points.
const std = @import("std");
const Router = @import("router");

const ArpTable = Router.Tables.ArpTable.ArpTable;
const ArpWaitersTable = Router.Tables.ArpWaitersTable.ArpWaitersTable;
const DhcpTable = Router.Tables.DhcpTable.DhcpTable;
const IPv4FragmentTable = Router.Tables.IPv4FragmentTable.IPv4FragmentTable;
const NatTable = Router.Tables.NatTable.NatTable;
const State = Router.State;
const Config = Router.Config.Config;

pub fn setup(
    cfg: Config,
    alloc: std.mem.Allocator,
    io: std.Io,
    nic: Router.Nic.Api.Api,
    lan_ip: [4]u8,
    lan_mask: [4]u8,
) !void {
    try cfg.validate();

    const arp_ttl = std.Io.Duration.fromSeconds(cfg.arp_ttl_seconds);
    const arp_waiters_timeout = std.Io.Duration.fromSeconds(cfg.arp_waiters_timeout_seconds);
    const fragment_timeout = std.Io.Duration.fromSeconds(cfg.fragment_timeout_seconds);

    State.io = io;
    State.lan_ip = lan_ip;
    State.lan_subnet_mask = lan_mask;
    State.wan_lease = null;
    State.wan_transaction = null;

    State.lan_arp_table = try ArpTable.init(alloc, io, cfg.arp_capacity, arp_ttl);
    errdefer State.lan_arp_table.deinit(alloc);

    State.wan_arp_table = try ArpTable.init(alloc, io, cfg.arp_capacity, arp_ttl);
    errdefer State.wan_arp_table.deinit(alloc);

    State.arp_waiters_table = try ArpWaitersTable.init(
        alloc,
        io,
        cfg.arp_waiters_capacity,
        arp_waiters_timeout,
    );
    errdefer State.arp_waiters_table.deinit(alloc);

    State.dhcp_table = blk: {
        var ip_pool: DhcpTable.IpPool = .empty;
        errdefer ip_pool.deinit(alloc);
        for (2..255) |host| {
            var ip = lan_ip;
            ip[3] = @intCast(host);
            if (ip[3] == lan_ip[3]) continue;
            try ip_pool.append(alloc, ip);
        }
        break :blk try DhcpTable.init(alloc, io, ip_pool);
    };
    errdefer State.dhcp_table.deinit(alloc);

    State.nat_table = try NatTable.init(alloc, io, cfg.nat_capacity);
    errdefer State.nat_table.deinit(alloc);

    State.lan_fragment_table = try IPv4FragmentTable.init(alloc, io, cfg.fragment_capacity, fragment_timeout);
    errdefer State.lan_fragment_table.deinit(alloc, nic);

    State.wan_fragment_table = try IPv4FragmentTable.init(alloc, io, cfg.fragment_capacity, fragment_timeout);
    errdefer State.wan_fragment_table.deinit(alloc, nic);

    State.reassembly_tables[0] = try .init(alloc, io, 16, .fromSeconds(60));
    errdefer State.reassembly_tables[0].deinit(alloc);
    State.reassembly_tables[1] = try .init(alloc, io, 16, .fromSeconds(60));
}

pub fn teardown(alloc: std.mem.Allocator, nic: Router.Nic.Api.Api) void {
    for (&State.reassembly_tables) |*table| table.deinit(alloc);
    State.wan_fragment_table.deinit(alloc, nic);
    State.lan_fragment_table.deinit(alloc, nic);
    State.arp_waiters_table.expireAll(nic);
    State.nat_table.deinit(alloc);
    State.dhcp_table.deinit(alloc);
    State.arp_waiters_table.deinit(alloc);
    State.wan_arp_table.deinit(alloc);
    State.lan_arp_table.deinit(alloc);
}
