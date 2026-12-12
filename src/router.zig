pub const Allocators = @import("allocators/allocators.zig");
pub const Config = @import("config.zig");
pub const Debug = @import("debug/debug.zig");
pub const Meta = @import("meta/meta.zig");
pub const Nic = @import("nic/nic.zig");
pub const PacketBuffer = @import("packet_buffer.zig").PacketBuffer;
pub const Protocols = @import("protocols/protocols.zig");
pub const Runtime = @import("runtime.zig");
pub const State = @import("state.zig");
pub const Tables = @import("tables/tables.zig");
pub const TestFixtures = @import("test_fixtures");

test {
    _ = Allocators.Buddy;
    _ = Config;
    _ = Debug.NetworkSimulation;
    _ = @import("debug/campaign.zig");
    _ = Meta.Checksum;
    _ = Meta.View;
    if (@import("builtin").os.tag == .linux) _ = Nic.LinuxPacket;
    if (@import("builtin").os.tag == .linux and @import("builtin").cpu.arch == .x86_64) _ = Nic.X550.Driver;
    _ = Protocols.Arp;
    _ = Protocols.DHCPv4;
    _ = Protocols.Ethernet;
    _ = Protocols.ICMPv4;
    _ = Protocols.ICMPv4Messages.DestinationUnreachable;
    _ = Protocols.ICMPv4Messages.Echo;
    _ = Protocols.ICMPv4Messages.TimeExceeded;
    _ = Protocols.IPv4;
    _ = Protocols.Tcp;
    _ = Protocols.Udp;
    _ = Tables.ArpTable;
    _ = Tables.ArpWaitersTable;
    _ = Tables.DhcpTable;
    _ = Tables.IPv4FragmentTable;
    _ = Tables.NatTable;
    _ = Runtime;
}
