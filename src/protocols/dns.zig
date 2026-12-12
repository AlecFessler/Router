//! LAN DNS endpoint. Production delegates UDP and TCP to the local resolver.
const std = @import("std");
const Router = @import("router");

const Ethernet = Router.Protocols.Ethernet;
const IFace = Router.Nic.Api.IFace;
const IP = Router.Protocols.IPv4;
const NicApi = Router.Nic.Api.Api;
const PacketBuffer = Router.PacketBuffer;
const PacketPort = Router.Nic.LinuxPacket.Port;
const ViewStack = Router.Protocols.ViewStack;

const linux = std.os.linux;

pub var resolver: ?*ResolverLink = null;

pub const ResolverLink = struct {
    port: PacketPort,

    pub fn open(name: []const u8) !ResolverLink {
        return .{ .port = try PacketPort.open(name) };
    }

    pub fn close(self: *ResolverLink) void {
        _ = linux.close(self.port.fd);
    }

    pub fn send(self: *ResolverLink, frame: []const u8) void {
        var wire: [1514]u8 = undefined;
        if (frame.len < 14 or frame.len > wire.len) return;
        wire[0..6].* = .{ 2, 0, 0, 0, 0, 53 };
        wire[6..12].* = self.port.mac;
        @memcpy(wire[12..frame.len], frame[12..]);
        const rc = linux.sendto(self.port.fd, &wire, frame.len, 0, null, 0);
        if (rc != frame.len) self.port.dropped(.lan, "resolver link transmit");
    }
};

pub fn receiveFromResolver(link: *ResolverLink, device: NicApi) !void {
    var scratch: [2048]u8 = undefined;
    const frame = switch (link.port.read(.lan, &scratch)) {
        .frame => |bytes| bytes,
        .empty => return,
        .failed => |err| return std.posix.unexpectedErrno(err),
    };

    var ethernet = Ethernet.parse(frame) catch return;
    if (ethernet.get(.ethertype) != .ipv4 or ethernet.get(.vlan_tags).len != 0) return;
    const ip = IP.parse(ethernet.get(.payload)) catch return;

    const egress: IFace = if (IP.classifyDestination(ip.get(.dst)) == .lan) .lan else .wan;
    const buffer = device.nextTxBuffer(egress);
    if (frame.len > buffer.len) return device.release(buffer);

    const packet = buffer[0..frame.len];
    @memcpy(packet, frame);

    ethernet = Ethernet.parse(packet) catch {
        device.release(buffer);
        return;
    };
    var views: ViewStack = .{};
    views.setView(.ethernet, &ethernet);
    IP.handle(.{ .nic = packet }, device, .resolver, &views) catch device.release(buffer);
}

pub const port = 53;
pub const resolvers = [2]IP.IPv4{
    .{ 8, 8, 8, 8 },
    .{ 8, 8, 4, 4 },
};

pub const upstream: Router.Tables.NatTable.NatTable.Peer = .{
    .ip = resolvers[0],
    .port = port,
};

pub fn isLanEndpoint(
    iface: IFace,
    dst: IP.IPv4,
    dst_port: u16,
) bool {
    return iface == .lan and dst_port == port and std.meta.eql(dst, Router.State.lan_ip);
}

pub fn handle(
    buffer: PacketBuffer,
    device: Router.Nic.Api.Api,
    views: *Router.Protocols.ViewStack,
    transport: anytype,
    allocator: *Router.Tables.NatTable.PortAllocator,
    timeout: std.Io.Duration,
) !void {
    Router.Debug.Cli.enter(.dns, transport.*);
    if (resolver) |link| {
        if (IP.validLanSource(views) and views.getView(.ethernet).get(.vlan_tags).len == 0)
            link.send(buffer.bytes());
        return buffer.release(device);
    }

    return IP.forwardNat(
        buffer,
        device,
        .{ .nic = .lan },
        views,
        transport,
        .{
            .lan = .src_port,
            .wan = .dst_port,
            .service_peer = upstream,
        },
        allocator,
        timeout,
    );
}
