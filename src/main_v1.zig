//! router-v1 <lan-interface> <wan-interface> [config.json [dns-interface]]
//! Bind two dedicated, up, unbridged Ethernet ports with MTU 1500 and GRO/LRO off.
//! Zig owns IPv4 and DHCP on both ports. Keep host addresses and DHCP clients
//! on the management interface. Opening the sockets requires CAP_NET_RAW.
//! Follow DHCPv4 and ARP events from its working directory with `tail -F router-events.log`.
const std = @import("std");
const Router = @import("router");
const linux = std.os.linux;
const ControlLog = Router.Debug.ControlLog;
const Dns = Router.Protocols.Dns;
const Ethernet = Router.Protocols.Ethernet;
const IFace = Router.Nic.Api.IFace;
const PacketNic = Router.Nic.LinuxPacket.Nic;
const frame_count = Router.Nic.LinuxPacket.frame_count;
const loadConfig = Router.Config.load;
const Runtime = Router.Runtime;
const State = Router.State;
const ViewStack = Router.Protocols.ViewStack;
const WanIngress = Router.Debug.WanIngress;
const tickLan = Router.Protocols.DHCPv4.tickLan;
const tickWan = Router.Protocols.DHCPv4.tickWan;

var stopping = std.atomic.Value(bool).init(false);
pub const std_options: std.Options = .{ .logFn = ControlLog.logFn };

fn stop(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .release);
}

fn run(io: std.Io, sockets: *PacketNic, iface: IFace) !void {
    const nic = sockets.api();
    WanIngress.enabled = iface == .wan;
    defer if (iface == .wan) WanIngress.flush();

    const tick_ms = 50;
    var next_tick: i64 = 0;
    var next_rx_sample: i64 = 0;
    var errors: usize = 0;

    while (!stopping.load(.acquire) and !sockets.failed.load(.acquire)) {
        const now = std.Io.Timestamp.now(io, .boot).toMilliseconds();
        if (now >= next_rx_sample) {
            next_rx_sample = now + 1000;
            sockets.reportRxDrops(iface);
            if (iface == .wan) {
                WanIngress.flush();
            } else if (Dns.resolver) |resolver| {
                resolver.port.reportRxDrops("resolver link");
            }
        }

        if (now >= next_tick) {
            next_tick = now + tick_ms;
            switch (iface) {
                .wan => {
                    State.arp_waiters_table.expire(nic);
                    tickWan(io, nic) catch |err| std.log.scoped(.dhcp).warn("iface=wan tick_error={t}", .{err});
                },
                .lan => tickLan(nic) catch |err| {
                    std.log.scoped(.dhcp).warn("iface=lan tick_error={t}", .{err});
                },
            }
        }

        if (iface == .lan) {
            if (Dns.resolver) |resolver| try Dns.receiveFromResolver(resolver, nic);
        }
        if (nic.receive(iface)) |packet| {
            ControlLog.frame(iface, .rx, packet, "received");
            var views: ViewStack = .{};
            Ethernet.handle(.{ .nic = packet }, nic, iface, &views) catch |err| {
                nic.release(packet);
                errors += 1;
                if (std.math.isPowerOfTwo(errors))
                    std.log.warn("{t} handler errors {d}, latest {t}", .{ iface, errors, err });
            };
        } else {
            const wake_fd = if (iface == .lan and Dns.resolver != null) Dns.resolver.?.port.fd else -1;
            sockets.wait(iface, @intCast(next_tick - now), wake_fd);
        }
    }
}

fn notifyReady(path: []const u8) !void {
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len == 0 or path.len >= address.path.len) return error.InvalidNotifySocket;
    @memcpy(address.path[0..path.len], path);
    const abstract = path[0] == '@';
    if (abstract) address.path[0] = 0;
    const address_len = @offsetOf(linux.sockaddr.un, "path") + path.len + @intFromBool(!abstract);

    const socket = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    const socket_errno = linux.errno(socket);
    if (socket_errno != .SUCCESS) return std.posix.unexpectedErrno(socket_errno);
    const fd: i32 = @intCast(socket);
    defer _ = linux.close(fd);

    const message = "READY=1";
    const sent = linux.sendto(fd, message, message.len, 0, @ptrCast(&address), @intCast(address_len));
    const send_errno = linux.errno(sent);
    if (send_errno != .SUCCESS) return std.posix.unexpectedErrno(send_errno);
    if (sent != message.len) return error.ShortNotifyWrite;
}

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();
    _ = args.skip();
    const lan = args.next();
    const wan = args.next();
    const config_path = args.next();
    const dns_link = args.next();
    if (lan == null or wan == null or args.next() != null) {
        std.debug.print("Usage: router-v1 <lan-interface> <wan-interface> [config.json [dns-interface]]\n", .{});
        return error.InvalidArguments;
    }

    const cfg = try loadConfig(init.gpa, init.io, config_path, .{
        .shared_nic_buffer_count = frame_count,
    });
    try cfg.validate();
    var sockets = try PacketNic.init(
        init.gpa,
        init.io,
        lan.?,
        wan.?,
        cfg.shared_nic_buffer_count.?,
        cfg.tx_queue_capacity,
        &stopping,
    );
    defer sockets.deinit(init.gpa);

    var resolver: Dns.ResolverLink = undefined;
    if (dns_link) |name| {
        resolver = try Dns.ResolverLink.open(name);
        Dns.resolver = &resolver;
    }
    defer if (Dns.resolver) |link| {
        Dns.resolver = null;
        link.close();
    };

    Router.Debug.Cli.enabled = false;
    const nic = sockets.api();
    defer State.closePersistent();
    try Runtime.setup(cfg, init.gpa, init.io, nic, .{ 192, 168, 86, 1 }, .{ 255, 255, 255, 0 });
    defer Runtime.teardown(init.gpa, nic);
    try State.loadPersistent(.cwd(), nic.macAddress(.lan));

    ControlLog.open() catch |err| {
        std.log.err("opening " ++ ControlLog.filename ++ ": {t}", .{err});
        return err;
    };
    defer ControlLog.close(init.io);
    std.log.scoped(.cutover).info("start lan={s} wan={s}", .{ lan.?, wan.? });
    defer std.log.scoped(.cutover).info("stop", .{});

    const signal: std.posix.Sigaction = .{ .handler = .{ .handler = stop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.INT, &signal, null);
    std.posix.sigaction(.TERM, &signal, null);

    {
        const worker = try std.Thread.spawn(.{}, run, .{ init.io, &sockets, IFace.wan });
        defer {
            stopping.store(true, .release);
            worker.join();
        }

        if (init.minimal.environ.getPosix("NOTIFY_SOCKET")) |path| try notifyReady(path);
        std.log.info("LAN {s} at 192.168.86.1/24, WAN {s} using DHCP, events in {s}", .{ lan.?, wan.?, ControlLog.filename });
        try run(init.io, &sockets, .lan);
    }
    if (sockets.failed.load(.acquire)) return error.PacketSocketFailed;
}
