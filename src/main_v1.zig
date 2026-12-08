//! router-v1 <lan-interface> <wan-interface> [config.json]
//! Bind two dedicated, up, unbridged Ethernet ports with MTU 1500 and GRO/LRO off.
//! Zig owns IPv4 and DHCP on both ports. Keep host addresses and DHCP clients
//! on the management interface. Opening the sockets requires CAP_NET_RAW.
//! Follow DHCPv4 and ARP events from its working directory with `tail -F router-events.log`.
const std = @import("std");
const Router = @import("router");
const ControlLog = Router.Debug.ControlLog;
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

fn run(io: std.Io, sockets: *PacketNic, iface: IFace) void {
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
            if (iface == .wan) WanIngress.flush();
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
            sockets.wait(iface, @intCast(next_tick - now));
        }
    }
}

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();
    _ = args.skip();
    const lan = args.next();
    const wan = args.next();
    const config_path = args.next();
    if (lan == null or wan == null or args.next() != null) {
        std.debug.print("Usage: router-v1 <lan-interface> <wan-interface> [config.json]\n", .{});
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

    const worker = try std.Thread.spawn(.{}, run, .{ init.io, &sockets, IFace.wan });
    std.log.info("LAN {s} at 192.168.86.1/24, WAN {s} using DHCP, events in " ++ ControlLog.filename, .{ lan.?, wan.? });
    run(init.io, &sockets, .lan);
    worker.join();
    if (sockets.failed.load(.acquire)) return error.PacketSocketFailed;
}
