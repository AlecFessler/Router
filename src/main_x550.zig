//! Bind two X550-T2 functions to vfio-pci before starting this polling router.
//! The two CPU arguments identify separate physical cores for LAN and WAN.
const std = @import("std");
const Router = @import("router");
const Arp = Router.Protocols.Arp;
const ControlLog = Router.Debug.ControlLog;
const DHCPv4 = Router.Protocols.DHCPv4;
const Ethernet = Router.Protocols.Ethernet;
const IFace = Router.Nic.Api.IFace;
const Runtime = Router.Runtime;
const State = Router.State;
const TimerQueue = Router.TimerQueue;
const ViewStack = Router.Protocols.ViewStack;
const WanIngress = Router.Debug.WanIngress;
const X550 = Router.Nic.X550.Driver;

const loadConfig = Router.Config.load;

const linux = std.os.linux;

var worker_failed = std.atomic.Value(bool).init(false);
var affinity_failed = std.atomic.Value(bool).init(false);
var stopping = std.atomic.Value(bool).init(false);
pub const std_options: std.Options = .{ .logFn = ControlLog.logFn };

fn stop(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .release);
}

fn run(io: std.Io, driver: *X550.Nic, iface: IFace) void {
    const nic = driver.api();
    const fragment_table = switch (iface) {
        .lan => &State.lan_fragment_table,
        .wan => &State.wan_fragment_table,
    };
    var previous_fragments = fragment_table.stats;
    WanIngress.enabled = iface == .wan;
    defer if (iface == .wan) WanIngress.flush();

    var next_rx_sample: i64 = 0;
    var tx_high_water: usize = 0;
    var tx_drops: u64 = 0;
    var errors: usize = 0;
    var last_activity_us: i64 = 0;

    while (!stopping.load(.acquire)) {
        const now_us = std.Io.Timestamp.now(io, .boot).toMicroseconds();
        const now = @divTrunc(now_us, std.time.us_per_ms);
        if (now >= next_rx_sample) {
            next_rx_sample = now + 1000;
            driver.reportRxDrops(iface);
            const fragments = fragment_table.stats;
            if (!std.meta.eql(fragments, previous_fragments)) {
                std.log.scoped(.fragments).info(
                    "iface={t} entries_high_water={d} queued_high_water={d} batch_high_water={d} " ++
                        "expired_packets={d} evicted_entries={d} evicted_packets={d} batch_full_drops={d}",
                    .{
                        iface,
                        fragments.entries_high_water,
                        fragments.queued_high_water,
                        fragments.batch_high_water,
                        fragments.expired_packets,
                        fragments.evicted_entries,
                        fragments.evicted_packets,
                        fragments.batch_full_drops,
                    },
                );
                previous_fragments = fragments;
            }
            const tx = driver.transmitTotals(iface);
            if (tx.high_water != tx_high_water or tx.drops != tx_drops) {
                std.log.scoped(.x550).info("iface={t} tx_high_water={d} tx_drops={d}", .{
                    iface, tx.high_water, tx.drops,
                });
                tx_high_water = tx.high_water;
                tx_drops = tx.drops;
            }
            if (iface == .wan) WanIngress.flush();
        }

        if (nic.receive(iface)) |packet| {
            last_activity_us = now_us;
            ControlLog.frame(iface, .rx, packet, "received");
            var views: ViewStack = .{};
            Ethernet.handle(.{ .nic = packet }, nic, iface, &views) catch |err| {
                nic.release(packet);
                errors += 1;
                if (std.math.isPowerOfTwo(errors))
                    std.log.warn("{t} handler errors {d}, latest {t}", .{ iface, errors, err });
            };
        } else if (now_us - last_activity_us < X550.idle_spin_us) {
            std.atomic.spinLoopHint();
        } else {
            const timeout: i32 = @intCast(@min(50, next_rx_sample - now));
            _ = driver.wait(iface, timeout, -1) catch |err| {
                std.log.err("{t} interrupt wait: {t}", .{ iface, err });
                worker_failed.store(true, .release);
                stopping.store(true, .release);
                return;
            };
        }
    }
}

fn cpuMask(cpu: usize) !linux.cpu_set_t {
    var mask: linux.cpu_set_t = @splat(0);
    const word_bits = @bitSizeOf(usize);
    if (cpu / word_bits >= mask.len) return error.InvalidCpu;
    mask[cpu / word_bits] = @as(usize, 1) << @intCast(cpu % word_bits);
    return mask;
}

fn runWan(io: std.Io, driver: *X550.Nic, mask: linux.cpu_set_t, ready: *std.Io.Event) void {
    linux.sched_setaffinity(0, &mask) catch {
        affinity_failed.store(true, .release);
        stopping.store(true, .release);
        ready.set(io);
        return;
    };
    ready.set(io);
    run(io, driver, .wan);
}

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();
    _ = args.skip();

    const lan = args.next();
    const wan = args.next();
    const lan_cpu_arg = args.next();
    const wan_cpu_arg = args.next();
    const config_path = args.next();
    if (lan == null or wan == null or lan_cpu_arg == null or wan_cpu_arg == null or args.next() != null) {
        std.debug.print("Usage: router-x550 <lan-pci-bdf> <wan-pci-bdf> <lan-cpu> <wan-cpu> [config.json]\n", .{});
        return error.InvalidArguments;
    }

    const lan_cpu = try std.fmt.parseInt(usize, lan_cpu_arg.?, 10);
    const wan_cpu = try std.fmt.parseInt(usize, wan_cpu_arg.?, 10);
    if (lan_cpu == wan_cpu) return error.ExpectedDistinctCpus;
    const lan_mask = try cpuMask(lan_cpu);
    const wan_mask = try cpuMask(wan_cpu);
    var allowed: linux.cpu_set_t = undefined;
    const affinity_rc = linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &allowed);
    if (linux.errno(affinity_rc) != .SUCCESS) return error.CannotReadCpuAffinity;
    for (allowed, lan_mask, wan_mask) |available, lan_bits, wan_bits| {
        if ((lan_bits | wan_bits) & ~available != 0) return error.CpuNotAvailable;
    }

    var siblings: [2][]u8 = undefined;
    var siblings_read: usize = 0;
    defer for (siblings[0..siblings_read]) |list| init.gpa.free(list);
    for ([_]usize{ lan_cpu, wan_cpu }, &siblings) |cpu, *list| {
        var path: [100]u8 = undefined;
        const file = try std.fmt.bufPrint(
            &path,
            "/sys/devices/system/cpu/cpu{d}/topology/thread_siblings_list",
            .{cpu},
        );
        list.* = try std.Io.Dir.cwd().readFileAlloc(init.io, file, init.gpa, .limited(4096));
        siblings_read += 1;
    }
    if (std.mem.eql(u8, siblings[0], siblings[1])) return error.ExpectedDistinctPhysicalCores;

    var cfg = try loadConfig(init.gpa, init.io, config_path, .{
        .shared_nic_buffer_count = X550.max_usable_frames,
        .hardware_tx_buffer_count = X550.tx_capacity,
    });
    if (cfg.shared_nic_buffer_count == null or cfg.shared_nic_buffer_count.? > X550.max_usable_frames)
        return error.InvalidX550BufferBudget;
    cfg.timer_buffer_count = 1;
    try cfg.validate();
    cfg.shared_nic_buffer_count = try cfg.requiredSharedNicBuffers();

    const signal: std.posix.Sigaction = .{ .handler = .{ .handler = stop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.INT, &signal, null);
    std.posix.sigaction(.TERM, &signal, null);

    const driver = try X550.Nic.init(
        init.gpa,
        init.io,
        .{ lan.?, wan.? },
        &stopping,
        cfg.shared_nic_buffer_count.?,
    );
    defer driver.deinit();

    Router.Debug.Cli.enabled = false;
    const nic = driver.api();
    defer State.closePersistent();
    try Runtime.setup(cfg, init.gpa, init.io, nic, .{ 192, 168, 86, 1 }, .{ 255, 255, 255, 0 });
    defer Runtime.teardown(init.gpa, nic);
    try State.loadPersistent(.cwd(), nic.macAddress(.lan));

    try ControlLog.open();
    defer ControlLog.close(init.io);
    std.log.scoped(.cutover).info("start lan={s} cpu={d} wan={s} cpu={d}", .{
        lan.?, lan_cpu, wan.?, wan_cpu,
    });
    defer std.log.scoped(.cutover).info("stop", .{});

    var timers: TimerQueue = .{ .io = init.io };
    Arp.startTimers(&timers, nic);
    defer Arp.stopTimers();
    DHCPv4.startTimers(&timers, nic);
    const timer_worker = try std.Thread.spawn(.{}, TimerQueue.run, .{&timers});
    defer {
        timers.stop();
        timer_worker.join();
    }

    try linux.sched_setaffinity(0, &lan_mask);
    defer linux.sched_setaffinity(0, &allowed) catch {};

    var ready: std.Io.Event = .unset;
    const worker = try std.Thread.spawn(.{}, runWan, .{ init.io, driver, wan_mask, &ready });
    defer worker.join();
    ready.waitUncancelable(init.io);
    run(init.io, driver, .lan);
    if (worker_failed.load(.acquire)) return error.X550WorkerFailed;
    if (affinity_failed.load(.acquire)) return error.CannotPinWanWorker;
}
