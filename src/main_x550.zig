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

var affinity_failed = std.atomic.Value(bool).init(false);
var stopping = std.atomic.Value(bool).init(false);
pub const std_options: std.Options = .{ .logFn = ControlLog.logFn };

fn stop(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .release);
}

fn workerCpuUs() i64 {
    var time: linux.timespec = undefined;
    if (linux.clock_gettime(.THREAD_CPUTIME_ID, &time) != 0) return 0;
    return time.sec * std.time.us_per_s + @divTrunc(time.nsec, std.time.ns_per_us);
}

const Perf = struct {
    rx_frames: u64 = 0,
    rx_bytes: u64 = 0,
    samples: u64 = 0,
    max_ns: u64 = 0,
    ns_buckets: [64]u64 = @splat(0),

    fn observe(self: *Perf, ns: u64) void {
        const bucket = if (ns <= 1) 0 else @bitSizeOf(u64) - @clz(ns - 1);
        self.ns_buckets[@min(bucket, self.ns_buckets.len - 1)] += 1;
        self.samples += 1;
        self.max_ns = @max(self.max_ns, ns);
    }

    fn percentile(self: Perf, percent: u64) ?u64 {
        if (self.samples == 0) return null;
        const rank = (self.samples * percent + 99) / 100;
        var seen: u64 = 0;
        for (self.ns_buckets, 0..) |count, bucket| {
            seen += count;
            if (seen >= rank) return @min(self.max_ns, @as(u64, 1) << @intCast(bucket));
        }
        unreachable;
    }
};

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
    var perf: Perf = .{};
    var perf_start = std.Io.Timestamp.now(io, .boot).toMicroseconds();
    var previous_tx: X550.Nic.TransmitTotals = .{};
    var sample_counter: u6 = 0;
    var previous_cpu_us = workerCpuUs();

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

        const perf_elapsed = now_us - perf_start;
        if (perf_elapsed >= 10 * std.time.us_per_s) {
            const tx = driver.transmitTotals(iface);
            const cpu_us = workerCpuUs();
            const elapsed: u64 = @intCast(perf_elapsed);
            const rx_bps = perf.rx_bytes * (8 * std.time.us_per_s) / elapsed;
            const tx_bps = (tx.bytes - previous_tx.bytes) * (8 * std.time.us_per_s) / elapsed;
            std.log.scoped(.router_perf).info(
                "iface={t} window_us={d} rx_frames={d} tx_frames={d} rx_bps={d} tx_bps={d} " ++
                    "tx_pending={d} handler_samples={d} handler_p50_ns={?d} handler_p95_ns={?d} " ++
                    "handler_p99_ns={?d} handler_max_ns={?d} " ++
                    "worker_cpu_us={d}",
                .{
                    iface,
                    elapsed,
                    perf.rx_frames,
                    tx.frames - previous_tx.frames,
                    rx_bps,
                    tx_bps,
                    tx.pending,
                    perf.samples,
                    perf.percentile(50),
                    perf.percentile(95),
                    perf.percentile(99),
                    if (perf.samples == 0) null else perf.max_ns,
                    cpu_us - previous_cpu_us,
                },
            );
            perf = .{};
            previous_cpu_us = cpu_us;
            previous_tx = tx;
            perf_start = now_us;
        }

        if (nic.receive(iface)) |packet| {
            perf.rx_frames += 1;
            perf.rx_bytes += packet.len;
            sample_counter +%= 1;
            const started = if (sample_counter == 0) std.Io.Timestamp.now(io, .boot) else null;
            ControlLog.frame(iface, .rx, packet, "received");
            var views: ViewStack = .{};
            Ethernet.handle(.{ .nic = packet }, nic, iface, &views) catch |err| {
                nic.release(packet);
                errors += 1;
                if (std.math.isPowerOfTwo(errors))
                    std.log.warn("{t} handler errors {d}, latest {t}", .{ iface, errors, err });
            };
            if (started) |start| {
                const duration = start.untilNow(io, .boot).toNanoseconds();
                if (duration >= 0) perf.observe(@intCast(duration));
            }
        } else {
            std.atomic.spinLoopHint();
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
    defer {
        stopping.store(true, .release);
        worker.join();
    }
    ready.waitUncancelable(init.io);
    if (affinity_failed.load(.acquire)) return error.CannotPinWanWorker;
    if (init.minimal.environ.getPosix("NOTIFY_SOCKET")) |path| try notifyReady(path);
    run(init.io, driver, .lan);
}
