const std = @import("std");
const linux = std.os.linux;
const net = std.Io.net;
const blocklist = @import("blocklist.zig");
const Question = @import("question.zig");

const port = 53;
const resolvers = [_][4]u8{
    .{ 8, 8, 8, 8 },
    .{ 8, 8, 4, 4 },
};

const listen: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 168, 86, 1 }, .port = port } };

const Transport = enum { udp, tcp };
const Context = struct {
    alloc: std.mem.Allocator,
    io: std.Io,
    lock: std.Io.RwLock = .init,
    list: blocklist.List = .{},
    bytes: []const u8 = &.{},
    inode: ?std.Io.File.INode = null,
    tcp_clients: std.atomic.Value(u32) = .init(0),

    fn reload(ctx: *Context) !void {
        const file = std.Io.Dir.cwd().openFile(ctx.io, "dns-blocklist.txt", .{}) catch |err| {
            if (err == error.FileNotFound and ctx.inode == null) return;
            return err;
        };
        defer file.close(ctx.io);
        const stat = try file.stat(ctx.io);
        if (ctx.inode == stat.inode) return;
        if (stat.size > blocklist.max_size) return error.ListTooLarge;
        const bytes = try ctx.alloc.alloc(u8, @intCast(stat.size));
        errdefer ctx.alloc.free(bytes);
        if (try file.readPositionalAll(ctx.io, bytes, 0) != bytes.len) return error.IncompleteList;
        const fresh = try blocklist.List.parse(ctx.alloc, bytes);

        ctx.lock.lockUncancelable(ctx.io);
        var old = ctx.list;
        const previous = ctx.bytes;
        ctx.list = fresh;
        ctx.bytes = bytes;
        ctx.inode = stat.inode;
        ctx.lock.unlock(ctx.io);

        old.names.deinit(ctx.alloc);
        ctx.alloc.free(previous);
        std.log.info("loaded domains={d}", .{fresh.names.count()});
    }

    fn watch(ctx: *Context) void {
        while (true) {
            ctx.io.sleep(.fromSeconds(10), .awake) catch return;
            ctx.reload() catch |err| std.log.warn("blocklist refresh: {t}", .{err});
        }
    }
};

fn now(io: std.Io) i64 {
    return std.Io.Timestamp.now(io, .awake).toMilliseconds();
}

// A single absolute deadline bounds the entire length-prefixed message, including partial reads.
fn transfer(io: std.Io, comptime writing: bool, fd: i32, data: if (writing) []const u8 else []u8, deadline: i64) !void {
    var pos: usize = 0;
    while (pos < data.len) {
        const remaining = deadline - now(io);
        if (remaining <= 0) return error.Timeout;
        var fds = [_]linux.pollfd{.{ .fd = fd, .events = if (writing) linux.POLL.OUT else linux.POLL.IN, .revents = 0 }};
        const ready = linux.poll(&fds, 1, @intCast(remaining));
        if (linux.errno(ready) == .INTR) continue;
        if (ready != 1) return error.SocketUnavailable;
        const rc = if (writing)
            linux.sendto(fd, data[pos..].ptr, data.len - pos, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0)
        else
            linux.recvfrom(fd, data[pos..].ptr, data.len - pos, linux.MSG.DONTWAIT, null, null);
        switch (linux.errno(rc)) {
            .SUCCESS => if (rc == 0) return error.EndOfStream else {
                pos += rc;
            },
            .INTR, .AGAIN => continue,
            else => return error.SocketUnavailable,
        }
    }
}

fn readFrame(io: std.Io, fd: i32, buf: []u8, deadline: i64) ![]u8 {
    var head: [2]u8 = undefined;
    try transfer(io, false, fd, &head, deadline);
    const n = std.mem.readInt(u16, &head, .big);
    try transfer(io, false, fd, buf[0..n], deadline);
    return buf[0..n];
}

fn writeFrame(io: std.Io, fd: i32, msg: []const u8, deadline: i64) !void {
    var head: [2]u8 = undefined;
    std.mem.writeInt(u16, &head, @intCast(msg.len), .big);
    try transfer(io, true, fd, &head, deadline);
    try transfer(io, true, fd, msg, deadline);
}

fn answer(ctx: *Context, transport: Transport, client: net.IpAddress, query: []u8, out: []u8) ![]u8 {
    if (query.len < 12 or query[2] & 0x80 != 0) return error.InvalidQuery;
    const question = Question.parse(query) catch {
        @memcpy(out[0..2], query[0..2]);
        out[2..12].* = .{ 0x80 | (query[2] & 1), 0x81, 0, 0, 0, 0, 0, 0, 0, 0 };
        return out[0..12];
    };

    ctx.lock.lockSharedUncancelable(ctx.io);
    const blocked = ctx.list.matches(question.name());
    ctx.lock.unlockShared(ctx.io);
    if (blocked) {
        std.log.info("unix_ms={d} blocked client={f} name={s} type={d} transport={t}", .{
            std.Io.Timestamp.now(ctx.io, .real).toMilliseconds(), client, question.name(), question.fields.get(.qtype), transport,
        });
        return question.answer(out, 0);
    }

    const original = query[0..2].*;
    ctx.io.random(query[0..2]);
    for (resolvers) |ip| {
        const peer: net.IpAddress = .{ .ip4 = .{ .bytes = ip, .port = port } };
        const deadline = now(ctx.io) + 2000;
        const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } };
        const reply = switch (transport) {
            .udp => udp: {
                const any: net.IpAddress = .{ .ip4 = .unspecified(0) };
                const socket = any.bind(ctx.io, .{ .mode = .dgram }) catch continue;
                defer socket.close(ctx.io);
                socket.send(ctx.io, &peer, query) catch continue;
                const msg = socket.receiveTimeout(ctx.io, out, timeout) catch continue;
                if (msg.flags.trunc or !msg.from.eql(&peer)) continue;
                break :udp msg.data;
            },
            .tcp => tcp: {
                // Zig 0.16's Linux connect has no deadline implementation. The
                // first timed write also waits for this nonblocking connection.
                const sock = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
                if (linux.errno(sock) != .SUCCESS) continue;
                const fd: i32 = @intCast(sock);
                defer _ = linux.close(fd);
                const address: linux.sockaddr.in = .{
                    .port = std.mem.nativeToBig(u16, peer.ip4.port),
                    .addr = @bitCast(peer.ip4.bytes),
                };
                switch (linux.errno(linux.connect(fd, @ptrCast(&address), @sizeOf(@TypeOf(address))))) {
                    .SUCCESS, .INPROGRESS => {},
                    else => continue,
                }
                writeFrame(ctx.io, fd, query, deadline) catch continue;
                break :tcp readFrame(ctx.io, fd, out, deadline) catch continue;
            },
        };
        if (reply.len < 12 or reply[2] & 0x80 == 0 or !std.mem.eql(u8, reply[0..2], query[0..2])) continue;
        const echoed = Question.parse(reply) catch continue;
        if (question.fields.get(.class) != echoed.fields.get(.class) or
            question.fields.get(.qtype) != echoed.fields.get(.qtype) or
            !std.ascii.eqlIgnoreCase(question.fields.get(.wire_name), echoed.fields.get(.wire_name))) continue;
        reply[0..2].* = original;
        return reply;
    }
    query[0..2].* = original;
    return question.answer(out, 2);
}

fn udpLoop(ctx: *Context, socket: net.Socket) void {
    var query: [65535]u8 = undefined;
    var out: [65535]u8 = undefined;
    while (true) {
        const msg = socket.receive(ctx.io, &query) catch |err| {
            std.log.err("UDP receive: {t}", .{err});
            std.process.exit(1);
        };
        if (msg.flags.trunc) continue;
        const reply = answer(ctx, .udp, msg.from, msg.data, &out) catch continue;
        socket.send(ctx.io, &msg.from, reply) catch {};
    }
}

fn tcpWorker(ctx: *Context, stream: net.Stream) void {
    defer _ = ctx.tcp_clients.fetchSub(1, .monotonic);
    defer stream.close(ctx.io);
    var query_buf: [65535]u8 = undefined;
    var out: [65535]u8 = undefined;
    while (true) {
        const query = readFrame(ctx.io, stream.socket.handle, &query_buf, now(ctx.io) + 15000) catch return;
        const reply = answer(ctx, .tcp, stream.socket.address, query, &out) catch return;
        writeFrame(ctx.io, stream.socket.handle, reply, now(ctx.io) + 5000) catch return;
    }
}

fn tcpLoop(ctx: *Context, server: *net.Server) void {
    while (true) {
        const stream = server.accept(ctx.io) catch |err| {
            if (err == error.ConnectionAborted) continue;
            std.log.err("TCP accept: {t}", .{err});
            std.process.exit(1);
        };
        if (ctx.tcp_clients.fetchAdd(1, .monotonic) < 32) {
            if (std.Thread.spawn(.{}, tcpWorker, .{ ctx, stream })) |thread| {
                thread.detach();
                continue;
            } else |_| {}
        }
        _ = ctx.tcp_clients.fetchSub(1, .monotonic);
        stream.close(ctx.io);
    }
}

pub fn main(init: std.process.Init) !void {
    var ctx: Context = .{ .alloc = init.gpa, .io = init.io };
    ctx.reload() catch |err| std.log.warn("starting without blocklist: {t}", .{err});
    const udp = try listen.bind(init.io, .{ .mode = .dgram });
    var tcp = try listen.listen(init.io, .{ .reuse_address = true });
    (try std.Thread.spawn(.{}, Context.watch, .{&ctx})).detach();
    (try std.Thread.spawn(.{}, tcpLoop, .{ &ctx, &tcp })).detach();
    for (0..15) |_| (try std.Thread.spawn(.{}, udpLoop, .{ &ctx, udp })).detach();
    udpLoop(&ctx, udp);
}

test "blocklist validates completeness and matches only whole label suffixes" {
    const alloc = std.testing.allocator;
    var list = try blocklist.List.parse(alloc, "# Number of entries: 1\nads.example\n");
    defer list.names.deinit(alloc);
    try std.testing.expect(list.matches("ads.example"));
    try std.testing.expect(list.matches("img.ads.example"));
    try std.testing.expect(!list.matches("notads.example"));
    try std.testing.expectError(error.IncompleteList, blocklist.List.parse(alloc, "# Number of entries: 2\nads.example\n"));
    try std.testing.expectError(error.InvalidDomain, blocklist.List.parse(alloc, "# Number of entries: 1\n<html>\n"));
}

test "DNS question view preserves question bytes and rejects incomplete names" {
    const wire = "\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03AdS\x07Example\x00\x00\x01\x00\x01";
    for (0..wire.len) |len| try std.testing.expectError(error.InvalidQuestion, Question.parse(wire[0..len]));
    const q = try Question.parse(wire);
    try std.testing.expectEqualStrings("ads.example", q.name());

    var buf: [512]u8 = undefined;
    const reply = try q.answer(&buf, 0);
    try std.testing.expectEqualSlices(u8, wire[12..], reply[12..wire.len]);
    try std.testing.expectEqualSlices(u8, &.{ 0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1 }, reply[0..8]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 4, 0, 0, 0, 0 }, reply[reply.len - 6 ..]);
}
