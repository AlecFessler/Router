const std = @import("std");
const blocklist = @import("blocklist.zig");

pub fn main(init: std.process.Init) !void {
    const buffer = try init.gpa.alloc(u8, blocklist.max_size);
    defer init.gpa.free(buffer);
    var body: std.Io.Writer = .fixed(buffer);

    var client: std.http.Client = .{ .allocator = init.gpa, .io = init.io };
    defer client.deinit();
    const result = try client.fetch(.{
        .location = .{ .url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt" },
        .response_writer = &body,
    });
    if (result.status != .ok) return error.DownloadFailed;

    var list = try blocklist.List.parse(init.gpa, body.buffered());
    defer list.names.deinit(init.gpa);
    std.log.info("{d} domains verified", .{list.names.count()});

    const file = std.Io.File.stdout();
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(body.buffered(), &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    try file.writeStreamingAll(init.io, hex ++ "\n");
    try file.writeStreamingAll(init.io, body.buffered());
}
