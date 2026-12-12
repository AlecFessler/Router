const std = @import("std");

pub const max_size = 8 * 1024 * 1024;

pub const List = struct {
    // Keys borrow the downloaded file, which must outlive the index.
    names: std.StringHashMapUnmanaged(void) = .empty,

    pub fn parse(alloc: std.mem.Allocator, file: []const u8) !List {
        var list: List = .{};
        errdefer list.names.deinit(alloc);
        var expected: ?usize = null;
        var lines = std.mem.tokenizeAny(u8, file, "\r\n");
        while (lines.next()) |line| {
            const prefix = "# Number of entries:";
            if (std.mem.startsWith(u8, line, prefix))
                expected = try std.fmt.parseInt(usize, std.mem.trim(u8, line[prefix.len..], " "), 10);
            if (line[0] == '#') continue;

            if (line.len > 253) return error.InvalidDomain;
            var labels = std.mem.splitScalar(u8, line, '.');
            while (labels.next()) |label| {
                if (label.len == 0 or label.len > 63) return error.InvalidDomain;
                for (label) |c| {
                    if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-' or c == '_'))
                        return error.InvalidDomain;
                }
            }
            if ((try list.names.getOrPut(alloc, line)).found_existing) return error.DuplicateDomain;
        }
        if (list.names.count() == 0 or list.names.count() != expected) return error.IncompleteList;
        return list;
    }

    pub fn matches(list: *const List, name: []const u8) bool {
        var suffix = name;
        while (suffix.len > 0) {
            if (list.names.contains(suffix)) return true;
            const dot = std.mem.indexOfScalar(u8, suffix, '.') orelse break;
            suffix = suffix[dot + 1 ..];
        }
        return false;
    }
};
