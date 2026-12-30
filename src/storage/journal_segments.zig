//! Journal segment naming and contiguous directory listing for Grove SPEC §5 (RG-03).
//! Depends only on std; callers free the sorted list returned by list.

const std = @import("std");
const Io = std.Io;

pub const legacy_name = "journal.log";
pub const max_segment: u32 = 999_999;
pub const Error = error{ InvalidSegmentNumber, InvalidSegmentName, SegmentGap, TooManySegments };

pub fn fileName(buf: *[18]u8, n: u32) Error![]const u8 {
    if (n == 0 or n > max_segment) return error.InvalidSegmentNumber;
    if (n == 1) return legacy_name;
    @memcpy(buf[0..8], "journal-");
    @memcpy(buf[14..18], ".log");
    var remaining = n;
    var i: usize = 14;
    while (i > 8) {
        i -= 1;
        buf[i] = '0' + @as(u8, @intCast(remaining % 10));
        remaining /= 10;
    }
    return buf;
}

pub fn parse(name: []const u8) ?u32 {
    if (std.mem.eql(u8, name, legacy_name)) return 1;
    if (name.len != 18 or !isSegmentLike(name)) return null;
    var n: u32 = 0;
    for (name[8..14]) |digit| {
        if (digit < '0' or digit > '9') return null;
        n = n * 10 + (digit - '0');
    }
    return if (n >= 2 and n <= max_segment) n else null;
}

pub fn isSegmentLike(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "journal-") and std.mem.endsWith(u8, name, ".log");
}

pub fn list(allocator: std.mem.Allocator, io: Io, dir: Io.Dir) ![]u32 {
    var numbers: [4096]u32 = undefined;
    var count: usize = 0;
    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        if (entry.kind == .directory) continue;
        if (parse(entry.name)) |n| {
            if (count == numbers.len) return error.TooManySegments;
            numbers[count] = n;
            count += 1;
        } else if (isSegmentLike(entry.name)) {
            return error.InvalidSegmentName;
        }
    }
    const found = numbers[0..count];
    std.mem.sort(u32, found, {}, std.sort.asc(u32));
    for (found, 0..) |n, i| {
        if (n != found[0] + i) return error.SegmentGap;
    }
    return allocator.dupe(u32, found);
}

test "fileName boundaries" {
    var buf: [18]u8 = undefined;
    try std.testing.expectEqualStrings("journal.log", try fileName(&buf, 1));
    try std.testing.expectEqualStrings("journal-000002.log", try fileName(&buf, 2));
    try std.testing.expectEqualStrings("journal-999999.log", try fileName(&buf, 999_999));
    try std.testing.expectError(error.InvalidSegmentNumber, fileName(&buf, 0));
    try std.testing.expectError(error.InvalidSegmentNumber, fileName(&buf, 1_000_000));
}

test "parse exact segment names" {
    const cases = .{
        .{ "journal.log", @as(?u32, 1) },
        .{ "journal-000002.log", @as(?u32, 2) },
        .{ "journal-999999.log", @as(?u32, 999_999) },
        .{ "journal-000001.log", @as(?u32, null) },
        .{ "journal-000000.log", @as(?u32, null) },
        .{ "journal-2.log", @as(?u32, null) },
        .{ "journal-0000002.log", @as(?u32, null) },
        .{ "journal-00000a.log", @as(?u32, null) },
        .{ "journal.log.tmp", @as(?u32, null) },
    };
    inline for (cases) |case| try std.testing.expectEqual(case[1], parse(case[0]));
    try std.testing.expect(isSegmentLike("journal-2.log"));
    try std.testing.expect(!isSegmentLike("journal.log.tmp"));
}

test "list contiguous segments, gaps, invalid names and empty directory" {
    const cases = [_]struct { names: []const []const u8, failure: ?Error, expected: []const u32 }{
        .{ .names = &.{ "journal-000003.log", "journal.log", "journal-000002.log", "owner.lock" }, .failure = null, .expected = &.{ 1, 2, 3 } },
        .{ .names = &.{ "journal.log", "journal-000003.log" }, .failure = error.SegmentGap, .expected = &.{} },
        .{ .names = &.{"journal-000002.log"}, .failure = null, .expected = &.{2} },
        .{ .names = &.{ "journal-000005.log", "journal-000003.log", "journal-000004.log" }, .failure = null, .expected = &.{ 3, 4, 5 } },
        .{ .names = &.{ "journal-000003.log", "journal-000005.log" }, .failure = error.SegmentGap, .expected = &.{} },
        .{ .names = &.{ "journal.log", "journal-2.log" }, .failure = error.InvalidSegmentName, .expected = &.{} },
        .{ .names = &.{}, .failure = null, .expected = &.{} },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try tmp.dir.createDir(std.testing.io, "retired", .default_dir);
        try tmp.dir.createDir(std.testing.io, "journal-invalid.log", .default_dir);
        for (case.names) |name| {
            const file = try tmp.dir.createFile(std.testing.io, name, .{});
            file.close(std.testing.io);
        }
        if (case.failure) |failure| {
            try std.testing.expectError(failure, list(std.testing.allocator, std.testing.io, tmp.dir));
        } else {
            const actual = try list(std.testing.allocator, std.testing.io, tmp.dir);
            defer std.testing.allocator.free(actual);
            try std.testing.expectEqualSlices(u32, case.expected, actual);
        }
    }
}

test "list SegmentGap boundary below" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "journal.log", .{});
    file.close(std.testing.io);
    const file3 = try tmp.dir.createFile(std.testing.io, "journal-000003.log", .{});
    file3.close(std.testing.io);
    try std.testing.expectError(error.SegmentGap, list(std.testing.allocator, std.testing.io, tmp.dir));
}

test "list SegmentGap boundary above" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "journal-000002.log", .{});
    file.close(std.testing.io);
    const file4 = try tmp.dir.createFile(std.testing.io, "journal-000004.log", .{});
    file4.close(std.testing.io);
    try std.testing.expectError(error.SegmentGap, list(std.testing.allocator, std.testing.io, tmp.dir));
}
