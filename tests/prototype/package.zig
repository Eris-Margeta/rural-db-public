const std = @import("std");
const package = @import("package");
const io = std.testing.io;
const a = std.testing.allocator;
const files = [_][]const u8{
    "rural", "visual", "launcher", "repo/build.zig", "repo/build.zig.zon", "repo/VERSION", "repo/.zig-version", "repo/scripts/zig.sh",
    "repo/docs/prototype/RUNBOOK.md", "repo/docs/prototype/DEPENDENCIES.md", "repo/docs/prototype/CONTRACTS.md",
    "repo/docs/prototype/features/package.md", "repo/docs/prototype/evidence/standalone.md", "repo/src/visual/native_macos.m", "repo/src/main.zig", "repo/tests/example.zig", "repo/tools/prototype/package.zig",
    "repo/tests/fixtures/prototype/v1/wire.json", "repo/tests/fixtures/prototype/v1/project-allowlist.json", "repo/tests/fixtures/prototype/v1/recipe.json", "repo/tests/fixtures/prototype/v1/expected.json", "repo/tests/fixtures/prototype/v1/bridge-wire-golden.json",
};
fn fixture(dir: std.Io.Dir) !void {
    for (files) |name| {
        try dir.createDirPath(io, std.fs.path.dirname(name) orelse ".");
        try dir.writeFile(io, .{ .sub_path = name, .data = "fixture\n" });
    }
    try dir.writeFile(io, .{ .sub_path = "repo/src/private-token", .data = "excluded" });
    try dir.createDirPath(io, "repo/.git");
    try dir.writeFile(io, .{ .sub_path = "repo/.git/config", .data = "excluded" });
}
fn inputs(arena: std.mem.Allocator, dir: std.Io.Dir, output: []const u8) !package.Inputs {
    var buffer: [4096]u8 = undefined;
    const root = buffer[0..try dir.realPath(io, &buffer)];
    return .{
        .output = try std.fmt.allocPrint(arena, "{s}/{s}", .{root, output}),
        .repository = try std.fmt.allocPrint(arena, "{s}/repo", .{root}),
        .rural = try std.fmt.allocPrint(arena, "{s}/rural", .{root}),
        .visual = try std.fmt.allocPrint(arena, "{s}/visual", .{root}),
        .launcher = try std.fmt.allocPrint(arena, "{s}/launcher", .{root}),
    };
}
fn absent(dir: std.Io.Dir, name: []const u8) !void {
    try std.testing.expectError(error.FileNotFound, dir.statFile(io, name, .{}));
}
test "fixed bundle deterministic hashes permissions exclusive output and tamper evidence" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try fixture(tmp.dir);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const aa = arena.allocator();
    const one = try inputs(aa, tmp.dir, "one");
    try package.run(a, io, one, .{});
    try std.testing.expectError(error.PathAlreadyExists, package.run(a, io, one, .{}));
    try package.run(a, io, try inputs(aa, tmp.dir, "two"), .{});
    const first = try tmp.dir.readFileAlloc(io, "one/manifest.json", aa, .limited(1024 * 1024));
    const second = try tmp.dir.readFileAlloc(io, "two/manifest.json", aa, .limited(1024 * 1024));
    try std.testing.expectEqualStrings(first, second);
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, aa, first, .{});
    const rows = parsed.object.get("files").?.array.items;
    var previous: []const u8 = "";
    var binary_hash: []const u8 = "";
    for (rows) |row| {
        const path = row.object.get("path").?.string;
        try std.testing.expect(std.mem.lessThan(u8, previous, path)); previous = path;
        if (std.mem.eql(u8, path, "bin/rural")) binary_hash = row.object.get("sha256").?.string;
    }
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("fixture\n", &expected, .{});
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(expected, .lower), binary_hash);
    try std.testing.expectEqual(@as(u32, 0o755), @as(u32, (try tmp.dir.statFile(io, "one/bin/rural", .{})).permissions.toMode()) & 0o777);
    for ([_][]const u8{ "one/features/package.md", "one/source/docs/prototype/features/package.md", "one/evidence/standalone.md", "one/source/docs/prototype/evidence/standalone.md", "one/source/tests/fixtures/prototype/v1/expected.json", "one/source/tests/fixtures/prototype/v1/bridge-wire-golden.json", "one/source/src/visual/native_macos.m" }) |path|
        try std.testing.expectEqualStrings("fixture\n", try tmp.dir.readFileAlloc(io, path, aa, .limited(100)));
    // Manifest must list the bridge-wire golden that bridge_wire.zig loads by path.
    var golden_listed = false;
    for (rows) |row| {
        if (std.mem.eql(u8, row.object.get("path").?.string, "source/tests/fixtures/prototype/v1/bridge-wire-golden.json")) golden_listed = true;
    }
    try std.testing.expect(golden_listed);
    try absent(tmp.dir, "one/source/src/private-token");
    try absent(tmp.dir, "one/source/.git/config");
    try tmp.dir.writeFile(io, .{ .sub_path = "one/bin/rural", .data = "tampered" });
    std.crypto.hash.sha2.Sha256.hash("tampered", &expected, .{});
    try std.testing.expect(!std.mem.eql(u8, &std.fmt.bytesToHex(expected, .lower), binary_hash));
    try std.testing.expectEqualStrings("fixture\n", try tmp.dir.readFileAlloc(io, "rural", aa, .limited(100)));
}
test "unsafe source links and package bounds leave no completion manifest" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try fixture(tmp.dir);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const aa = arena.allocator();
    try std.testing.expectError(error.PackageLimitExceeded, package.run(a, io, try inputs(aa, tmp.dir, "small"), .{ .max_file_bytes = 1 }));
    try absent(tmp.dir, "small/manifest.json");
    try std.testing.expectError(error.PackageLimitExceeded, package.run(a, io, try inputs(aa, tmp.dir, "count"), .{ .max_files = 2 }));
    try absent(tmp.dir, "count/manifest.json");
    try std.testing.expectError(error.PackageLimitExceeded, package.run(a, io, try inputs(aa, tmp.dir, "total"), .{ .max_total_bytes = 16 }));
    try absent(tmp.dir, "total/manifest.json");
    try tmp.dir.symLink(io, "main.zig", "repo/src/linked.zig", .{});
    try std.testing.expectError(error.UnsafeInput, package.run(a, io, try inputs(aa, tmp.dir, "unsafe"), .{}));
    try absent(tmp.dir, "unsafe/manifest.json");
}

test "allocator failures preserve partial output and never publish a manifest" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try fixture(tmp.dir);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    for ([_]usize{ 0, 1, 2 }) |index| {
        const name = try std.fmt.allocPrint(arena.allocator(), "oom-{d}", .{index});
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        try std.testing.expectError(error.OutOfMemory, package.run(failing.allocator(), io, try inputs(arena.allocator(), tmp.dir, name), .{}));
        try absent(tmp.dir, try std.fmt.allocPrint(arena.allocator(), "{s}/manifest.json", .{name}));
    }
}

test "intermediate symlink in fixed tool root is refused" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try fixture(tmp.dir);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try std.Io.Dir.rename(tmp.dir, "repo/tools", tmp.dir, "actual-tools", io);
    try tmp.dir.symLink(io, "../actual-tools", "repo/tools", .{ .is_directory = true });
    if (package.run(a, io, try inputs(arena.allocator(), tmp.dir, "linked"), .{})) |_| return error.IntermediateSymlinkAccepted else |_| {}
    try absent(tmp.dir, "linked/manifest.json");
}

const FifoProbe = struct {
    var opened: bool = false;
    fn stat(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.StatFileOptions) std.Io.Dir.StatFileError!std.Io.File.Stat {
        var value = try io.vtable.dirStatFile(userdata, dir, path, options);
        if (std.mem.eql(u8, path, "rural")) value.kind = .named_pipe;
        return value;
    }
    fn open(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        if (std.mem.eql(u8, path, "rural")) {
            opened = true;
            // Bound the regression: an actual blocking FIFO open must never run.
            return error.Unexpected;
        }
        return io.vtable.dirOpenFile(userdata, dir, path, options);
    }
};
test "FIFO metadata rejects executable before potentially blocking open" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try fixture(tmp.dir);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    var table = io.vtable.*;
    table.dirStatFile = FifoProbe.stat;
    table.dirOpenFile = FifoProbe.open;
    const guarded: std.Io = .{ .userdata = io.userdata, .vtable = &table };
    FifoProbe.opened = false;
    try std.testing.expectError(error.UnsafeInput, package.run(a, guarded, try inputs(arena.allocator(), tmp.dir, "fifo"), .{}));
    try std.testing.expect(!FifoProbe.opened);
    try absent(tmp.dir, "fifo/manifest.json");
}

test "foreign dependency trees are excluded from the first-party bundle" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try fixture(tmp.dir);
    try tmp.dir.createDirPath(io, "repo/dependencies/raylib");
    try tmp.dir.writeFile(io, .{ .sub_path = "repo/dependencies/raylib/foreign.c", .data = "foreign" });
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try package.run(a, io, try inputs(arena.allocator(), tmp.dir, "owned"), .{});
    try absent(tmp.dir, "owned/dependencies");
    try absent(tmp.dir, "owned/source/dependencies");
}
