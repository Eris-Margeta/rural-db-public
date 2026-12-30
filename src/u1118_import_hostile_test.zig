const std = @import("std");
const builtin = @import("builtin");
const rural = @import("rural");
const project = rural.project_import;

const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const capture_time = 1_789_000_000_000;

const observation_schema: rural.document_schema.Definition = .{
    .id = "project-observation",
    .version = 1,
    .fields = &.{
        .{ .name = "kind", .primitive = .string, .required = true, .max_len = 64 },
        .{ .name = "project_id", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "island_id", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "main_floor_id", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "source_root", .primitive = .string, .required = true, .max_len = 4096 },
        .{ .name = "source_revision", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "captured_at_unix_ms", .primitive = .string, .required = true, .max_len = 20 },
        .{ .name = "source_sha256", .primitive = .string, .required = true, .max_len = 64 },
        .{ .name = "files", .primitive = .array, .required = true },
    },
};

fn parse(paths: []const []const u8) !project.Allowlist {
    const json = try std.json.Stringify.valueAlloc(allocator, .{
        .schema_version = 1,
        .project_id = "fixture",
        .island_id = "island",
        .main_floor_id = "floor",
        .files = paths,
    }, .{});
    defer allocator.free(json);
    return project.parseAllowlist(allocator, json);
}

fn capture(dir: std.Io.Dir, root: []const u8, paths: []const []const u8, capture_io: std.Io) !project.Capture {
    const absolute = try dir.realPathFileAlloc(io, root, allocator);
    defer allocator.free(absolute);
    var allowlist = try parse(paths);
    defer allowlist.deinit(allocator);
    return project.capture(allocator, capture_io, &allowlist, absolute, "fixed-revision", capture_time);
}

fn expectFile(dir: std.Io.Dir, path: []const u8, expected: []const u8) !void {
    const actual = try dir.readFileAlloc(io, path, allocator, .limited(project.max_file_bytes));
    defer allocator.free(actual);
    try testing.expectEqualStrings(expected, actual);
}

fn expectEntries(dir: std.Io.Dir, expected: []const []const u8) !void {
    var iterator = dir.iterate();
    var count: usize = 0;
    while (try iterator.next(io)) |entry| {
        for (expected) |name| {
            if (std.mem.eql(u8, entry.name, name)) break;
        } else return error.UnexpectedDirectoryEntry;
        count += 1;
    }
    try testing.expectEqual(expected.len, count);
}

test "import hostile: parent traversal is refused" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "source", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "outside.txt", .data = "untouched" });
    try testing.expectError(error.InvalidAllowlist, capture(tmp.dir, "source", &.{"../outside.txt"}, io));
    try expectFile(tmp.dir, "outside.txt", "untouched");
    try expectEntries(tmp.dir, &.{ "source", "outside.txt" });
}

test "import hostile: an absolute name is refused" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "source", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "outside.txt", .data = "untouched" });
    const outside = try tmp.dir.realPathFileAlloc(io, "outside.txt", allocator);
    defer allocator.free(outside);
    try testing.expectError(error.InvalidAllowlist, capture(tmp.dir, "source", &.{outside}, io));
    try expectFile(tmp.dir, "outside.txt", "untouched");
    try expectEntries(tmp.dir, &.{ "source", "outside.txt" });
}

test "import hostile: file and directory symlinks cannot leave the source" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "source");
    try tmp.dir.createDirPath(io, "source-sibling");
    try tmp.dir.writeFile(io, .{ .sub_path = "source-sibling/witness.txt", .data = "untouched" });
    try tmp.dir.symLink(io, "../source-sibling/witness.txt", "source/leaf", .{});
    try tmp.dir.symLink(io, "../source-sibling", "source/intermediate", .{ .is_directory = true });
    for ([_][]const u8{ "leaf", "intermediate/witness.txt" }) |path| {
        try testing.expectError(error.SourceEscapesRoot, capture(tmp.dir, "source", &.{path}, io));
    }
    try expectFile(tmp.dir, "source-sibling/witness.txt", "untouched");
    try expectEntries(tmp.dir, &.{ "source", "source-sibling" });
}

test "import hostile: a large tree is bounded by the file allowlist" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const count = 512;
    var names: [count][24]u8 = undefined;
    var paths: [count][]const u8 = undefined;
    for (&names, &paths, 0..) |*name, *path, index| {
        path.* = try std.fmt.bufPrint(name, "entry-{d}.txt", .{index});
        try tmp.dir.writeFile(io, .{ .sub_path = path.*, .data = "" });
    }

    try testing.expectError(error.InvalidAllowlist, capture(tmp.dir, ".", &paths, io));
    var bounded = try capture(tmp.dir, ".", paths[0..project.max_files], io);
    defer bounded.deinit(allocator);
    try testing.expectEqual(project.max_files, bounded.files.len);
    for (bounded.files, paths[0..project.max_files]) |file, path| {
        try testing.expectEqualStrings(path, file.path);
    }
}

test "import hostile: deeply nested names are constrained by the path bound" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const accepted = "d/" ** 116 ++ "file.txt"; // 240 bytes
    const rejected = "d/" ** 117 ++ "1234567"; // 241 bytes
    for ([_][]const u8{ accepted, rejected }) |path| {
        try tmp.dir.createDirPath(io, std.fs.path.dirname(path).?);
        try tmp.dir.writeFile(io, .{ .sub_path = path, .data = "nested" });
    }
    try testing.expectError(error.InvalidAllowlist, capture(tmp.dir, ".", &.{rejected}, io));
    var bounded = try capture(tmp.dir, ".", &.{accepted}, io);
    defer bounded.deinit(allocator);
    try testing.expectEqual(@as(usize, 1), bounded.files.len);
    try testing.expectEqualStrings(accepted, bounded.files[0].path);
    try testing.expectEqual(@as(usize, "nested".len), bounded.files[0].bytes);
}

test "import hostile: a non-UTF-8 filename is ignored or refused explicitly" {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const bad_name = "bad-\xff.txt";
    try tmp.dir.writeFile(io, .{ .sub_path = bad_name, .data = "raw bytes" });
    try tmp.dir.writeFile(io, .{ .sub_path = "valid.txt", .data = "plain text" });

    const malformed_json =
        "{\"schema_version\":1,\"project_id\":\"fixture\",\"island_id\":\"island\",\"main_floor_id\":\"floor\",\"files\":[\"" ++ bad_name ++ "\"]}";
    try testing.expectError(error.SyntaxError, project.parseAllowlist(allocator, malformed_json));

    var bounded = try capture(tmp.dir, ".", &.{"valid.txt"}, io);
    defer bounded.deinit(allocator);
    try testing.expectEqual(@as(usize, 1), bounded.files.len);
    try testing.expectEqualStrings("valid.txt", bounded.files[0].path);
    try expectFile(tmp.dir, bad_name, "raw bytes");
    try expectEntries(tmp.dir, &.{ bad_name, "valid.txt" });
}

const ChangeOnRead = struct {
    threadlocal var source: ?std.Io.Dir = null;

    fn read(userdata: ?*anyopaque, file: std.Io.File, data: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
        const count = try io.vtable.fileReadPositional(userdata, file, data, offset);
        if (count != 0) {
            if (source) |dir| {
                dir.writeFile(io, .{ .sub_path = "changing.txt", .data = "new" }) catch return error.Unexpected;
                source = null;
            }
        }
        return count;
    }
};

test "import hostile: a file changed during its read is refused" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "changing.txt", .data = "original data" });

    var vtable = io.vtable.*;
    vtable.fileReadPositional = ChangeOnRead.read;
    ChangeOnRead.source = tmp.dir;
    defer ChangeOnRead.source = null;
    const changing_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    try testing.expectError(error.SourceChanged, capture(tmp.dir, ".", &.{"changing.txt"}, changing_io));
    try testing.expect(ChangeOnRead.source == null);
    try expectFile(tmp.dir, "changing.txt", "new");
    try expectEntries(tmp.dir, &.{"changing.txt"});
}

test "import hostile: verification detects an equal-length source edit" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "changing.txt", .data = "first" });
    var observed = try capture(tmp.dir, ".", &.{"changing.txt"}, io);
    defer observed.deinit(allocator);
    try tmp.dir.writeFile(io, .{ .sub_path = "changing.txt", .data = "other" });
    try testing.expectError(error.SourceChanged, project.verifyUnchanged(allocator, io, &observed));
}

test "import hostile: an empty project cannot produce an observation" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try testing.expectError(error.InvalidAllowlist, capture(tmp.dir, ".", &.{}, io));
    try testing.expectError(error.FileNotFound, capture(tmp.dir, ".", &.{"missing.txt"}, io));
    try expectEntries(tmp.dir, &.{});
}

fn persist(parent: std.Io.Dir, store: []const u8, observed: *const project.Capture, body: []const u8) !rural.state_engine.Receipt {
    var database = try rural.database.Database.open(allocator, io, parent, store, .{
        .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 256 * 1024 },
        .state = .{ .max_records_per_branch = 16, .max_branches = 4, .max_receipts = rural.store_limits.min_max_receipts },
    });
    defer database.close();
    var service = rural.service_wiring.LocalDocumentService.init(allocator, &database);
    const status = try database.status();
    const result = try service.create(.{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch }, .{
        .request_id = observed.source_sha256[0..16].*,
        .branch_id = 1,
        .expected_head = 0,
        .collection = "project-observations",
        .id = observed.project_id,
        .schema = observation_schema,
        .owner_id = "local-owner",
        .scope_id = observed.main_floor_id,
        .body_json = body,
    });
    try testing.expect(!result.replayed);
    const stored = (try service.get(1, "project-observations", observed.project_id)) orelse return error.MissingObservation;
    defer allocator.free(stored);
    const stored_json = try std.json.parseFromSlice(std.json.Value, allocator, stored, .{});
    defer stored_json.deinit();
    const stored_body = stored_json.value.object.get("body") orelse return error.MissingObservation;
    const canonical_body = try std.json.Stringify.valueAlloc(allocator, stored_body, .{});
    defer allocator.free(canonical_body);
    try testing.expectEqualStrings(body, canonical_body);
    return result.receipt;
}

test "import hostile: case-distinct files produce identical receipts and source roots on repeat" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(io, "source", .{ .open_options = .{ .iterate = true } });
    defer source.close(io);
    try source.writeFile(io, .{ .sub_path = "Readme.txt", .data = "mixed case", .flags = .{ .exclusive = true } });
    source.writeFile(io, .{ .sub_path = "README.txt", .data = "upper case", .flags = .{ .exclusive = true } }) catch |err| switch (err) {
        error.PathAlreadyExists => return error.SkipZigTest,
        else => |e| return e,
    };
    try tmp.dir.writeFile(io, .{ .sub_path = "witness.txt", .data = "untouched" });

    const paths = &.{ "Readme.txt", "README.txt" };
    var first = try capture(tmp.dir, "source", paths, io);
    defer first.deinit(allocator);
    var second = try capture(tmp.dir, "source", paths, io);
    defer second.deinit(allocator);
    try testing.expectEqual(@as(usize, 2), first.files.len);
    try testing.expectEqualStrings(paths[0], first.files[0].path);
    try testing.expectEqualStrings(paths[1], first.files[1].path);
    try testing.expect(!std.mem.eql(u8, &first.files[0].sha256, &first.files[1].sha256));
    try testing.expectEqualStrings(first.source_root, second.source_root);
    try testing.expectEqual(first.source_sha256, second.source_sha256);

    const first_body = try project.bodyJson(allocator, &first);
    defer allocator.free(first_body);
    const second_body = try project.bodyJson(allocator, &second);
    defer allocator.free(second_body);
    try testing.expectEqualStrings(first_body, second_body);
    const first_receipt = try persist(tmp.dir, "store-a", &first, first_body);
    const second_receipt = try persist(tmp.dir, "store-b", &second, second_body);
    try testing.expectEqualDeep(first_receipt, second_receipt);

    try expectFile(source, paths[0], "mixed case");
    try expectFile(source, paths[1], "upper case");
    try expectFile(tmp.dir, "witness.txt", "untouched");
    try expectEntries(source, paths);
    try expectEntries(tmp.dir, &.{ "source", "witness.txt", "store-a", "store-b" });
}
