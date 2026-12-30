//! Bounded, read-only project observation for an explicitly named source tree.
//! The caller owns the isolated RURAL write; this module never writes source files.
const std = @import("std");

pub const max_files: usize = 16;
pub const max_file_bytes: usize = 64 * 1024;

pub const Allowlist = struct {
    project_id: []u8,
    island_id: []u8,
    main_floor_id: []u8,
    files: [][]u8,

    pub fn deinit(self: *Allowlist, allocator: std.mem.Allocator) void {
        allocator.free(self.project_id);
        allocator.free(self.island_id);
        allocator.free(self.main_floor_id);
        for (self.files) |file| allocator.free(file);
        allocator.free(self.files);
        self.* = undefined;
    }
};

pub const File = struct {
    path: []u8,
    sha256: [32]u8,
    bytes: usize,
};

pub const Capture = struct {
    project_id: []u8,
    island_id: []u8,
    main_floor_id: []u8,
    source_root: []u8,
    source_revision: []u8,
    captured_at_unix_ms: i64,
    source_sha256: [32]u8,
    files: []File,

    pub fn deinit(self: *Capture, allocator: std.mem.Allocator) void {
        allocator.free(self.project_id);
        allocator.free(self.island_id);
        allocator.free(self.main_floor_id);
        allocator.free(self.source_root);
        allocator.free(self.source_revision);
        for (self.files) |file| allocator.free(file.path);
        allocator.free(self.files);
        self.* = undefined;
    }
};

/// Decodes the checked-in finite allowlist. Unknown or malformed input fails closed.
pub fn parseAllowlist(allocator: std.mem.Allocator, bytes: []const u8) !Allowlist {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_file_bytes,
        .allocate = .alloc_always,
    });
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidAllowlist;
    const object = parsed.value.object;
    if (object.count() != 5) return error.InvalidAllowlist;
    const version = object.get("schema_version") orelse return error.InvalidAllowlist;
    if (version != .integer or version.integer != 1) return error.InvalidAllowlist;
    const project_id = try identifier(allocator, object.get("project_id") orelse return error.InvalidAllowlist);
    errdefer allocator.free(project_id);
    const island_id = try identifier(allocator, object.get("island_id") orelse return error.InvalidAllowlist);
    errdefer allocator.free(island_id);
    const main_floor_id = try identifier(allocator, object.get("main_floor_id") orelse return error.InvalidAllowlist);
    errdefer allocator.free(main_floor_id);
    const listed = object.get("files") orelse return error.InvalidAllowlist;
    if (listed != .array or listed.array.items.len == 0 or listed.array.items.len > max_files) return error.InvalidAllowlist;
    var files = try allocator.alloc([]u8, listed.array.items.len);
    var made: usize = 0;
    errdefer {
        for (files[0..made]) |path| allocator.free(path);
        allocator.free(files);
    }
    for (listed.array.items) |value| {
        const path = try relativePath(allocator, value);
        for (files[0..made]) |existing| if (std.mem.eql(u8, existing, path)) {
            allocator.free(path);
            return error.DuplicateAllowlistPath;
        };
        files[made] = path;
        made += 1;
    }
    return .{ .project_id = project_id, .island_id = island_id, .main_floor_id = main_floor_id, .files = files };
}

/// Captures only regular, non-hidden allowlisted files. `source_revision` is an
/// explicit caller-supplied observation (for example the source Git revision).
pub fn capture(allocator: std.mem.Allocator, io: std.Io, allowlist: *const Allowlist, source_root: []const u8, source_revision: []const u8, captured_at_unix_ms: i64) !Capture {
    if (source_revision.len == 0 or source_revision.len > 160) return error.InvalidSourceRevision;
    const canonical_root = try std.Io.Dir.cwd().realPathFileAlloc(io, source_root, allocator);
    defer allocator.free(canonical_root);
    const root = try allocator.dupe(u8, canonical_root);
    errdefer allocator.free(root);
    var files = try allocator.alloc(File, allowlist.files.len);
    var made: usize = 0;
    errdefer {
        for (files[0..made]) |file| allocator.free(file.path);
        allocator.free(files);
    }
    for (allowlist.files) |relative| {
        const requested = try std.fs.path.join(allocator, &.{ root, relative });
        defer allocator.free(requested);
        const resolved = try std.Io.Dir.cwd().realPathFileAlloc(io, requested, allocator);
        defer allocator.free(resolved);
        if (!withinRoot(root, resolved)) return error.SourceEscapesRoot;
        const stat = try std.Io.Dir.cwd().statFile(io, resolved, .{ .follow_symlinks = false });
        if (stat.kind != .file or stat.size > max_file_bytes) return error.InvalidSourceFile;
        // Validate the opened file before reading, since the resolved path may
        // have changed since the initial containment check.
        const file = try std.Io.Dir.cwd().openFile(io, resolved, .{ .follow_symlinks = false, .allow_directory = false });
        defer file.close(io);
        var opened_path: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const opened_len = try file.realPath(io, &opened_path);
        if (!withinRoot(root, opened_path[0..opened_len])) return error.SourceEscapesRoot;
        if (!sameFileVersion(stat, try file.stat(io))) return error.SourceChanged;
        var reader = file.reader(io, &.{});
        const contents = reader.interface.allocRemaining(allocator, .limited(max_file_bytes)) catch |err| switch (err) {
            error.ReadFailed => return reader.err.?,
            else => |e| return e,
        };
        defer allocator.free(contents);
        if (contents.len != stat.size or !sameFileVersion(stat, try file.stat(io))) return error.SourceChanged;
        if (!sameFileVersion(stat, try std.Io.Dir.cwd().statFile(io, resolved, .{ .follow_symlinks = false }))) return error.SourceChanged;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(contents, &digest, .{});
        files[made] = .{ .path = try allocator.dupe(u8, relative), .sha256 = digest, .bytes = contents.len };
        made += 1;
    }
    return .{
        .project_id = try allocator.dupe(u8, allowlist.project_id),
        .island_id = try allocator.dupe(u8, allowlist.island_id),
        .main_floor_id = try allocator.dupe(u8, allowlist.main_floor_id),
        .source_root = root,
        .source_revision = try allocator.dupe(u8, source_revision),
        .captured_at_unix_ms = captured_at_unix_ms,
        .source_sha256 = aggregateHash(files),
        .files = files,
    };
}

fn sameFileVersion(before: std.Io.File.Stat, after: std.Io.File.Stat) bool {
    return before.inode == after.inode and before.kind == after.kind and before.size == after.size and
        before.mtime.nanoseconds == after.mtime.nanoseconds and before.ctime.nanoseconds == after.ctime.nanoseconds;
}

/// Re-reads exactly the already recorded file paths and compares their content
/// hash. It does not follow a source symlink out of the captured root.
pub fn verifyUnchanged(allocator: std.mem.Allocator, io: std.Io, observed: *const Capture) !void {
    var allowlist = try cloneAllowlist(allocator, observed);
    defer allowlist.deinit(allocator);
    var current = try capture(allocator, io, &allowlist, observed.source_root, observed.source_revision, observed.captured_at_unix_ms);
    defer current.deinit(allocator);
    if (!std.mem.eql(u8, &observed.source_sha256, &current.source_sha256)) return error.SourceChanged;
}

fn cloneAllowlist(allocator: std.mem.Allocator, observed: *const Capture) !Allowlist {
    const project_id = try allocator.dupe(u8, observed.project_id);
    errdefer allocator.free(project_id);
    const island_id = try allocator.dupe(u8, observed.island_id);
    errdefer allocator.free(island_id);
    const main_floor_id = try allocator.dupe(u8, observed.main_floor_id);
    errdefer allocator.free(main_floor_id);
    const files = try allocator.alloc([]u8, observed.files.len);
    var made: usize = 0;
    errdefer {
        for (files[0..made]) |path| allocator.free(path);
        allocator.free(files);
    }
    for (observed.files) |file| {
        files[made] = try allocator.dupe(u8, file.path);
        made += 1;
    }
    return .{ .project_id = project_id, .island_id = island_id, .main_floor_id = main_floor_id, .files = files };
}

/// Creates a bounded ordinary-document body which can be persisted through the
/// local document service. File contents never enter the prototype store.
pub fn bodyJson(allocator: std.mem.Allocator, observed: *const Capture) ![]u8 {
    var hexes = try allocator.alloc([64]u8, observed.files.len);
    defer allocator.free(hexes);
    var entries = try allocator.alloc(FileJson, observed.files.len);
    defer allocator.free(entries);
    for (observed.files, 0..) |file, index| {
        hexLower(&hexes[index], file.sha256);
        entries[index] = .{ .path = file.path, .sha256 = hexes[index][0..], .bytes = file.bytes };
    }
    var source_hex: [64]u8 = undefined;
    hexLower(&source_hex, observed.source_sha256);
    const capture_time = try std.fmt.allocPrint(allocator, "{d}", .{observed.captured_at_unix_ms});
    defer allocator.free(capture_time);
    return std.json.Stringify.valueAlloc(allocator, .{
        .kind = "read-only-project-observation",
        .project_id = observed.project_id,
        .island_id = observed.island_id,
        .main_floor_id = observed.main_floor_id,
        .source_root = observed.source_root,
        .source_revision = observed.source_revision,
        .captured_at_unix_ms = capture_time,
        .source_sha256 = source_hex[0..],
        .files = entries,
    }, .{});
}

const FileJson = struct { path: []const u8, sha256: []const u8, bytes: usize };

fn identifier(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    if (value != .string or value.string.len == 0 or value.string.len > 160) return error.InvalidAllowlist;
    for (value.string) |byte| if (!(std.ascii.isAlphanumeric(byte) or byte == '-' or byte == '_')) return error.InvalidAllowlist;
    return allocator.dupe(u8, value.string);
}

fn relativePath(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    if (value != .string or value.string.len == 0 or value.string.len > 240 or std.fs.path.isAbsolute(value.string)) return error.InvalidAllowlist;
    var pieces = std.mem.splitScalar(u8, value.string, '/');
    while (pieces.next()) |piece| {
        if (piece.len == 0 or std.mem.eql(u8, piece, ".") or std.mem.eql(u8, piece, "..") or piece[0] == '.') return error.InvalidAllowlist;
        if (std.mem.indexOfAny(u8, piece, "\\\r\n") != null or sensitiveName(piece)) return error.InvalidAllowlist;
    }
    return allocator.dupe(u8, value.string);
}

fn sensitiveName(name: []const u8) bool {
    return containsIgnoreCase(name, "credential") or containsIgnoreCase(name, "secret") or
        containsIgnoreCase(name, "token") or containsIgnoreCase(name, "password");
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    var start: usize = 0;
    while (start + needle.len <= haystack.len) : (start += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[start .. start + needle.len], needle)) return true;
    }
    return false;
}

fn withinRoot(root: []const u8, path: []const u8) bool {
    return std.mem.eql(u8, root, path) or (std.mem.startsWith(u8, path, root) and path.len > root.len and path[root.len] == std.fs.path.sep);
}

fn aggregateHash(files: []const File) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("rural/project-observation/v1\x00");
    for (files) |file| {
        hasher.update(file.path);
        hasher.update("\x00");
        hasher.update(&file.sha256);
    }
    return hasher.finalResult();
}

fn hexLower(output: *[64]u8, digest: [32]u8) void {
    const alphabet = "0123456789abcdef";
    for (digest, 0..) |byte, index| {
        output[index * 2] = alphabet[byte >> 4];
        output[index * 2 + 1] = alphabet[byte & 0x0f];
    }
}

test "relativePath rejects invalid guard inputs and accepts boundary lengths" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidAllowlist, relativePath(allocator, .{ .integer = 0 }));
    try std.testing.expectError(error.InvalidAllowlist, relativePath(allocator, .{ .bool = true }));
    try std.testing.expectError(error.InvalidAllowlist, relativePath(allocator, .{ .string = "" }));
    try std.testing.expectError(error.InvalidAllowlist, relativePath(allocator, .{ .string = "/absolute/path" }));
    var long_buf: [241]u8 = undefined;
    @memset(&long_buf, 'a');
    try std.testing.expectError(error.InvalidAllowlist, relativePath(allocator, .{ .string = &long_buf }));
    var max_buf: [240]u8 = undefined;
    @memset(&max_buf, 'a');
    const max_path = try relativePath(allocator, .{ .string = &max_buf });
    defer allocator.free(max_path);
    try std.testing.expectEqual(@as(usize, 240), max_path.len);
    const one_path = try relativePath(allocator, .{ .string = "a" });
    defer allocator.free(one_path);
    try std.testing.expectEqualSlices(u8, "a", one_path);
}

test "sensitiveName detects credential/secret/token/password case-insensitively" {
    try std.testing.expect(sensitiveName("credential"));
    try std.testing.expect(sensitiveName("my-Credentials.json"));
    try std.testing.expect(sensitiveName("SECRET"));
    try std.testing.expect(sensitiveName("secret-middle"));
    try std.testing.expect(sensitiveName("Token"));
    try std.testing.expect(sensitiveName("my-token-id"));
    try std.testing.expect(sensitiveName("db-password-old"));
    try std.testing.expect(sensitiveName("PASSWORD"));
    try std.testing.expect(!sensitiveName("main.zig"));
    try std.testing.expect(!sensitiveName("readme"));
    try std.testing.expect(!sensitiveName(""));
}
