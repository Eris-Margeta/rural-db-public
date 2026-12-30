//! Fixed-input unsigned local bundle writer. No fetch, process launch or cleanup.
const std = @import("std");
const A = std.mem.Allocator;
const Io = std.Io;
pub const Limits = struct { max_files: usize = 10000, max_file_bytes: u64 = 64 * 1024 * 1024, max_total_bytes: u64 = 256 * 1024 * 1024, max_depth: usize = 32 };
pub const Inputs = struct { output: []const u8, repository: []const u8, rural: []const u8, visual: []const u8, launcher: []const u8 };
const Row = struct { path: []const u8, bytes: u64, sha256: []const u8, executable: bool };
const fixed = [_][]const u8{ "build.zig", "build.zig.zon", "VERSION", ".zig-version", "scripts/zig.sh", "src/visual/native_macos.m", "tests/fixtures/prototype/v1/wire.json", "tests/fixtures/prototype/v1/project-allowlist.json", "tests/fixtures/prototype/v1/recipe.json", "tests/fixtures/prototype/v1/expected.json", "tests/fixtures/prototype/v1/bridge-wire-golden.json" };

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 6) return error.InvalidArguments;
    try run(init.gpa, init.io, .{ .output = args[1], .repository = args[2], .rural = args[3], .visual = args[4], .launcher = args[5] }, .{});
}

pub fn run(allocator: A, io: Io, inputs: Inputs, limits: Limits) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const parent = try openDirectory(io, std.fs.path.dirname(inputs.output) orelse ".");
    defer parent.close(io);
    const leaf = std.fs.path.basename(inputs.output);
    try validComponent(leaf);
    try parent.createDir(io, leaf, .fromMode(0o755));
    const out = try parent.openDir(io, leaf, .{ .follow_symlinks = false });
    defer out.close(io);
    var writer: Writer = .{ .a = a, .io = io, .out = out, .limits = limits };
    try writer.path(inputs.rural, "bin/rural", true);
    try writer.path(inputs.visual, "bin/rural-visual", true);
    try writer.path(inputs.launcher, "bin/universe2077", true);
    const repo = try openDirectory(io, inputs.repository);
    defer repo.close(io);
    for (fixed) |name| try writer.copyRelative(repo, name, try std.fmt.allocPrint(a, "source/{s}", .{name}), std.mem.eql(u8, name, "scripts/zig.sh"));
    for ([_][]const u8{ "src", "tests", "tools/prototype" }) |name| {
        const walked = try descend(io, repo, name);
        defer walked.close(io);
        const dir = try walked.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
        defer dir.close(io);
        try writer.tree(dir, try std.fmt.allocPrint(a, "source/{s}", .{name}), ".zig", 0);
    }
    const docs_parent = try descend(io, repo, "docs/prototype");
    defer docs_parent.close(io);
    const docs = try docs_parent.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer docs.close(io);
    try writer.tree(docs, "", ".md", 0);
    try writer.tree(docs, "source/docs/prototype", ".md", 0);
    std.mem.sort(Row, writer.rows.items, {}, struct {
        fn less(_: void, left: Row, right: Row) bool { return std.mem.lessThan(u8, left.path, right.path); }
    }.less);
    const manifest = try std.json.Stringify.valueAlloc(a, .{ .format = "rural.bundle/1", .files = writer.rows.items }, .{});
    if (writer.rows.items.len >= limits.max_files or manifest.len > limits.max_file_bytes or manifest.len > limits.max_total_bytes -| writer.total) return error.PackageLimitExceeded;
    const file = try out.createFile(io, "manifest.json", .{ .exclusive = true, .permissions = .fromMode(0o644) });
    defer file.close(io);
    try file.writePositionalAll(io, manifest, 0);
    try file.sync(io);
}

const Writer = struct {
    a: A, io: Io, out: Io.Dir, limits: Limits,
    rows: std.ArrayList(Row) = .empty,
    total: u64 = 0,
    visited: usize = 0,
    fn path(self: *Writer, source: []const u8, destination: []const u8, executable: bool) !void {
        const parent = try openDirectory(self.io, std.fs.path.dirname(source) orelse ".");
        defer parent.close(self.io);
        try self.copy(parent, std.fs.path.basename(source), destination, executable);
    }
    fn copyRelative(self: *Writer, root: Io.Dir, source: []const u8, destination: []const u8, executable: bool) !void {
        const parent = try descend(self.io, root, std.fs.path.dirname(source) orelse ".");
        defer parent.close(self.io);
        try self.copy(parent, std.fs.path.basename(source), destination, executable);
    }
    fn copy(self: *Writer, root: Io.Dir, source: []const u8, destination: []const u8, executable: bool) !void {
        try validComponent(source);
        const admission = try root.statFile(self.io, source, .{ .follow_symlinks = false });
        if (admission.kind != .file) return error.UnsafeInput;
        const input = try root.openFile(self.io, source, .{ .follow_symlinks = false, .allow_directory = false });
        defer input.close(self.io);
        const before = try input.stat(self.io);
        if (before.kind != .file) return error.UnsafeInput;
        if (self.rows.items.len >= self.limits.max_files or before.size > self.limits.max_file_bytes or before.size > self.limits.max_total_bytes -| self.total) return error.PackageLimitExceeded;
        try self.out.createDirPath(self.io, std.fs.path.dirname(destination) orelse ".");
        const output = try self.out.createFile(self.io, destination, .{ .exclusive = true, .permissions = .fromMode(if (executable) 0o755 else 0o644) });
        defer output.close(self.io);
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var buffer: [64 * 1024]u8 = undefined;
        var offset: u64 = 0;
        while (offset < before.size) {
            const length: usize = @intCast(@min(buffer.len, before.size - offset));
            if (try input.readPositionalAll(self.io, buffer[0..length], offset) != length) return error.InputChanged;
            hasher.update(buffer[0..length]);
            try output.writePositionalAll(self.io, buffer[0..length], offset);
            offset += length;
        }
        const after = try input.stat(self.io);
        if (after.size != before.size or after.mtime.nanoseconds != before.mtime.nanoseconds or after.ctime.nanoseconds != before.ctime.nanoseconds) return error.InputChanged;
        try output.setPermissions(self.io, .fromMode(if (executable) 0o755 else 0o644));
        try output.sync(self.io);
        self.total += before.size;
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        try self.rows.append(self.a, .{ .path = try self.a.dupe(u8, destination), .bytes = before.size, .sha256 = try self.a.dupe(u8, &std.fmt.bytesToHex(digest, .lower)), .executable = executable });
    }
    fn tree(self: *Writer, dir: Io.Dir, destination: []const u8, extension: ?[]const u8, depth: usize) !void {
        if (depth >= self.limits.max_depth) return error.PackageLimitExceeded;
        var it = dir.iterate();
        while (try it.next(self.io)) |entry| {
            self.visited += 1;
            if (self.visited > self.limits.max_files) return error.PackageLimitExceeded;
            try validComponent(entry.name);
            if (entry.name[0] == '.' or std.mem.eql(u8, entry.name, "node_modules") or std.mem.eql(u8, entry.name, "zig-out")) continue;
            const stat = try dir.statFile(self.io, entry.name, .{ .follow_symlinks = false });
            if (stat.kind == .sym_link) return error.UnsafeInput;
            const target = if (destination.len == 0) try self.a.dupe(u8, entry.name) else try std.fmt.allocPrint(self.a, "{s}/{s}", .{ destination, entry.name });
            if (stat.kind == .directory) {
                const child = try dir.openDir(self.io, entry.name, .{ .iterate = true, .follow_symlinks = false });
                defer child.close(self.io);
                try self.tree(child, target, extension, depth + 1);
            } else if (stat.kind != .file) return error.UnsafeInput else if (extension == null or std.mem.endsWith(u8, entry.name, extension.?)) try self.copy(dir, entry.name, target, false);
        }
    }
};

fn validComponent(value: []const u8) !void {
    if (value.len == 0 or std.mem.eql(u8, value, ".") or std.mem.eql(u8, value, "..")) return error.InvalidPath;
    for (value) |byte| if (byte == '/' or byte == '\\' or byte < 0x20 or byte == 0x7f) return error.InvalidPath;
}
fn descend(io: Io, root: Io.Dir, path: []const u8) !Io.Dir {
    var dir = try root.openDir(io, ".", .{ .follow_symlinks = false });
    errdefer dir.close(io);
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        try validComponent(part);
        const next = try dir.openDir(io, part, .{ .follow_symlinks = false });
        dir.close(io);
        dir = next;
    }
    return dir;
}
fn openDirectory(io: Io, path: []const u8) !Io.Dir {
    if (std.fs.path.isAbsolute(path)) {
        const root = try Io.Dir.cwd().openDir(io, "/", .{ .follow_symlinks = false });
        defer root.close(io);
        return descend(io, root, path);
    }
    return descend(io, Io.Dir.cwd(), path);
}
