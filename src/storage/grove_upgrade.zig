//! ABI 1.7 RS-09 upgrade-copy (design note RS-09).
//! Converts a closed store into a new store in this archive's current format.
//! Containers may change between formats; content (receipt bytes, chain
//! hashes, arena addresses, CAS values, `.embedder/`) is copied unchanged.
//! This archive writes exactly one v1 format ("RGRV0002"), so a current source
//! is copied file for file (UC-5). A later format adds its converter here and
//! keeps this path for sources that are already current.
//! Order: source LOCK (exclusive, read-only open), source --check clean, then
//! every file and directory synced, LOCK created, FORMAT published last
//! (FORMAT.upgrade -> FORMAT): a killed copy has no FORMAT and refuses to open.
const std = @import("std");
const fsck = @import("grove_fsck.zig");
const A = std.mem.Allocator;
const Io = std.Io;

pub const Class = struct {
    class: []const u8,
    items_read: u64 = 0,
    items_written: u64 = 0,
    bytes: u64 = 0,
};
pub const flag_plan: u32 = 1;
const class_names = [_][]const u8{ "arena", "log", "embedder", "root" };
const max_depth = 16;

fn classOf(name: []const u8) usize {
    if (std.mem.eql(u8, name, "arena")) return 0;
    if (std.mem.eql(u8, name, "log")) return 1;
    if (std.mem.eql(u8, name, ".embedder")) return 2;
    return 3;
}
/// Same certification rule as grove_maintenance.checkExit == 0.
fn clean(r: *const fsck.Report) bool {
    return r.complete and r.clean and r.counts.findings == 0 and r.verdict == .clean;
}
fn syncDir(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}
fn readAll(a: A, io: Io, dir: Io.Dir, name: []const u8, limit: usize) ![]u8 {
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size > limit) return error.Corrupt;
    const out = try a.alloc(u8, @intCast(stat.size));
    errdefer a.free(out);
    if (try file.readPositionalAll(io, out, 0) != out.len) return error.Corrupt;
    return out;
}

pub fn Codec(comptime f: type) type {
    return struct {
        const checker = fsck.Codec(f);
        pub const Options = struct { local_node: ?[]const u8 = null, plan: bool = false };
        pub const Report = struct {
            schema_version: u32 = 1,
            operation: []const u8 = "upgrade_copy",
            operation_status: []const u8 = "planned",
            source_format: []const u8 = f.magic,
            destination_format: []const u8 = f.magic,
            converted: bool = false,
            destination_clean: bool = false,
            classes: [class_names.len]Class = .{ .{ .class = class_names[0] }, .{ .class = class_names[1] }, .{ .class = class_names[2] }, .{ .class = class_names[3] } },

            pub fn json(self: *const Report, a: A) ![]u8 {
                return std.json.Stringify.valueAlloc(a, self.*, .{});
            }
        };

        const Walk = struct {
            io: Io,
            report: *Report,
            buffer: []u8,

            fn dir(self: *Walk, src: Io.Dir, dst: ?Io.Dir, depth: usize, inherited: usize) !void {
                if (depth > max_depth) return error.Corrupt;
                const io = self.io;
                var it = src.iterate();
                while (try it.next(io)) |entry| {
                    if (depth == 0 and (std.mem.eql(u8, entry.name, "LOCK") or std.mem.eql(u8, entry.name, "FORMAT"))) continue;
                    const class = if (depth == 0) classOf(entry.name) else inherited;
                    const c = &self.report.classes[class];
                    switch (entry.kind) {
                        .directory => {
                            const sub = try src.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false });
                            defer sub.close(io);
                            c.items_read += 1;
                            var out: ?Io.Dir = null;
                            if (dst) |d| {
                                try d.createDir(io, entry.name, .default_dir);
                                out = try d.openDir(io, entry.name, .{ .follow_symlinks = false });
                                c.items_written += 1;
                            }
                            defer if (out) |o| o.close(io);
                            try self.dir(sub, out, depth + 1, class);
                            if (out) |o| try syncDir(io, o);
                        },
                        .file => try self.file(src, dst, entry.name, c),
                        // A store holds only files and directories; links or devices are damage.
                        else => return error.Corrupt,
                    }
                }
            }
            fn file(self: *Walk, src: Io.Dir, dst: ?Io.Dir, name: []const u8, c: *Class) !void {
                const io = self.io;
                const in = try src.openFile(io, name, .{ .follow_symlinks = false });
                defer in.close(io);
                const stat = try in.stat(io);
                if (stat.kind != .file) return error.Corrupt;
                c.items_read += 1;
                c.bytes += stat.size;
                const d = dst orelse return;
                const out = try d.createFile(io, name, .{ .exclusive = true, .read = true });
                defer out.close(io);
                var offset: u64 = 0;
                while (offset < stat.size) {
                    const n: usize = @intCast(@min(@as(u64, self.buffer.len), stat.size - offset));
                    if (try in.readPositionalAll(io, self.buffer[0..n], offset) != n) return error.Corrupt;
                    try out.writePositionalAll(io, self.buffer[0..n], offset);
                    offset += n;
                }
                try out.sync(io);
                c.items_written += 1;
            }
        };

        /// Absent (false) or an empty directory (true); anything else refuses.
        fn destinationExists(io: Io, parent: Io.Dir, name: []const u8) !bool {
            const stat = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return false,
                else => return err,
            };
            if (stat.kind != .directory) return error.DestinationNotEmpty;
            const dir = try parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
            defer dir.close(io);
            var it = dir.iterate();
            if (try it.next(io) != null) return error.DestinationNotEmpty;
            return true;
        }

        /// `src` is a store directory opened without following symlinks; the
        /// destination is `dst_name` inside `dst_parent` and must be absent or
        /// empty. It is created only after the source checked clean. Plan mode
        /// writes nothing anywhere.
        pub fn copy(a: A, io: Io, src: Io.Dir, dst_parent: Io.Dir, dst_name: []const u8, options: Options) !Report {
            if (dst_name.len == 0 or std.mem.eql(u8, dst_name, ".") or std.mem.eql(u8, dst_name, "..") or std.mem.indexOfScalar(u8, dst_name, '/') != null) return error.InvalidPath;
            const dst_existed = try destinationExists(io, dst_parent, dst_name);
            const lock = src.openFile(io, "LOCK", .{ .follow_symlinks = false, .lock = .exclusive, .lock_nonblocking = true }) catch |err| switch (err) {
                error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.Corrupt,
                else => return error.LockUnavailable,
            };
            defer {
                lock.unlock(io);
                lock.close(io);
            }
            const marker = readAll(a, io, src, "FORMAT", 1 << 20) catch |err| switch (err) {
                error.FileNotFound => return error.UnsupportedVersion,
                else => return err,
            };
            defer a.free(marker);
            if (marker.len < 8 or !std.mem.eql(u8, marker[0..8], f.magic)) return error.UnsupportedVersion;
            const identity = try f.decodeFormat(a, marker);
            defer identity.deinit(a);
            if (options.local_node) |n| if (!std.mem.eql(u8, n, identity.node)) return error.WrongLocalNode;
            {
                var check = try checker.check(a, io, src, .{ .held_lock = lock });
                defer check.deinit();
                if (!clean(&check)) return error.Corrupt;
            }
            var report: Report = .{};
            const buffer = try a.alloc(u8, 64 * 1024);
            defer a.free(buffer);
            var walk: Walk = .{ .io = io, .report = &report, .buffer = buffer };
            if (options.plan) {
                try walk.dir(src, null, 0, 0);
                return report;
            }
            if (!dst_existed) {
                dst_parent.createDir(io, dst_name, .default_dir) catch |err| switch (err) {
                    error.PathAlreadyExists => {},
                    else => return err,
                };
                try syncDir(io, dst_parent);
            }
            const dst = try dst_parent.openDir(io, dst_name, .{ .iterate = true, .follow_symlinks = false });
            defer dst.close(io);
            // A racing writer between the emptiness check and now refuses.
            var again = dst.iterate();
            if (try again.next(io) != null) return error.DestinationNotEmpty;
            try walk.dir(src, dst, 0, 0);
            const new_lock = try dst.createFile(io, "LOCK", .{ .exclusive = true, .permissions = .fromMode(0o600) });
            new_lock.close(io);
            {
                const next = try dst.createFile(io, "FORMAT.upgrade", .{ .exclusive = true });
                defer next.close(io);
                try next.writePositionalAll(io, marker, 0);
                try next.sync(io);
            }
            try syncDir(io, dst);
            try dst.rename("FORMAT.upgrade", dst, "FORMAT", io);
            try syncDir(io, dst);
            report.operation_status = "copied";
            var check = try checker.check(a, io, dst, .{});
            defer check.deinit();
            report.destination_clean = clean(&check);
            if (!report.destination_clean) return error.Corrupt;
            return report;
        }
    };
}
