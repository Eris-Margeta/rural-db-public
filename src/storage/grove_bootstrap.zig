//! Store-creation shape checks shared by rural_grove_open_v1 (grove_abi.zig initialize) and fsck.
//! One definition so fsck can only call a FORMAT.next store "nothing acknowledged" when open would
//! complete the creation (H-01).
const std = @import("std");
const arena = @import("arena.zig");
const Io = std.Io;

/// First entry that is not a bootstrap artifact (root-relative path), for precise reports.
pub const Offender = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,
    pub fn path(o: *const Offender) []const u8 {
        return o.buf[0..o.len];
    }
    fn set(o: ?*Offender, parts: []const []const u8) error{Corrupt} {
        if (o) |out| {
            var w: usize = 0;
            for (parts, 0..) |part, i| {
                if (i != 0 and w < out.buf.len) {
                    out.buf[w] = '/';
                    w += 1;
                }
                const n = @min(part.len, out.buf.len - w);
                @memcpy(out.buf[w..][0..n], part[0..n]);
                w += n;
            }
            out.len = w;
        }
        return error.Corrupt;
    }
};

pub fn bootstrapFile(name: []const u8) bool {
    return std.mem.eql(u8, name, "LOCK");
}

/// Root holds only LOCK (and FORMAT.next when `pending`) plus the embedder directory.
pub fn emptyRoot(root: Io.Dir, io: Io, pending: bool, offender: ?*Offender) !void {
    var it = root.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind == .directory and std.mem.eql(u8, entry.name, ".embedder")) continue;
        if (entry.kind != .file or !(bootstrapFile(entry.name) or (pending and std.mem.eql(u8, entry.name, "FORMAT.next")))) return Offender.set(offender, &.{entry.name});
    }
}

// Before FORMAT publication no engine has acknowledged any data. Only these
// bootstrap artifacts may be completed/replaced, never an arbitrary legacy log.
// H-01: a creation whose FORMAT rename was lost after the first
// open went on (root fsync lied, H-02 class) also holds what that open wrote
// before acknowledging anything: READERS/NOTIFY signal files and the empty-tree
// arena blob. They are kept untouched; any other blob, a second slot or a
// segment means acknowledged data and stays Corrupt (operator decision).
pub fn bootstrapShape(root: Io.Dir, io: Io, node: []const u8, offender: ?*Offender) !void {
    const empty_tree = arena.hexName(arena.blake3Multihash(&.{ 0, 0, 0, 0, 0 }));
    var it = root.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind == .directory and std.mem.eql(u8, entry.name, ".embedder")) continue;
        if (entry.kind == .file and (bootstrapFile(entry.name) or std.mem.eql(u8, entry.name, "FORMAT.next"))) continue;
        if (entry.kind == .file and (std.mem.eql(u8, entry.name, "READERS") or std.mem.eql(u8, entry.name, "NOTIFY"))) continue;
        if (entry.kind != .directory) return Offender.set(offender, &.{entry.name});
        if (std.mem.eql(u8, entry.name, "arena")) {
            const blobs = try root.openDir(io, "arena", .{ .iterate = true, .follow_symlinks = false });
            defer blobs.close(io);
            var entries = blobs.iterate();
            while (try entries.next(io)) |fan| {
                if (fan.kind != .directory or !std.mem.eql(u8, fan.name, empty_tree[4..6])) return Offender.set(offender, &.{ "arena", fan.name });
                const bucket = try blobs.openDir(io, fan.name, .{ .iterate = true, .follow_symlinks = false });
                defer bucket.close(io);
                var names = bucket.iterate();
                while (try names.next(io)) |blob| {
                    if (blob.kind != .file or !std.mem.eql(u8, blob.name, &empty_tree)) return Offender.set(offender, &.{ "arena", fan.name, blob.name });
                }
            }
        } else if (std.mem.eql(u8, entry.name, "log")) {
            const log = try root.openDir(io, "log", .{ .iterate = true, .follow_symlinks = false });
            defer log.close(io);
            var entries = log.iterate();
            while (try entries.next(io)) |item| {
                if (item.kind == .file and std.mem.eql(u8, item.name, "heads.bin")) continue;
                if (item.kind != .directory or !std.mem.eql(u8, item.name, node)) return Offender.set(offender, &.{ "log", item.name });
                const local = try log.openDir(io, node, .{ .iterate = true, .follow_symlinks = false });
                defer local.close(io);
                var files = local.iterate();
                while (try files.next(io)) |file| {
                    if (file.kind != .file or !std.mem.eql(u8, file.name, "COMMIT.A")) return Offender.set(offender, &.{ "log", node, file.name });
                }
            }
        } else return Offender.set(offender, &.{entry.name});
    }
}
