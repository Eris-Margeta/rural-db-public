//! Offline verification of a full Format-2 receipt-index rebuild. Use the
//! existing grove_maintenance rebuild to publish derived pages. This audit
//! writes nothing and holds the owner's LOCK across boundary checks and
//! independent sequential replay. Its result describes that locked cut.
const std = @import("std");
const format = @import("grove_format.zig");
const maintenance = @import("grove_maintenance.zig").Codec(format);
const A = std.mem.Allocator;
const Io = std.Io;

pub const Summary = struct {
    committed_frames: u64,
    index_rows: u64,
    nodes: u64,
};

/// Supply the independent authoritative local receipt boundary. A candidate
/// short index may be normal in a serving store, but it does not qualify as
/// a complete rebuild. The checker compares each indexed location with its
/// authoritative frame. After a clean replay, equality of total rows and
/// frames proves coverage for every stream: no stream can have extra rows.
pub fn verify(a: A, io: Io, store: Io.Dir, identity: format.Format, expected: format.Boundary) !Summary {
    try format.validateNode(identity.node);
    try format.validateBoundary(expected);
    const status = store.statFile(io, "LOCK", .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.LockUnavailable,
        else => return err,
    };
    if (status.kind != .file or status.nlink != 1) return error.LockUnavailable;
    const lock = try store.openFile(io, "LOCK", .{ .follow_symlinks = false, .allow_directory = false });
    defer lock.close(io);
    const opened = try lock.stat(io);
    if (opened.kind != .file or opened.nlink != 1 or opened.inode != status.inode or
        !try lock.tryLock(io, .exclusive)) return error.LockUnavailable;
    defer lock.unlock(io);

    const format_stat = try store.statFile(io, "FORMAT", .{ .follow_symlinks = false });
    if (format_stat.kind != .file or format_stat.nlink != 1) return error.Corrupt;
    const marker = try maintenance.meta.loadFormat(a, io, store, identity);
    defer marker.deinit(a);
    const log = try store.openDir(io, "log", .{ .follow_symlinks = false });
    defer log.close(io);
    const node = try log.openDir(io, marker.node, .{ .follow_symlinks = false });
    defer node.close(io);
    const commit = try maintenance.meta.load(a, io, node, marker);
    defer commit.deinit(a);
    if (!format.sameBoundary(commit.head, expected)) return error.AuthoritativeCutChanged;

    var report = try maintenance.checker.check(a, io, store, .{ .held_lock = lock, .report_limit = 0 });
    defer report.deinit();
    if (!report.complete or !report.clean or !report.coverage.receipts or !report.coverage.index)
        return error.RebuiltIndexMismatch;
    if (report.counts.index_rows != report.counts.committed_frames) return error.IncompleteIndex;
    return .{
        .committed_frames = report.counts.committed_frames,
        .index_rows = report.counts.index_rows,
        .nodes = report.counts.nodes,
    };
}
