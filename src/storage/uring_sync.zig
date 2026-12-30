//! RK-03a grouped fsync: one io_uring batch of fsyncs for the files (or directories) of one arena
//! group, with the sequential `fsync` loop as the fallback and the reference.
//!
//! Contract (caller: `Arena.commitGroup`):
//!   * `syncAll` returns success only when EVERY handle has a seen successful completion: either a
//!     CQE with `res == 0` for exactly that handle, or a successful sequential `fsync` of it.
//!   * Any io_uring failure (setup ENOSYS/EPERM/..., SQE exhaustion, submit error or short submit,
//!     completion wait error, a missing/unknown CQE, an io_uring-level negative `res` such as
//!     EINVAL/EOPNOTSUPP/ECANCELED/EAGAIN/EINTR) tears the ring down and redoes every handle whose
//!     completion was not seen through the sequential path. Redoing an fsync is idempotent.
//!   * A writeback fsync error reported by a CQE (EIO, ENOSPC, EDQUOT) is
//!     returned to the caller exactly like a failed sequential `fsync` and is NEVER retried: after a
//!     failed writeback the kernel may have marked the pages clean, so a retry could report a false
//!     success (no retry-and-ignore).
//!   * Fault boundaries (grove_fault_io, frozen points) are visited once per handle BEFORE its sync is
//!     issued, on both paths, so crash cuts land between every grouped step.
//! Grouped sync tests live in tests/grove_next/arena.zig and src/kv/*_test.zig.
const std = @import("std");
const builtin = @import("builtin");
const faultio = @import("grove_fault_io.zig");
const Io = std.Io;

pub const Mode = enum {
    /// io_uring when the host provides it, else sequential (a failed ring setup is remembered).
    auto,
    /// io_uring attempted on every batch (setup failure is not remembered); still falls back.
    uring,
    /// The reference path: one `fsync` per handle, in order.
    sequential,
};

pub const Stats = struct {
    /// Batches that went through a ring (even if part of them fell back).
    uring_batches: u64 = 0,
    /// Handles whose successful completion was seen on a CQE.
    uring_ops: u64 = 0,
    /// Handles synced by the sequential loop (sequential mode or fallback).
    sequential_ops: u64 = 0,
    /// Batches in which an io_uring error sent remaining handles to the sequential path.
    fallbacks: u64 = 0,
};

/// Test-only io_uring failure injection (zero size outside tests).
pub const Inject = if (builtin.is_test) struct {
    /// Ring setup fails as if the kernel had no io_uring (ENOSYS).
    setup_fail: bool = false,
    /// io_uring_enter fails after the SQEs are queued (nothing reported submitted).
    submit_fail: bool = false,
    /// Only this many CQEs are ever seen, then the completion wait fails (short completion).
    short_completion_after: ?usize = null,
    /// The CQE of batch index `index` reports `-errno` instead of its real result.
    negative_res: ?struct { index: usize, errno: std.os.linux.E } = null,
} else struct {};

const use_uring = builtin.os.tag == .linux;
const Ring = if (use_uring) std.os.linux.IoUring else void;
/// Ring depth and per-submission batch bound; longer groups are synced in consecutive batches.
pub const batch_max: usize = 64;

const Outcome = enum(u8) { pending, done, failed };

pub const Syncer = struct {
    ring: ?Ring = null,
    ring_failed: bool = false,
    stats: Stats = .{},
    inject: Inject = .{},

    pub fn deinit(self: *Syncer) void {
        self.dropRing();
    }

    fn dropRing(self: *Syncer) void {
        if (use_uring) if (self.ring) |*r| r.deinit();
        self.ring = null;
    }

    fn ringFor(self: *Syncer, mode: Mode) ?*Ring {
        if (!use_uring or mode == .sequential) return null;
        if (self.ring) |*r| return r;
        if (mode == .auto and self.ring_failed) return null;
        if (builtin.is_test and self.inject.setup_fail) {
            self.ring_failed = true;
            return null;
        }
        self.ring = std.os.linux.IoUring.init(batch_max, 0) catch {
            self.ring_failed = true;
            return null;
        };
        return &self.ring.?;
    }

    /// Syncs every handle in `files` (regular files or directories opened as files). Returns only
    /// after each has a seen successful completion; the first fsync error is returned unchanged.
    pub fn syncAll(self: *Syncer, io: Io, mode: Mode, fault: faultio.Link, point: faultio.Point, files: []const Io.File) Io.File.SyncError!void {
        var start: usize = 0;
        while (start < files.len) {
            const end = @min(files.len, start + batch_max);
            try self.syncBatch(io, mode, fault, point, files[start..end]);
            start = end;
        }
    }

    fn syncBatch(self: *Syncer, io: Io, mode: Mode, fault: faultio.Link, point: faultio.Point, files: []const Io.File) Io.File.SyncError!void {
        const ring = self.ringFor(mode) orelse {
            // Reference order: boundary, fsync, per handle.
            for (files) |file| {
                try faultio.syncBoundary(fault, point);
                try self.sequential(io, point, file);
            }
            return;
        };
        // Every boundary before anything is submitted: a cut at handle k leaves k..n unsynced.
        for (files) |_| try faultio.syncBoundary(fault, point);
        var outcome: [batch_max]Outcome = @splat(.pending);
        self.stats.uring_batches += 1;
        var data_error: ?Io.File.SyncError = null;
        self.uringBatch(ring, point, files, outcome[0..files.len], &data_error) catch |err| switch (err) {
            error.Fallback => {
                self.dropRing();
                self.stats.fallbacks += 1;
            },
        };
        if (data_error) |err| return err;
        // Never a success without a seen completion: redo every handle the ring did not confirm.
        for (files, outcome[0..files.len]) |file, o| switch (o) {
            .done => {},
            .pending => try self.sequential(io, point, file),
            .failed => unreachable, // a failed handle always yields data_error
        };
    }

    fn sequential(self: *Syncer, io: Io, point: faultio.Point, file: Io.File) Io.File.SyncError!void {
        try file.sync(io);
        faultio.countSync(point);
        self.stats.sequential_ops += 1;
    }

    /// Writeback hint before a batch of file fsyncs: `sync_file_range(SYNC_FILE_RANGE_WRITE)` on
    /// every file, all completions awaited. It starts writeback, so delayed block allocation of every
    /// group file lands in the same journal transaction and the concurrent fsyncs that follow share
    /// one commit (ext4 otherwise allocates inside each fsync, one transaction per file). WRITE
    /// alone never waits on or consumes a writeback error (no WAIT_BEFORE/WAIT_AFTER, so the file's
    /// errseq is not advanced): any EIO is still reported by the fsync. Results are ignored; it is
    /// not a durability step. Ring failures fall back like the fsync batch.
    fn startWriteback(ring: *Ring, files: []const Io.File) error{Fallback}!void {
        const linux = std.os.linux;
        const hint: u64 = 1 << 63;
        const write_only: u32 = 2; // SYNC_FILE_RANGE_WRITE
        for (files, 0..) |file, i| {
            const sqe = ring.get_sqe() catch return error.Fallback;
            sqe.prep_rw(.SYNC_FILE_RANGE, file.handle, 0, 0, 0);
            sqe.rw_flags = write_only;
            sqe.user_data = hint | i;
        }
        const n: u32 = @intCast(files.len);
        const submitted = ring.submit_and_wait(n) catch return error.Fallback;
        if (submitted != n) return error.Fallback;
        var cqes: [batch_max]linux.io_uring_cqe = undefined;
        var seen: usize = 0;
        while (seen < files.len) {
            const count = ring.copy_cqes(cqes[0 .. files.len - seen], @intCast(files.len - seen)) catch return error.Fallback;
            if (count == 0) return error.Fallback;
            for (cqes[0..count]) |cqe| if (cqe.user_data & hint == 0 or cqe.user_data & ~hint >= files.len) return error.Fallback;
            seen += count;
        }
    }

    /// Submits one fsync per handle and consumes exactly one CQE per handle. Records the first
    /// data-integrity error seen in `data_error`; returns error.Fallback for any io_uring failure.
    /// `outcome` names the handles whose success (or data failure) was seen.
    fn uringBatch(self: *Syncer, ring: *Ring, point: faultio.Point, files: []const Io.File, outcome: []Outcome, data_error: *?Io.File.SyncError) error{Fallback}!void {
        if (!use_uring) unreachable;
        const linux = std.os.linux;
        if (point == .file_sync and files.len > 1) try startWriteback(ring, files);
        for (files, 0..) |file, i| {
            _ = ring.fsync(i, file.handle, 0) catch return error.Fallback;
        }
        if (builtin.is_test and self.inject.submit_fail) return error.Fallback;
        const n: u32 = @intCast(files.len);
        const submitted = ring.submit_and_wait(n) catch return error.Fallback;
        if (submitted != n) return error.Fallback;
        var cqes: [batch_max]linux.io_uring_cqe = undefined;
        var seen: usize = 0;
        var fallback = false;
        while (seen < files.len) {
            if (builtin.is_test) if (self.inject.short_completion_after) |k| if (seen >= k) return error.Fallback;
            var count: usize = ring.copy_cqes(cqes[0 .. files.len - seen], @intCast(files.len - seen)) catch return error.Fallback;
            // Injected short completion: only k CQEs are ever seen, then the wait fails.
            if (builtin.is_test) if (self.inject.short_completion_after) |k| {
                count = @min(count, k - seen);
            };
            if (count == 0) return error.Fallback;
            for (cqes[0..count]) |cqe| {
                const index = completionIndex(cqe.user_data, files.len) orelse return error.Fallback;
                if (outcome[index] != .pending) return error.Fallback;
                var errno = cqe.err();
                if (builtin.is_test) if (self.inject.negative_res) |nr| if (nr.index == index) {
                    errno = nr.errno;
                };
                switch (errno) {
                    .SUCCESS => {
                        outcome[index] = .done;
                        faultio.countSync(point);
                        self.stats.uring_ops += 1;
                    },
                    // The fsync itself failed: report it, never retry (see file comment).
                    .IO, .NOSPC, .DQUOT => {
                        outcome[index] = .failed;
                        if (data_error.* == null) data_error.* = switch (errno) {
                            .NOSPC => error.NoSpaceLeft,
                            .DQUOT => error.DiskQuota,
                            else => error.InputOutput,
                        };
                    },
                    // io_uring could not run the op: the sequential path redoes it.
                    else => fallback = true,
                }
            }
            seen += count;
        }
        if (fallback) return error.Fallback;
    }
};

fn completionIndex(tag: u64, file_count: usize) ?usize {
    if (tag >= file_count) return null;
    return @intCast(tag);
}

test "RU-19 io_uring completion checks full width before narrowing" {
    const testing = std.testing;
    try testing.expectEqual(@as(?usize, 0), completionIndex(0, batch_max));
    try testing.expectEqual(@as(?usize, batch_max - 1), completionIndex(batch_max - 1, batch_max));
    try testing.expectEqual(@as(?usize, null), completionIndex(batch_max, batch_max));
    try testing.expectEqual(@as(?usize, null), completionIndex(0, 0));
    try testing.expectEqual(@as(?usize, null), completionIndex((1 << 32) + 1, batch_max));
    try testing.expectEqual(@as(?usize, null), completionIndex(1 << 63, batch_max));

    // Instantiate the real grouped sync implementation on each target.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(testing.io, "checked", .{});
    defer file.close(testing.io);
    var syncer: Syncer = .{};
    defer syncer.deinit();
    try syncer.syncAll(testing.io, .sequential, null, .file_sync, &.{file});
    try testing.expectEqual(@as(u64, 1), syncer.stats.sequential_ops);
}
