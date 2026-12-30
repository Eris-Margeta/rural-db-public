//! ABI 1.8 `rural_rebind` (docs/c-interface.md).
//! An offline call that turns a closed copy of a store (snapshot, upgrade copy, directory copy)
//! into a follower with its own writer identity: it changes only the `node` field of `FORMAT`
//! and keeps `store_id` (the dataset lineage). No COMMIT, segment, index page, arena or heads
//! file of an existing log is rewritten, and nothing is deleted except this module's own
//! unpublished temporaries.
//!
//! Write order (each step durable before the next):
//!   W1  `log/<new>/COMMIT.A`, the bootstrap slot `open_v1` writes for a new store. The node
//!       directory is built as `.embedder/.rural/rebind.tmp/` and renamed into `log/`, so no cut
//!       leaves a `log/<new>/` without its slot (such a directory makes every open return
//!       CORRUPT, under the old identity too).
//!   W2  the G5 follower marks `.embedder/.rural/imported/<N>` of every other log (B3).
//!   W3  `FORMAT.next` = the old `FORMAT` with `node = new`.
//!   W4  rename `FORMAT.next` -> `FORMAT`: the single switch point.
//! A cut before W4 leaves the old identity, a cut after it the new one; a rerun completes.
const std = @import("std");
const Io = std.Io;
const receipts = @import("receipt_log.zig");
const faultio = @import("grove_fault_io.zig");

/// `RURAL_REBIND_PLAN`: check and report, write nothing.
pub const flag_plan: u32 = 1;
/// W1 staging directory under `.embedder/.rural/` (kernel-reserved since ABI 1.8 G5).
pub const temp_dir = "rebind.tmp";

/// B5 report. All slices are owned by the allocator given to `run`.
pub const Report = struct {
    old_node: []u8,
    new_node: []u8,
    store_id: [16]u8,
    /// Every node with a `log/<N>/` directory except `new_node`, sorted.
    marked_nodes: [][]u8,
    plan: bool,

    pub fn deinit(self: Report, a: std.mem.Allocator) void {
        a.free(self.old_node);
        a.free(self.new_node);
        for (self.marked_nodes) |n| a.free(n);
        a.free(self.marked_nodes);
    }
    /// `{"old_node","new_node","store_id","marked_nodes":[...],"plan":bool}`. Node ids are
    /// `[A-Za-z0-9_-]`, so nothing needs escaping.
    pub fn json(self: Report, a: std.mem.Allocator) ![]u8 {
        var w: std.Io.Writer.Allocating = .init(a);
        errdefer w.deinit();
        const out = &w.writer;
        const id = std.fmt.bytesToHex(self.store_id, .lower);
        out.print("{{\"old_node\":\"{s}\",\"new_node\":\"{s}\",\"store_id\":\"{s}\",\"marked_nodes\":[", .{ self.old_node, self.new_node, id }) catch return error.OutOfMemory;
        for (self.marked_nodes, 0..) |n, i| out.print("{s}\"{s}\"", .{ if (i == 0) "" else ",", n }) catch return error.OutOfMemory;
        out.print("],\"plan\":{s}}}", .{if (self.plan) "true" else "false"}) catch return error.OutOfMemory;
        return w.toOwnedSlice();
    }
};

/// Deterministic process-kill seam for tests: `run` stops with error.RebindInterrupted right
/// after its `cut`-th completed write step and cleans nothing up. Production never cuts.
pub const Cuts = struct {
    cut: ?usize = null,
    step: usize = 0,
    fn next(self: ?*Cuts) !void {
        const c = self orelse return;
        defer c.step += 1;
        if (c.cut == c.step) return error.RebindInterrupted;
    }
};

pub fn Rebind(comptime f: type) type {
    const Log = receipts.Format2(f);
    const publication = @import("grove_commit.zig").Codec(f);
    return struct {
        pub const Options = struct {
            fault: faultio.Link = faultio.none,
            cuts: ?*Cuts = null,
        };

        /// `store` is the store root, opened without creating it. Errors (C code in
        /// src/grove_abi.zig `code`): InvalidFlags, InvalidNode (3); NotFound (1, no `FORMAT`);
        /// LockUnavailable (8); Corrupt (10); WrongLocalNode (11, `new_node` is the current
        /// node); FollowerNode (11, B7 target marked or holding a log beyond the W1 bootstrap);
        /// Immutable (2, B6 recovery history or a store that still needs recovery); any I/O
        /// error (8). On every error no report exists.
        pub fn run(a: std.mem.Allocator, io: Io, store: Io.Dir, new_node: []const u8, flags: u32, options: Options) !Report {
            if (flags & ~flag_plan != 0) return error.InvalidFlags;
            try receipts.validateNode(new_node);
            const plan = flags & flag_plan != 0;
            const marker_stat = store.statFile(io, "FORMAT", .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return error.NotFound,
                else => return err,
            };
            if (marker_stat.kind != .file) return error.Corrupt;
            // B1: the same fence `open_v1` takes. PLAN never creates it.
            const lock = try acquireLock(io, store, !plan);
            defer if (lock) |file| {
                file.unlock(io);
                file.close(io);
            };
            const arena_stat = store.statFile(io, "arena", .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return error.Corrupt,
                else => return err,
            };
            if (arena_stat.kind != .directory) return error.Corrupt;
            const raw = try publication.read(a, io, store, "FORMAT");
            defer a.free(raw);
            const old = try f.decodeFormat(a, raw);
            defer old.deinit(a);
            if (std.mem.eql(u8, old.node, new_node)) return error.WrongLocalNode;
            try requireNoRecoveryHistory(io, store);
            {
                // The admission of a writer open, without its repairs: FORMAT, heads and every
                // node's published COMMIT are loaded and checked; nothing is written.
                var view = try Log.openReadOnly(a, io, store, old);
                defer view.close();
                // A store that still needs recovery is recovered by its owner identity first;
                // that leaves recovery history, which B6 refuses.
                if (view.needsRecovery()) return error.Immutable;
            }
            const log = store.openDir(io, "log", .{ .iterate = true, .follow_symlinks = false }) catch return error.Corrupt;
            defer log.close(io);
            const bootstrap = try f.encodeCommitSlot(a, .{ .store_id = old.store_id, .node = new_node, .generation = 1, .head = .{}, .index = .{} });
            defer a.free(bootstrap);
            // B7: never rebind onto a log this store only follows or copied.
            if (try receipts.followerMarked(io, store, new_node)) return error.FollowerNode;
            const target_present = try bootstrapState(a, io, log, new_node, bootstrap);

            var report = Report{ .old_node = &.{}, .new_node = &.{}, .store_id = old.store_id, .marked_nodes = &.{}, .plan = plan };
            errdefer report.deinit(a);
            report.old_node = try a.dupe(u8, old.node);
            report.new_node = try a.dupe(u8, new_node);
            report.marked_nodes = try copiedNodes(a, io, log, new_node);
            if (plan) return report;

            const fault = options.fault;
            const cuts = options.cuts;
            const embedder = try ensureDir(io, store, receipts.follower_mark_dirs[0], fault);
            defer embedder.close(io);
            const rural = try ensureDir(io, embedder, receipts.follower_mark_dirs[1], fault);
            defer rural.close(io);
            try Cuts.next(cuts);

            // W1.
            try removeTemp(io, rural);
            if (!target_present) {
                stageNode(io, rural, log, new_node, bootstrap, fault, cuts) catch |err| {
                    // An I/O error is not a kill: take the unpublished staging directory away
                    // again (a no-op once it was renamed into log/).
                    if (err != error.RebindInterrupted) try removeTemp(io, rural);
                    return err;
                };
            } else {
                // Rerun after a cut: the directory may be a name only the page cache holds.
                const node_dir = try log.openDir(io, new_node, .{ .follow_symlinks = false });
                defer node_dir.close(io);
                const slot = try node_dir.openFile(io, "COMMIT.A", .{ .follow_symlinks = false });
                defer slot.close(io);
                try faultio.sync(fault, io, slot, .metadata_sync);
                try faultio.syncDir(fault, io, node_dir, .directory_sync);
            }
            try faultio.syncDir(fault, io, log, .publication_sync);
            try faultio.syncDir(fault, io, rural, .parent_sync);
            try Cuts.next(cuts);

            // W2 (B3): every copied log becomes a follower log before the identity switches.
            const imported = try ensureDir(io, rural, receipts.follower_mark_dirs[2], fault);
            defer imported.close(io);
            for (report.marked_nodes) |node| {
                try mark(io, imported, node, fault, cuts);
                try Cuts.next(cuts);
            }
            // Always synced, also when every mark already exists (an earlier, killed run).
            try faultio.syncDir(fault, io, imported, .publication_sync);
            try faultio.syncDir(fault, io, rural, .parent_sync);
            try faultio.syncDir(fault, io, embedder, .parent_sync);
            try faultio.syncDir(fault, io, store, .parent_sync);
            try Cuts.next(cuts);

            // W3: the intent. A stale one from an interrupted rebind is replaced.
            const next = try f.encodeFormat(a, .{ .store_id = old.store_id, .node = new_node, .rosetta = old.rosetta, .decoder = old.decoder });
            defer a.free(next);
            if (store.statFile(io, "FORMAT.next", .{ .follow_symlinks = false })) |stat| {
                if (stat.kind != .file) return error.Corrupt;
                try store.deleteFile(io, "FORMAT.next");
            } else |err| if (err != error.FileNotFound) return err;
            try faultio.boundary(fault, .parent_create);
            {
                // Exclusive create never follows a symlink planted at the name.
                const file = try store.createFile(io, "FORMAT.next", .{ .exclusive = true });
                defer file.close(io);
                try Cuts.next(cuts);
                try faultio.write(fault, io, file, .intent_write, next, 0);
                try Cuts.next(cuts);
                try faultio.sync(fault, io, file, .intent_sync);
            }
            try faultio.syncDir(fault, io, store, .intent_directory_sync);
            try Cuts.next(cuts);

            // W4: the switch. From the rename on the store has the new identity.
            try faultio.rename(fault, io, store, "FORMAT.next", "FORMAT", false);
            try Cuts.next(cuts);
            try faultio.syncDir(fault, io, store, .publication_sync);
            try Cuts.next(cuts);
            return report;
        }

        fn acquireLock(io: Io, store: Io.Dir, create: bool) !?Io.File {
            var created = false;
            const file = store.openFile(io, "LOCK", .{ .mode = .read_write, .follow_symlinks = false, .lock = .exclusive, .lock_nonblocking = true }) catch |err| switch (err) {
                error.FileNotFound => blk: {
                    // A plain directory copy may carry no LOCK. Nobody can hold a store whose
                    // fence does not exist; PLAN leaves it that way and writes nothing.
                    if (!create) return null;
                    created = true;
                    break :blk store.createFile(io, "LOCK", .{ .read = true, .truncate = false, .exclusive = true, .lock = .exclusive, .lock_nonblocking = true, .permissions = .fromMode(0o600) }) catch return error.LockUnavailable;
                },
                error.SymLinkLoop, error.IsDir => return error.Corrupt,
                else => return error.LockUnavailable,
            };
            errdefer {
                file.unlock(io);
                file.close(io);
            }
            const stat = try file.stat(io);
            if (stat.kind != .file or stat.nlink != 1) return error.Corrupt;
            if (created) {
                try file.sync(io);
                try publication.syncDir(io, store);
            }
            return file;
        }

        /// B6: any entry under `recovery/` is history bound to (`store_id`, old node).
        fn requireNoRecoveryHistory(io: Io, store: Io.Dir) !void {
            const dir = store.openDir(io, "recovery", .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return,
                else => return error.Corrupt,
            };
            defer dir.close(io);
            var it = dir.iterate();
            if (try it.next(io) != null) return error.Immutable;
        }

        /// B7: false when `log/<node>/` is absent, true when it is exactly the W1 bootstrap
        /// (one file `COMMIT.A` with the bootstrap bytes), error.FollowerNode otherwise.
        fn bootstrapState(a: std.mem.Allocator, io: Io, log: Io.Dir, node: []const u8, bootstrap: []const u8) !bool {
            const dir = log.openDir(io, node, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return false,
                error.NotDir, error.SymLinkLoop => return error.Corrupt,
                else => return err,
            };
            defer dir.close(io);
            var it = dir.iterate();
            var entries: usize = 0;
            while (try it.next(io)) |entry| {
                entries += 1;
                if (entry.kind != .file or !std.mem.eql(u8, entry.name, "COMMIT.A")) return error.FollowerNode;
            }
            if (entries != 1) return error.FollowerNode;
            const bytes = try publication.read(a, io, dir, "COMMIT.A");
            defer a.free(bytes);
            if (!std.mem.eql(u8, bytes, bootstrap)) return error.FollowerNode;
            return true;
        }

        fn copiedNodes(a: std.mem.Allocator, io: Io, log: Io.Dir, new_node: []const u8) ![][]u8 {
            var nodes: std.ArrayList([]u8) = .empty;
            errdefer {
                for (nodes.items) |n| a.free(n);
                nodes.deinit(a);
            }
            var it = log.iterate();
            while (try it.next(io)) |entry| {
                if (entry.kind != .directory or std.mem.eql(u8, entry.name, new_node)) continue;
                try receipts.validateNode(entry.name);
                const name = try a.dupe(u8, entry.name);
                errdefer a.free(name);
                try nodes.append(a, name);
            }
            std.mem.sort([]u8, nodes.items, {}, struct {
                fn lessThan(_: void, x: []u8, y: []u8) bool {
                    return std.mem.lessThan(u8, x, y);
                }
            }.lessThan);
            return nodes.toOwnedSlice(a);
        }

        /// Creates `name` when missing and opens it without following a symlink.
        fn ensureDir(io: Io, parent: Io.Dir, name: []const u8, fault: faultio.Link) !Io.Dir {
            try faultio.boundary(fault, .parent_create);
            parent.createDir(io, name, .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return err,
            };
            return parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
        }

        /// Removes a staging directory left by a killed or failed W1. It only ever holds the
        /// unpublished `COMMIT.A`; anything else there is not ours and is refused.
        fn removeTemp(io: Io, rural: Io.Dir) !void {
            const dir = rural.openDir(io, temp_dir, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return,
                error.NotDir, error.SymLinkLoop => return error.Corrupt,
                else => return err,
            };
            {
                defer dir.close(io);
                var it = dir.iterate();
                while (try it.next(io)) |entry| {
                    if (entry.kind != .file or !std.mem.eql(u8, entry.name, "COMMIT.A")) return error.Corrupt;
                    try dir.deleteFile(io, entry.name);
                    it = dir.iterate();
                }
            }
            try rural.deleteDir(io, temp_dir);
        }

        /// W1: build the node directory with its synced bootstrap slot outside `log/`, then
        /// rename it in. `log/<new>/` is either absent or complete at every instant.
        fn stageNode(io: Io, rural: Io.Dir, log: Io.Dir, node: []const u8, bootstrap: []const u8, fault: faultio.Link, cuts: ?*Cuts) !void {
            try faultio.boundary(fault, .parent_create);
            try rural.createDir(io, temp_dir, .default_dir);
            try Cuts.next(cuts);
            const staged = try rural.openDir(io, temp_dir, .{ .follow_symlinks = false });
            defer staged.close(io);
            {
                try faultio.boundary(fault, .parent_create);
                const file = try staged.createFile(io, "COMMIT.A", .{ .exclusive = true });
                defer file.close(io);
                try Cuts.next(cuts);
                try faultio.write(fault, io, file, .metadata_write, bootstrap, 0);
                try Cuts.next(cuts);
                try faultio.sync(fault, io, file, .metadata_sync);
            }
            try faultio.syncDir(fault, io, staged, .directory_sync);
            try Cuts.next(cuts);
            switch (faultio.visit(fault, .metadata_rename)) {
                .proceed => try rural.rename(temp_dir, log, node, io),
                .rename_failure => return error.AccessDenied,
                .no_space => return error.NoSpaceLeft,
                else => @panic("invalid rename action"),
            }
            try Cuts.next(cuts);
        }

        /// G5 mark of one node: write-temp, fsync, rename. The caller syncs the directories.
        fn mark(io: Io, imported: Io.Dir, node: []const u8, fault: faultio.Link, cuts: ?*Cuts) !void {
            if (imported.statFile(io, node, .{ .follow_symlinks = false })) |stat| {
                if (stat.kind != .file) return error.Corrupt;
                return;
            } else |err| if (err != error.FileNotFound) return err;
            var buffer: [36]u8 = undefined;
            const temp = std.fmt.bufPrint(&buffer, "{s}.tmp", .{node}) catch return error.InvalidNode;
            imported.deleteFile(io, temp) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
            try faultio.boundary(fault, .parent_create);
            {
                const file = try imported.createFile(io, temp, .{ .exclusive = true, .permissions = .fromMode(0o600) });
                defer file.close(io);
                try Cuts.next(cuts);
                try faultio.sync(fault, io, file, .metadata_sync);
            }
            try faultio.rename(fault, io, imported, temp, node, false);
        }
    };
}
