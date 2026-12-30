//! Format-2 metadata admission and two-file COMMIT slot publication.
//! The caller holds the store writer fence and syncs frames/pages first.
const std = @import("std");
pub const faultio = @import("grove_fault_io.zig");
pub const receipt_log = @import("receipt_log.zig");
/// Test-only seam (H-03): stands in for the statx DIOALIGN value
/// requireSlotSector reads, so a test can show a writer open refusing a small block.
/// A plain void in non-test builds: production always reads the kernel's value.
pub var slot_sector_test_logical: if (@import("builtin").is_test) ?u64 else void = if (@import("builtin").is_test) null else {};

pub fn Codec(comptime f: type) type {
    return struct {
        pub const Step = f.PublicationStep;
        pub const Hook = struct {
            context: *anyopaque,
            visit: *const fn (*anyopaque, Step) anyerror!void,
        };
        pub fn cut(hook: ?Hook, step: Step) !void {
            if (hook) |h| try h.visit(h.context, step);
        }
        pub fn read(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, name: []const u8) ![]u8 {
            const file = dir.openFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound, error.SymLinkLoop => return error.Corrupt,
                else => return err,
            };
            defer file.close(io);
            const stat = try file.stat(io);
            if (stat.kind != .file or stat.size > f.max_payload + 48) return error.Corrupt;
            const bytes = try a.alloc(u8, @intCast(stat.size));
            errdefer a.free(bytes);
            if (try faultio.readAll(.heads, io, file, bytes, 0) != bytes.len) return error.Corrupt;
            return bytes;
        }
        pub fn loadFormat(a: std.mem.Allocator, io: std.Io, store: std.Io.Dir, expected: f.Format) !f.Format {
            const bytes = try read(a, io, store, "FORMAT");
            defer a.free(bytes);
            const value = try f.decodeFormat(a, bytes);
            errdefer value.deinit(a);
            try f.requireIdentity(value.store_id, value.node, expected);
            return value;
        }
        pub const Selection = struct { value: f.Commit, name: []const u8 };
        pub const slots = [_][]const u8{ "COMMIT.A", "COMMIT.B" };
        /// Absence of both files is permitted only for the first publication.
        /// Legacy COMMIT is checked by name/type only; its bytes are never read.
        pub fn select(a: std.mem.Allocator, io: std.Io, node: std.Io.Dir, expected: f.Format) !?Selection {
            if (try exists(io, node, "COMMIT")) return error.Corrupt;
            var selected: ?Selection = null;
            errdefer if (selected) |s| s.value.deinit(a);
            var present = false;
            for (slots) |name| {
                if (!try exists(io, node, name)) continue;
                present = true;
                const stat = try node.statFile(io, name, .{ .follow_symlinks = false });
                // A slot is at most 247 bytes (32-byte node); do not allocate
                // from attacker-controlled lengths or open special files.
                if (stat.kind != .file or stat.nlink != 1 or stat.size > 247) continue;
                const bytes = read(a, io, node, name) catch |err| switch (err) {
                    error.Corrupt => continue,
                    else => return err,
                };
                defer a.free(bytes);
                const value = f.decodeCommitSlot(a, bytes) catch |err| switch (err) {
                    error.OutOfMemory, error.UnsupportedVersion => return err,
                    else => continue,
                };
                f.requireIdentity(value.store_id, value.node, expected) catch {
                    value.deinit(a);
                    continue;
                };
                if (selected) |old| {
                    if (old.value.generation == value.generation) {
                        value.deinit(a);
                        return error.Corrupt;
                    }
                    if (old.value.generation > value.generation) {
                        value.deinit(a);
                        continue;
                    }
                    old.value.deinit(a);
                }
                selected = .{ .value = value, .name = name };
            }
            if (present and selected == null) return error.Corrupt;
            return selected;
        }
        fn exists(io: std.Io, dir: std.Io.Dir, name: []const u8) !bool {
            _ = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return false,
                else => return err,
            };
            return true;
        }
        pub fn load(a: std.mem.Allocator, io: std.Io, node: std.Io.Dir, expected: f.Format) !f.Commit {
            return (try select(a, io, node, expected) orelse return error.Corrupt).value;
        }
        /// A complete slot may be visible after its writer lost the sync
        /// result. Confirm the selected slot and its name before serving it.
        /// H-02 (fsyncgate): after a failed fsync Linux may mark the unwritten
        /// pages clean and keep them cached; a later fsync() then returns 0
        /// without writing them. The cache cannot be told apart from the disk,
        /// so never trust it: re-read the slot, require the generation that was
        /// selected, write those bytes again (dirty) and sync file and name.
        /// The served generation is durable, or the open fails. Only fenced
        /// writers/recovery call this (read handles are recovery_only).
        pub fn confirm(io: std.Io, dir: std.Io.Dir, selected: Selection) !void {
            const file = try dir.openFile(io, selected.name, .{ .mode = .read_write, .allow_directory = false, .follow_symlinks = false });
            defer file.close(io);
            const stat = try file.stat(io);
            if (stat.kind != .file or stat.nlink != 1 or stat.size > 247) return error.Corrupt;
            var buffer: [247]u8 = undefined;
            const bytes = buffer[0..@intCast(stat.size)];
            if (try faultio.readAll(.heads, io, file, bytes, 0) != bytes.len) return error.Corrupt;
            var scratch: [2048]u8 = undefined;
            var fixed = std.heap.FixedBufferAllocator.init(&scratch);
            const a = fixed.allocator();
            const value = f.decodeCommitSlot(a, bytes) catch return error.Corrupt;
            defer value.deinit(a);
            if (value.generation != selected.value.generation) return error.Corrupt;
            f.requireIdentity(value.store_id, value.node, .{ .store_id = selected.value.store_id, .node = selected.value.node }) catch return error.Corrupt;
            try faultio.write(faultio.none, io, file, .metadata_write, bytes, 0);
            try faultio.sync(faultio.none, io, file, .metadata_sync);
            try faultio.syncDir(faultio.none, io, dir, .publication_sync);
        }
        /// Recovery-only destroyed-pair rebuild. Scan complete physical
        /// records, never byte-search inside a torn payload. The caller must
        /// exhaustively validate the selected receipt/index prefix before use.
        /// A complete unacknowledged next candidate is allowed by R-08c.
        pub fn rebuildFromFrames(a: std.mem.Allocator, io: std.Io, node: std.Io.Dir, expected: f.Format) !f.Commit {
            if (try exists(io, node, "COMMIT")) return error.Corrupt;
            var selected: ?f.Commit = null;
            errdefer if (selected) |value| value.deinit(a);
            var segment: u32 = 1;
            while (segment <= 999999) : (segment += 1) {
                var buffer: [32]u8 = undefined;
                const name = try std.fmt.bufPrint(&buffer, "seg-{d:0>6}.log", .{segment});
                const file = node.openFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound => break,
                    else => return err,
                };
                defer file.close(io);
                const stat = try file.stat(io);
                if (stat.kind != .file) return error.Corrupt;
                var offset: u64 = 0;
                while (offset < stat.size) {
                    var header: [32]u8 = undefined;
                    const n = try faultio.readAll(.log, io, file, &header, offset);
                    if (n < 16) break;
                    const slot = std.mem.eql(u8, header[0..8], "RGRV0002");
                    const length = if (slot) @as(u64, std.mem.readInt(u32, header[12..16], .little)) + 48 else blk: {
                        if (n != header.len or !std.mem.eql(u8, header[0..8], "RURALWAL")) break;
                        const payload = std.mem.readInt(u64, header[24..32], .little);
                        if (payload > 3 << 20) break;
                        break :blk payload + 64;
                    };
                    if ((slot and length > 247) or length > stat.size - offset) break;
                    const bytes = try a.alloc(u8, @intCast(length));
                    defer a.free(bytes);
                    if (try faultio.readAll(.log, io, file, bytes, offset) != length) return error.Corrupt;
                    if (slot) {
                        const value = f.decodeCommitSlot(a, bytes) catch |err| switch (err) {
                            error.OutOfMemory, error.UnsupportedVersion => return err,
                            else => break,
                        };
                        f.requireIdentity(value.store_id, value.node, expected) catch {
                            value.deinit(a);
                            return error.Corrupt;
                        };
                        if (value.head.segment > segment or (value.head.segment == segment and value.head.end > offset)) {
                            value.deinit(a);
                            return error.Corrupt;
                        }
                        if (selected) |old| {
                            if (value.generation <= old.generation) {
                                value.deinit(a);
                                return error.Corrupt;
                            }
                            old.deinit(a);
                        }
                        selected = value;
                    } else {
                        _ = @import("frame.zig").decode(bytes, 3 << 20) catch break;
                    }
                    offset += length;
                }
            }
            return selected orelse error.Corrupt;
        }
        /// Destructive only to invalid metadata slots, after full verification
        /// by the recovery driver. Two successive generations are unnecessary:
        /// one valid slot is authoritative; leave the other absent for publish.
        pub fn restoreSlot(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, value: f.Commit) !void {
            return restoreSlotFault(a, io, dir, value, faultio.none);
        }
        /// Staging name of the restored slot. A crash leftover is an orphan
        /// `.tmp` to fsck and is replaced by the next restore.
        pub const restore_temp = "COMMIT.restore.tmp";
        /// the slot name being restored is never unlinked. The new
        /// slot is written under `restore_temp`, synced, renamed over the slot
        /// name (an atomic replace) and the directory synced. A cut at any step
        /// leaves the old slot bytes or the complete synced new slot, never no
        /// slot. The caller proved neither slot decodes, so the superseded
        /// sibling holds no commit; it is removed (directory synced) before the
        /// rename, while the target name still exists: removing it after would
        /// let a cut leave a valid slot beside an invalid one, which recovery
        /// never revisits and fsck reports as corruption. Every error returns.
        pub fn restoreSlotFault(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, value: f.Commit, fault: faultio.Link) !void {
            const bytes = try f.encodeCommitSlot(a, value);
            defer a.free(bytes);
            var present: [slots.len]bool = undefined;
            for (slots, 0..) |name, i| {
                present[i] = try exists(io, dir, name);
                if (!present[i]) continue;
                const stat = try dir.statFile(io, name, .{ .follow_symlinks = false });
                if (stat.kind != .file or stat.nlink != 1) return error.Corrupt;
            }
            // Replace an existing slot name in place; slot A when neither exists.
            const target: usize = if (!present[0] and present[1]) 1 else 0;
            for (slots, 0..) |name, i| {
                if (i == target or !present[i]) continue;
                switch (faultio.visit(fault, .roll_remove)) {
                    .proceed => {},
                    .no_space => return error.NoSpaceLeft,
                    else => @panic("invalid slot removal action"),
                }
                try dir.deleteFile(io, name);
                try faultio.syncDir(fault, io, dir, .roll_directory_sync);
            }
            // A previous restore cut may have left its staging file.
            dir.deleteFile(io, restore_temp) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
            {
                const file = try dir.createFile(io, restore_temp, .{ .exclusive = true, .permissions = .fromMode(0o600) });
                defer file.close(io);
                try faultio.write(fault, io, file, .metadata_write, bytes, 0);
                try faultio.sync(fault, io, file, .metadata_sync);
            }
            try faultio.rename(fault, io, dir, restore_temp, slots[target], false);
            try faultio.syncDir(fault, io, dir, .publication_sync);
        }
        /// H-03: the slot rule needs a slot write (at most
        /// `max_slot_bytes` at offset 0) to be atomic at device-sector
        /// granularity: a torn overwrite leaves the old or the new bytes, never a
        /// mix. That is why fsck may call an undecodable slot beside a valid
        /// sibling corruption. Documented in docs/c-interface.md
        /// ("Slot-write sector atomicity"); power-loss atomicity itself cannot
        /// be observed from user space, the block size can and is checked here.
        pub const max_slot_bytes = 247;
        /// `logical` = the filesystem's reported direct-I/O offset alignment
        /// (the device logical block); 0 = not reported (no direct I/O, e.g.
        /// tmpfs: memory-only, no torn sectors), nothing to check.
        pub fn slotFitsSector(logical: u64) bool {
            return logical == 0 or logical >= max_slot_bytes;
        }
        /// Checked when a writer opens the log (receipt_log open) on `name`, a
        /// regular file of the same filesystem (DIOALIGN is reported for
        /// regular files only; a directory reports nothing). Absent = no check.
        pub fn requireSlotSector(io: std.Io, dir: std.Io.Dir, name: [*:0]const u8) !void {
            _ = io;
            if (comptime @import("builtin").is_test) if (slot_sector_test_logical) |logical| {
                if (!slotFitsSector(logical)) return error.SlotSectorUnsupported;
                return;
            };
            if (comptime @import("builtin").os.tag != .linux) return;
            const linux = std.os.linux;
            var stx: linux.Statx = undefined;
            switch (linux.errno(linux.statx(dir.handle, name, linux.AT.SYMLINK_NOFOLLOW, .{ .DIOALIGN = true, .TYPE = true }, &stx))) {
                .SUCCESS => {},
                // Kernels before statx/DIOALIGN report nothing: unknown, not refused.
                else => return,
            }
            if (!stx.mask.DIOALIGN or !stx.mask.TYPE or stx.mode & linux.S.IFMT != linux.S.IFREG) return;
            if (!slotFitsSector(stx.dio_offset_align)) return error.SlotSectorUnsupported;
        }
        /// Open an existing slot without truncation or symlink following; create
        /// an absent slot exclusively. The owner fence excludes name races.
        pub fn openSlot(io: std.Io, dir: std.Io.Dir, name: []const u8, length: usize) !std.Io.File {
            if (!try exists(io, dir, name)) return dir.createFile(io, name, .{ .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) });
            const stat = try dir.statFile(io, name, .{ .follow_symlinks = false });
            if (stat.kind != .file or stat.nlink != 1 or stat.size > length) return error.Corrupt;
            const file = try dir.openFile(io, name, .{ .mode = .read_write, .follow_symlinks = false });
            errdefer file.close(io);
            if ((try file.stat(io)).kind != .file) return error.Corrupt;
            return file;
        }
        pub fn syncDir(io: std.Io, dir: std.Io.Dir) !void {
            const file = try dir.openFile(io, ".", .{ .allow_directory = true });
            defer file.close(io);
            try file.sync(io);
        }
        /// Caller syncs frames/pages first and poisons its handle on any error.
        /// Read both slots again under the fence, then overwrite only the other.
        pub fn publish(io: std.Io, dir: std.Io.Dir, bytes: []const u8, hook: ?Hook) !void {
            return publishFault(io, dir, bytes, hook, faultio.none);
        }
        pub fn publishFault(io: std.Io, dir: std.Io.Dir, bytes: []const u8, hook: ?Hook, fault: faultio.Link) !void {
            try stageSlot(io, dir, bytes, hook, fault);
            try cut(hook, .commit_directory_sync);
        }

        /// Sync the slot in its current directory. For a new stream the
        /// caller must install and sync that directory before the final cut.
        pub fn stageSlot(io: std.Io, dir: std.Io.Dir, bytes: []const u8, hook: ?Hook, fault: faultio.Link) !void {
            var scratch: [2048]u8 = undefined;
            var fixed = std.heap.FixedBufferAllocator.init(&scratch);
            const a = fixed.allocator();
            const next = try f.decodeCommitSlot(a, bytes);
            defer next.deinit(a);
            const current = try select(a, io, dir, .{ .store_id = next.store_id, .node = next.node });
            defer if (current) |s| s.value.deinit(a);
            const generation = if (current) |s| std.math.add(u64, s.value.generation, 1) catch return error.Corrupt else 1;
            if (next.generation != generation) return error.StaleCheckpoint;
            const target = if (current) |s| (if (std.mem.eql(u8, s.name, slots[0])) slots[1] else slots[0]) else slots[0];
            // Format2.persistBatch has already synced the local best-effort frame.
            const file = try openSlot(io, dir, target, bytes.len);
            defer file.close(io);
            try faultio.write(fault, io, file, .metadata_write, bytes, 0);
            try cut(hook, .commit_write);
            // Zig's Io sync is fsync: it includes the fdatasync durability barrier.
            try faultio.sync(fault, io, file, .metadata_sync);
            try cut(hook, .commit_sync);
            // Retain the R-01 cut labels; no COMMIT rename occurs at this cut.
            try cut(hook, .commit_rename);
            try faultio.syncDir(fault, io, dir, .publication_sync);
        }
    };
}
