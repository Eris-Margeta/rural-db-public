//! WAL checkpoint/compaction crash qualification. Keep this root in src/ so
//! imports have one module identity, as in vector_binding_root_test.zig.
const std = @import("std");
const checkpoint = @import("storage/checkpoint.zig");
const compact = @import("storage/compact.zig");
const persistent = @import("storage/persistent_map.zig");
const database = @import("engine/database.zig");
const state = @import("engine/state.zig");
const journal = @import("storage/journal.zig");
const dto = @import("engine/checkpoint_image.zig");
const fault = @import("storage/grove_fault_io.zig");
const t = std.testing;
const Io = std.Io;
const A = std.mem.Allocator;
const options: database.Options = .{
    .state = .{ .max_mutations = 6000, .max_receipts = 1024, .max_records_per_branch = 8192 },
    .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 16 * 1024 * 1024, .create_if_missing = false },
};
const limits: checkpoint.Limits = .{
    .max_branches = 1024,
    .max_receipts = 1024,
    .max_records_per_branch = 8192,
    .max_key_bytes = options.state.max_key_bytes,
    .max_value_bytes = options.state.max_value_bytes,
    .max_suffix_bytes = options.journal.max_log_bytes,
    .max_frame_payload = options.journal.max_payload,
};
const compact_options: compact.Options = .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes };
const old_value = [_]u8{'a'};
const new_value = [_]u8{'b'};
fn keyBytes(n: usize) [2]u8 {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, @intCast(n), .big);
    return bytes;
}
fn commit(db: *database.Database, mutations: []const state.Mutation) !void {
    const status = try db.status();
    var id: [16]u8 = @splat(0);
    std.mem.writeInt(u64, id[0..8], status.sequence + 1, .little);
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = status.sequence, .mutations = mutations } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = status.context, .request_id = id, .request_hash = state.Engine.hashCommand(command), .command = command });
}
fn createDb(a: A, io: Io, parent: Io.Dir, name: []const u8) !database.Database {
    var create = options;
    create.journal.create_if_missing = true;
    return database.Database.open(a, io, parent, name, create);
}
const Prepared = struct {
    bytes: []u8,
    identity: checkpoint.Identity,
    fn deinit(self: Prepared, a: A) void {
        a.free(self.bytes);
    }
};
fn prepareImage(a: A, db: *database.Database, generation: u64) !Prepared {
    var captured = try db.captureCheckpoint();
    defer captured.deinit();
    var image = try captured.engine.exportCheckpoint(a, checkpoint.max_image_bytes);
    defer image.deinit();
    const identity: checkpoint.Identity = .{ .store_id = captured.store_id, .generation = generation, .sequence = captured.sequence, .journal_offset = captured.journal_offset, .segment = captured.segment, .prefix_sha256 = try checkpoint.hashFilePrefix(db.io, captured.segment_file, captured.journal_offset) };
    return .{ .bytes = try checkpoint.encodeImage(a, &image.image, identity, limits), .identity = identity };
}
fn fixture(a: A, io: Io, parent: Io.Dir, count: usize) !Prepared {
    var db = try createDb(a, io, parent, "store");
    defer db.close();
    const keys = try a.alloc([2]u8, count + 1);
    defer a.free(keys);
    const mutations = try a.alloc(state.Mutation, count + 1);
    defer a.free(mutations);
    for (keys, mutations, 0..) |*key, *mutation, i| {
        key.* = keyBytes(i);
        mutation.* = .{ .put = .{ .key = key, .value = &old_value } };
    }
    try commit(&db, mutations);
    try commit(&db, &.{.{ .delete = &keys[0] }});
    _ = try db.publishCheckpoint("fixture");
    const added = keyBytes(count + 1);
    try commit(&db, &.{ .{ .delete = &keys[1] }, .{ .put = .{ .key = &keys[2], .value = &new_value } }, .{ .put = .{ .key = &added, .value = &new_value } } });
    return prepareImage(a, &db, 2);
}
fn copyStore(io: Io, source_parent: Io.Dir, dest_parent: Io.Dir) !void {
    const source = try source_parent.openDir(io, "store", .{ .iterate = true });
    defer source.close(io);
    try dest_parent.createDir(io, "store", .default_dir);
    const dest = try dest_parent.openDir(io, "store", .{});
    defer dest.close(io);
    var iterator = source.iterate();
    while (try iterator.next(io)) |entry| {
        try t.expectEqual(.file, entry.kind);
        try Io.Dir.copyFile(source, entry.name, dest, entry.name, io, .{});
    }
}

// Intercept the actual Io vtable used by production, including source-open
// syncs. Positive short writes cap syscall payloads at 128 bytes, giving >200
// distinct cuts on the 5k store without adding artificial publication phases.
const Event = enum { write, sync, rename };
const Arm = struct {
    underlying: Io,
    cut: ?usize = null,
    mode: enum { kill, fail } = .kill,
    count: usize = 0,
    events: [20000]Event = undefined,
    fired: bool = false,
    fn after(self: *Arm, event: Event) void {
        self.events[self.count] = event;
        self.count += 1;
        if (self.mode == .kill and self.cut == self.count) fault.killProcess();
    }
    fn fail(self: *Arm, event: Event) bool {
        if (self.mode != .fail or self.cut != self.count + 1 or self.fired) return false;
        self.events[self.count] = event;
        self.count += 1;
        self.fired = true;
        return true;
    }
    fn io(self: *Arm, table: *Io.VTable) Io {
        active = self;
        table.* = self.underlying.vtable.*;
        table.fileWritePositional = writeHook;
        table.fileSync = syncHook;
        table.dirRename = renameHook;
        table.dirRenamePreserve = preserveHook;
        return .{ .userdata = self.underlying.userdata, .vtable = table };
    }
};
var active: *Arm = undefined;
fn writeHook(ctx: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
    _ = splat;
    var bytes = header;
    if (bytes.len == 0) for (data) |part| {
        if (part.len > 0) {
            bytes = part;
            break;
        }
    };
    bytes = bytes[0..@min(bytes.len, 128)];
    if (active.fail(.write)) {
        // An actual partial write followed by EIO, not a pre-write refusal.
        _ = try active.underlying.vtable.fileWritePositional(ctx, file, &.{}, &.{bytes[0 .. bytes.len / 2]}, 1, offset);
        return error.InputOutput;
    }
    const written = try active.underlying.vtable.fileWritePositional(ctx, file, &.{}, &.{bytes}, 1, offset);
    active.after(.write);
    return written;
}
fn syncHook(ctx: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
    if (active.fail(.sync)) return error.InputOutput;
    try active.underlying.vtable.fileSync(ctx, file);
    active.after(.sync);
}
fn renameHook(ctx: ?*anyopaque, old: Io.Dir, from: []const u8, new: Io.Dir, to: []const u8) Io.Dir.RenameError!void {
    if (active.fail(.rename)) return error.AccessDenied;
    try active.underlying.vtable.dirRename(ctx, old, from, new, to);
    active.after(.rename);
}
fn preserveHook(ctx: ?*anyopaque, old: Io.Dir, from: []const u8, new: Io.Dir, to: []const u8) Io.Dir.RenamePreserveError!void {
    if (active.fail(.rename)) return error.AccessDenied;
    try active.underlying.vtable.dirRenamePreserve(ctx, old, from, new, to);
    active.after(.rename);
}
const Operation = enum { checkpoint, compaction };
fn operate(a: A, io: Io, parent: Io.Dir, prepared: Prepared, operation: Operation) !void {
    switch (operation) {
        .checkpoint => {
            const dir = try parent.openDir(io, "store", .{});
            defer dir.close(io);
            _ = try checkpoint.publish(a, io, dir, prepared.bytes, prepared.identity, "retry", limits);
        },
        .compaction => {
            _ = try compact.intoNewDirectory(a, io, parent, "store", parent, "target", compact_options);
        },
    }
}
fn killAt(parent: Io.Dir, prepared: Prepared, operation: Operation, cut: usize) !void {
    const linux = std.os.linux;
    const pid = linux.fork();
    try t.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        // No inherited testing allocator/Io locks are touched by the child.
        var threaded: Io.Threaded = .init_single_threaded;
        var arm: Arm = .{ .underlying = threaded.io(), .cut = cut };
        var table: Io.VTable = undefined;
        const io = arm.io(&table);
        if (cut == 0) fault.killProcess();
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        operate(arena.allocator(), io, parent, prepared, operation) catch |err| {
            std.debug.print("missed crash {s} cut={d}: {s}\n", .{ @tagName(operation), cut, @errorName(err) });
            linux.exit_group(91);
        };
        linux.exit_group(92); // A nonexistent ordinal is a test failure.
    }
    var status: u32 = 0;
    while (true) {
        const waited = linux.waitpid(@intCast(pid), &status, 0);
        if (std.posix.errno(waited) == .INTR) continue;
        try t.expectEqual(pid, waited);
        break;
    }
    try t.expect(linux.W.IFSIGNALED(status));
    try t.expectEqual(linux.SIG.KILL, linux.W.TERMSIG(status));
}
fn expectRecords(entries: []const dto.Entry, count: usize, newer: bool) !void {
    try t.expectEqual(count, entries.len);
    var at: usize = 0;
    for (1..count + 1 + @intFromBool(newer)) |i| {
        if (newer and i == 1) continue;
        const key = keyBytes(i);
        try t.expectEqualSlices(u8, &key, entries[at].key);
        try t.expectEqualSlices(u8, if (newer and (i == 2 or i == count + 1)) &new_value else &old_value, entries[at].value);
        at += 1;
    }
}
// WAL-format fsck: validate every journal frame and sequence, selected image +
// manifest hashes, prefix/base binding, suffix cleanliness, then semantic replay.
// grove_fsck checks a different on-disk format and cannot inspect these stores.
const ExpectedImages = struct { old: []const u8, new: []const u8 };
fn fsck(a: A, io: Io, parent: Io.Dir, name: []const u8, count: ?usize) !void {
    return fsckImages(a, io, parent, name, count, null);
}
fn fsckImages(a: A, io: Io, parent: Io.Dir, name: []const u8, count: ?usize, expected_images: ?ExpectedImages) !void {
    var db = try database.Database.open(a, io, parent, name, options);
    defer db.close();
    const status = try db.status();
    try t.expect(!status.recovery_required);
    const j = &db.backend.wal.journal;
    try t.expectEqual(.clean, j.recovery);
    const bytes = try j.dir.readFileAlloc(io, journal.file_name, a, .limited(options.journal.max_log_bytes));
    defer a.free(bytes);
    // Journal.open has just streamed and validated every frame, checksum and
    // sequence. Reuse its verified metadata; hashing that same full prefix a
    // second time here needlessly dominates the Debug crash matrix.
    try t.expectEqual(j.size, bytes.len);
    const meta: journal.Metadata = .{
        .store_id = try j.storeId(),
        .last_sequence = j.lastSequence(),
        .base_sequence = j.base_sequence,
        .base_offset = j.base_offset,
    };
    try t.expectEqual(status.sequence, meta.last_sequence);
    if (count) |n| {
        try t.expectEqual(@as(u64, 3), status.sequence);
        var snap = try db.snapshot(1, status.context);
        defer snap.deinit();
        try t.expectEqual(n, snap.count());
        for (0..n + 2) |i| {
            const key = keyBytes(i);
            if (i < 2) try t.expect(snap.get(&key) == null) else try t.expectEqualSlices(u8, if (i == 2 or i == n + 1) &new_value else &old_value, snap.get(&key).?);
        }
        try persistent.Testing.validate(&snap.data);
    }
    const current = (try checkpoint.tryReadCurrent(a, io, j.dir)) orelse {
        try t.expectEqual(@as(u64, 0), meta.base_sequence);
        return;
    };
    // Database.open already used the streaming decoder. Cross-check with the
    // independent memory entry point rather than repeating its tiny file reads.
    try checkpoint.verifySelectedManifest(a, io, j.dir, current);
    const manifest_bytes = try j.dir.readFileAlloc(io, &checkpoint.generationName("manifest-", current.generation), a, .limited(checkpoint.manifest_size + 1));
    defer a.free(manifest_bytes);
    const manifest = try checkpoint.decodeManifest(manifest_bytes);
    const image_bytes = try j.dir.readFileAlloc(io, &checkpoint.generationName("checkpoint-", current.generation), a, .limited(checkpoint.max_image_bytes + 1));
    defer a.free(image_bytes);
    try t.expectEqual(manifest.image_length, image_bytes.len);
    if (expected_images) |expected| {
        // The two candidates were decoded and checked against the key model
        // before the sweep. Exact byte equality is stronger than rehashing
        // every selected image again after open has verified its digest chain.
        try t.expect(std.mem.eql(u8, image_bytes, expected.old) or std.mem.eql(u8, image_bytes, expected.new));
    } else {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(image_bytes, &digest, .{});
        try t.expectEqual(manifest.image_sha256, digest);
        var image = try checkpoint.decodeImage(a, image_bytes, limits);
        defer image.deinit();
        try t.expectEqual(manifest.identity, image.identity);
        if (count) |n| {
            try t.expect(image.identity.sequence == 2 or image.identity.sequence == 3);
            try expectRecords(image.owned.image.branches[0].records, n, image.identity.sequence == 3);
        }
    }
    const identity = manifest.identity;
    const start: usize = if (meta.base_sequence != 0) journal.file_header_size_v3 else @intCast(identity.journal_offset);
    if (meta.base_sequence != 0) {
        try t.expectEqual(identity.sequence, meta.base_sequence);
        try t.expectEqual(identity.journal_offset, meta.base_offset);
    }
    // Database.open also checked the ordinary journal prefix digest before
    // importing the checkpoint. The caller additionally compares the complete
    // source journal byte for byte against its pre-crash contents after every cut.
    var suffix = try checkpoint.inspectSuffix(a, bytes[start..], identity.sequence, limits);
    defer suffix.deinit(a);
    try t.expectEqual(.clean, suffix.status);
}
fn crashMatrix(operation: Operation, count: usize, samples: ?usize, generation: u64) !void {
    var tracker = t.FailingAllocator.init(std.heap.smp_allocator, .{});
    const a = tracker.allocator();
    {
        var source = t.tmpDir(.{});
        defer source.cleanup();
        var prepared = try fixture(a, t.io, source.dir, count);
        defer prepared.deinit(a);
        if (generation != 2) {
            var decoded = try checkpoint.decodeImage(a, prepared.bytes, limits);
            defer decoded.deinit();
            prepared.identity.generation = generation;
            const bytes = try checkpoint.encodeImage(a, &decoded.owned.image, prepared.identity, limits);
            a.free(prepared.bytes);
            prepared.bytes = bytes;
        }
        if (generation == 1) {
            const dir = try source.dir.openDir(t.io, "store", .{});
            defer dir.close(t.io);
            try dir.deleteFile(t.io, "CURRENT");
            try dir.deleteFile(t.io, &checkpoint.generationName("checkpoint-", 1));
            try dir.deleteFile(t.io, &checkpoint.generationName("manifest-", 1));
        }
        const old_bytes = if (samples != null) blk: {
            const dir = try source.dir.openDir(t.io, "store", .{});
            defer dir.close(t.io);
            const bytes = try dir.readFileAlloc(t.io, &checkpoint.generationName("checkpoint-", 1), a, .limited(checkpoint.max_image_bytes + 1));
            errdefer a.free(bytes);
            var old_image = try checkpoint.decodeImage(a, bytes, limits);
            defer old_image.deinit();
            var new_image = try checkpoint.decodeImage(a, prepared.bytes, limits);
            defer new_image.deinit();
            try expectRecords(old_image.owned.image.branches[0].records, count, false);
            try expectRecords(new_image.owned.image.branches[0].records, count, true);
            break :blk bytes;
        } else null;
        defer if (old_bytes) |bytes| a.free(bytes);
        const expected_images: ?ExpectedImages = if (old_bytes) |bytes| .{ .old = bytes, .new = prepared.bytes } else null;
        const before = try journalBytes(a, t.io, source.dir, "store");
        defer a.free(before);
        var baseline = t.tmpDir(.{});
        defer baseline.cleanup();
        try copyStore(t.io, source.dir, baseline.dir);
        var arm: Arm = .{ .underlying = t.io };
        var table: Io.VTable = undefined;
        try operate(a, arm.io(&table), baseline.dir, prepared, operation);
        try fsckImages(a, t.io, baseline.dir, if (operation == .checkpoint) "store" else "target", count, expected_images);
        const total = arm.count;
        const runs = samples orelse total;
        try t.expect(total >= runs);
        var event_counts = [_]usize{0} ** 3;
        for (arm.events[0..total]) |event| event_counts[@intFromEnum(event)] += 1;
        for (event_counts) |n| try t.expect(n > 0);
        for (0..runs + 1) |sample| {
            const cut = if (sample == 0) 0 else if (samples != null) 1 + (sample - 1) * (total - 1) / (runs - 1) else sample;
            var trial = t.tmpDir(.{});
            defer trial.cleanup();
            try copyStore(t.io, source.dir, trial.dir);
            try killAt(trial.dir, prepared, operation, cut);
            try fsckImages(a, t.io, trial.dir, "store", count, expected_images);
            const after = try journalBytes(a, t.io, trial.dir, "store");
            defer a.free(after);
            try t.expectEqualSlices(u8, before, after);
            if (operation == .compaction) {
                if (trial.dir.openDir(t.io, "target", .{})) |target| {
                    target.close(t.io);
                    try fsckImages(a, t.io, trial.dir, "target", count, expected_images);
                } else |err| {
                    try t.expectEqual(error.FileNotFound, err);
                    if (samples == null or sample % 40 == 0) {
                        try operate(a, t.io, trial.dir, prepared, operation);
                        try fsckImages(a, t.io, trial.dir, "target", count, expected_images);
                    }
                }
            } else {
                const dir = try trial.dir.openDir(t.io, "store", .{});
                defer dir.close(t.io);
                const current = try checkpoint.tryReadCurrent(a, t.io, dir);
                if (samples == null or sample % 40 == 0) {
                    if (current == null or current.?.generation < generation) try operate(a, t.io, trial.dir, prepared, operation);
                    try fsckImages(a, t.io, trial.dir, "store", count, expected_images);
                }
            }
        }
        std.debug.print("U1113C {s} keys={d} generation={d} steps={d} writes={d} syncs={d} renames={d} kills={d}\n", .{ @tagName(operation), count, generation, total, event_counts[0], event_counts[1], event_counts[2], runs + 1 });
    }
    try t.expectEqual(tracker.allocated_bytes, tracker.freed_bytes);
}

test "U1113C checkpoint every small-store write sync rename and retry" {
    try crashMatrix(.checkpoint, 8, null, 2);
}
test "U1113C compaction every small-store write sync rename and retry" {
    try crashMatrix(.compaction, 8, null, 2);
}
test "U1113C checkpoint 200 distinct 5k-key crash ordinals" {
    try crashMatrix(.checkpoint, 5000, 200, 2);
}
test "U1113C compaction 200 distinct 5k-key crash ordinals" {
    try crashMatrix(.compaction, 5000, 200, 2);
}

fn errorMatrix(operation: Operation) !void {
    var tracker = t.FailingAllocator.init(std.heap.smp_allocator, .{});
    const a = tracker.allocator();
    {
        var source = t.tmpDir(.{});
        defer source.cleanup();
        const prepared = try fixture(a, t.io, source.dir, 8);
        defer prepared.deinit(a);
        var baseline = t.tmpDir(.{});
        defer baseline.cleanup();
        try copyStore(t.io, source.dir, baseline.dir);
        var trace: Arm = .{ .underlying = t.io };
        var table: Io.VTable = undefined;
        try operate(a, trace.io(&table), baseline.dir, prepared, operation);
        for (1..trace.count + 1) |cut| {
            var trial = t.tmpDir(.{});
            defer trial.cleanup();
            try copyStore(t.io, source.dir, trial.dir);
            var arm: Arm = .{ .underlying = t.io, .cut = cut, .mode = .fail };
            if (operate(a, arm.io(&table), trial.dir, prepared, operation)) |_| return error.SwallowedFault else |err| switch (err) {
                error.InputOutput, error.AccessDenied, error.CheckpointPublicationUnknown, error.CompactPublicationUnknown => {},
                else => return err,
            }
            try t.expect(arm.fired);
            try fsck(a, t.io, trial.dir, "store", 8);
            if (operation == .checkpoint) {
                const dir = try trial.dir.openDir(t.io, "store", .{});
                defer dir.close(t.io);
                if ((try checkpoint.tryReadCurrent(a, t.io, dir)).?.generation == 1) try operate(a, t.io, trial.dir, prepared, operation);
            } else {
                if (trial.dir.openDir(t.io, "target", .{})) |target| target.close(t.io) else |err| {
                    try t.expectEqual(error.FileNotFound, err);
                    try operate(a, t.io, trial.dir, prepared, operation);
                }
                try fsck(a, t.io, trial.dir, "target", 8);
            }
        }
        std.debug.print("U1113C {s} syscall failures={d}\n", .{ @tagName(operation), trace.count });
    }
    try t.expectEqual(tracker.allocated_bytes, tracker.freed_bytes);
}
test "U1113C checkpoint partial writes failed syncs and renames leak zero" {
    try errorMatrix(.checkpoint);
}
test "U1113C compaction partial writes failed syncs and renames leak zero" {
    try errorMatrix(.compaction);
}
fn compactStore(a: A, parent: Io.Dir) !void {
    _ = try compact.intoNewDirectory(a, t.io, parent, "store", parent, "target", compact_options);
}
test "U1113C compaction of an empty map reopens cleanly" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    {
        var db = try createDb(t.allocator, t.io, tmp.dir, "store");
        defer db.close();
        _ = try db.publishCheckpoint("empty");
    }
    try compactStore(t.allocator, tmp.dir);
    try fsck(t.allocator, t.io, tmp.dir, "target", null);
    var db = try database.Database.open(t.allocator, t.io, tmp.dir, "target", options);
    defer db.close();
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try t.expectEqual(@as(usize, 0), snap.count());
    try commit(&db, &.{.{ .put = .{ .key = "first", .value = "after empty compact" } }});
}
test "U1113C empty checkpoint with a nonempty suffix survives compaction" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    {
        var db = try createDb(t.allocator, t.io, tmp.dir, "store");
        defer db.close();
        _ = try db.publishCheckpoint("empty");
        try commit(&db, &.{.{ .put = .{ .key = "live", .value = "suffix" } }});
    }
    try compactStore(t.allocator, tmp.dir);
    try fsck(t.allocator, t.io, tmp.dir, "target", null);
    var db = try database.Database.open(t.allocator, t.io, tmp.dir, "target", options);
    defer db.close();
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try t.expectEqualStrings("suffix", snap.get("live").?);
}
test "U1113C compaction of only deleted keys does not resurrect tombstones" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    {
        var db = try createDb(t.allocator, t.io, tmp.dir, "store");
        defer db.close();
        try commit(&db, &.{.{ .put = .{ .key = "gone", .value = "old" } }});
        _ = try db.publishCheckpoint("beforedelete");
        try commit(&db, &.{.{ .delete = "gone" }});
        _ = try db.publishCheckpoint("tombstones");
    }
    try compactStore(t.allocator, tmp.dir);
    try fsck(t.allocator, t.io, tmp.dir, "target", null);
    var db = try database.Database.open(t.allocator, t.io, tmp.dir, "target", options);
    defer db.close();
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try t.expectEqual(@as(usize, 0), snap.count());
    try t.expect(snap.get("gone") == null);
}
test "U1113C compaction at record limit preserves every key and persisted receipt cap" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var create = options;
    create.state.max_receipts = 1024;
    create.state.max_records_per_branch = 1024;
    create.journal.create_if_missing = true;
    {
        var db = try database.Database.open(t.allocator, t.io, tmp.dir, "store", create);
        defer db.close();
        var keys: [1024][2]u8 = undefined;
        var mutations: [1024]state.Mutation = undefined;
        for (&keys, &mutations, 0..) |*key, *mutation, i| {
            key.* = keyBytes(i);
            mutation.* = .{ .put = .{ .key = key, .value = &old_value } };
        }
        try commit(&db, &mutations);
        try t.expectError(error.RecordLimit, commit(&db, &.{.{ .put = .{ .key = "overflow", .value = "refused" } }}));
        _ = try db.publishCheckpoint("limit");
    }
    try compactStore(t.allocator, tmp.dir);
    try fsck(t.allocator, t.io, tmp.dir, "target", null);
    var db = try database.Database.open(t.allocator, t.io, tmp.dir, "target", options);
    defer db.close();
    try t.expectEqual(@as(usize, 1024), db.options.state.max_receipts);
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try t.expectEqual(@as(usize, 1024), snap.count());
    for (0..1024) |i| try t.expectEqualSlices(u8, &old_value, snap.get(&keyBytes(i)).?);
}
test "U1113C checkpoint while reader owns an old view and two back-to-back checkpoints" {
    var tracker = t.FailingAllocator.init(std.heap.smp_allocator, .{});
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var db = try createDb(tracker.allocator(), t.io, tmp.dir, "store");
        defer db.close();
        try commit(&db, &.{ .{ .put = .{ .key = "live", .value = "old" } }, .{ .put = .{ .key = "gone", .value = "old" } } });
        var reader = try db.snapshot(1, (try db.status()).context);
        defer reader.deinit();
        try commit(&db, &.{ .{ .put = .{ .key = "live", .value = "new" } }, .{ .delete = "gone" } });
        for (1..5) |generation| {
            const published = try db.publishCheckpoint("sameNonce");
            try t.expectEqual(generation, published.identity.generation);
            try t.expectEqualStrings("old", reader.get("live").?);
            try t.expectEqualStrings("old", reader.get("gone").?);
        }
        db.close();
        try fsck(tracker.allocator(), t.io, tmp.dir, "store", null);
        try t.expectEqualStrings("old", reader.get("live").?);
    }
    try t.expectEqual(tracker.allocated_bytes, tracker.freed_bytes);
}

test "U1113C existing compaction target remains untouched" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    try tmp.dir.createDir(t.io, "target", .default_dir);
    try t.expectError(error.PathAlreadyExists, compactStore(t.allocator, tmp.dir));
    const target = try tmp.dir.openDir(t.io, "target", .{ .iterate = true });
    defer target.close(t.io);
    var iterator = target.iterate();
    try t.expectEqual(null, try iterator.next(t.io));
    try fsck(t.allocator, t.io, tmp.dir, "store", 8);
}
test "U1113C compaction rejects an unbound checkpoint prefix before publishing" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    var decoded = try checkpoint.decodeImage(t.allocator, prepared.bytes, limits);
    defer decoded.deinit();
    var identity = prepared.identity;
    identity.prefix_sha256[0] ^= 1;
    const forged = try checkpoint.encodeImage(t.allocator, &decoded.owned.image, identity, limits);
    defer t.allocator.free(forged);
    const dir = try tmp.dir.openDir(t.io, "store", .{});
    defer dir.close(t.io);
    _ = try checkpoint.publish(t.allocator, t.io, dir, forged, identity, "forged", limits);
    try t.expectError(error.CheckpointPrefixMismatch, compactStore(t.allocator, tmp.dir));
    try t.expectError(error.FileNotFound, tmp.dir.openDir(t.io, "target", .{}));
}
test "U1113C compaction accepts admitted large keys and values" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const key = [_]u8{'k'} ** 1024;
    const value = try t.allocator.alloc(u8, 65537);
    defer t.allocator.free(value);
    @memset(value, 'v');
    {
        var db = try createDb(t.allocator, t.io, tmp.dir, "store");
        defer db.close();
        try commit(&db, &.{.{ .put = .{ .key = &key, .value = value } }});
        _ = try db.publishCheckpoint("large");
    }
    try compactStore(t.allocator, tmp.dir);
    try fsck(t.allocator, t.io, tmp.dir, "target", null);
    var db = try database.Database.open(t.allocator, t.io, tmp.dir, "target", options);
    defer db.close();
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try t.expectEqualSlices(u8, value, snap.get(&key).?);
}

const Model = [64]?u64;
fn expectModel(map: *const persistent.Map, model: *const Model) !void {
    var count: usize = 0;
    for (model, 0..) |expected, i| {
        const actual = map.get(&keyBytes(i));
        if (expected) |value| {
            count += 1;
            try t.expect(actual != null);
            try t.expectEqual(value, std.mem.readInt(u64, actual.?[0..8], .little));
        } else try t.expect(actual == null);
    }
    try t.expectEqual(count, map.count());
    try persistent.Testing.validate(map);
    var it = map.rangeIterator(.{ .direction = .reverse });
    defer it.deinit();
    var i: usize = model.len;
    while (i > 0) {
        i -= 1;
        if (model[i]) |value| {
            const entry = it.next().?;
            try t.expectEqualSlices(u8, &keyBytes(i), entry.key);
            try t.expectEqual(value, std.mem.readInt(u64, entry.value[0..8], .little));
        }
    }
    try t.expect(it.next() == null);
}
fn reopenMap(a: A, dir: Io.Dir, map: *persistent.Map, generation: u64) !void {
    const entries = try a.alloc(dto.Entry, map.count());
    defer a.free(entries);
    var it = map.iterator();
    defer it.deinit();
    for (entries) |*entry| {
        const item = it.next().?;
        entry.* = .{ .key = item.key, .value = item.value };
    }
    const branches = [_]dto.Branch{.{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 1, .deleted = false, .records = entries }};
    const receipts = [_]dto.Receipt{.{ .receipt_epoch = 1, .sequence = 1, .branch_id = 1, .head = 1, .kind = .batch, .request_id = @splat(1), .request_hash = @splat(2), .logical_request_hash = null }};
    const logical: dto.Image = .{ .sequence = 1, .branches = &branches, .receipts = &receipts };
    const identity: checkpoint.Identity = .{ .store_id = @splat(7), .generation = generation, .sequence = 1, .journal_offset = journal.file_header_size, .prefix_sha256 = @splat(0) };
    const encoded = try checkpoint.encodeImage(a, &logical, identity, limits);
    defer a.free(encoded);
    _ = try checkpoint.publish(a, t.io, dir, encoded, identity, "property", limits);
    var loaded = try checkpoint.load(a, t.io, dir, identity.store_id, limits);
    defer loaded.deinit();
    try t.expectEqual(identity, loaded.manifest.identity);
    var next = persistent.Map.init(a);
    errdefer next.deinit();
    for (loaded.image.owned.image.branches[0].records) |entry| {
        const changed = try next.put(entry.key, entry.value);
        next.deinit();
        next = changed;
    }
    map.deinit();
    map.* = next;
}
test "U1113C persistent map 32 seeds x 400 operations with checkpoint reopen and retained roots" {
    for (0..32) |seed| {
        var tracker = t.FailingAllocator.init(std.heap.smp_allocator, .{});
        {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            var map = persistent.Map.init(tracker.allocator());
            defer map.deinit();
            var reader = map.clone();
            defer reader.deinit();
            var model: Model = @splat(null);
            var reader_model = model;
            var prng = std.Random.DefaultPrng.init(0xc1113c + seed);
            const random = prng.random();
            var generation: u64 = 0;
            for (0..400) |step| {
                const index = random.uintLessThan(usize, model.len);
                const key = keyBytes(index);
                switch (random.uintLessThan(u8, 5)) {
                    0, 1 => {
                        const value = random.int(u64);
                        var bytes: [8]u8 = undefined;
                        std.mem.writeInt(u64, &bytes, value, .little);
                        const next = try map.put(&key, &bytes);
                        map.deinit();
                        map = next;
                        model[index] = value;
                    },
                    2 => {
                        const next = try map.remove(&key);
                        map.deinit();
                        map = next;
                        model[index] = null;
                    },
                    3 => {
                        reader.deinit();
                        reader = map.clone();
                        reader_model = model;
                    },
                    4 => {
                        var range = map.iteratorFrom(&key);
                        defer range.deinit();
                        var expected = index;
                        while (expected < model.len and model[expected] == null) : (expected += 1) {}
                        if (expected == model.len) try t.expect(range.next() == null) else try t.expectEqualSlices(u8, &keyBytes(expected), range.next().?.key);
                    },
                    else => unreachable,
                }
                if (step % 25 == 24) {
                    generation += 1;
                    try reopenMap(tracker.allocator(), tmp.dir, &map, generation);
                }
                try expectModel(&map, &model);
                try expectModel(&reader, &reader_model);
            }
        }
        try t.expectEqual(tracker.allocated_bytes, tracker.freed_bytes);
    }
    std.debug.print("U1113C property seeds=32 operations=12800 reopens=512 leaks=0\n", .{});
}

fn journalBytes(a: A, io: Io, parent: Io.Dir, name: []const u8) ![]u8 {
    const dir = try parent.openDir(io, name, .{});
    defer dir.close(io);
    return dir.readFileAlloc(io, journal.file_name, a, .limited(options.journal.max_log_bytes + 1));
}
test "U1113C first checkpoint every crash point falls back to full journal" {
    try crashMatrix(.checkpoint, 8, null, 1);
}
test "U1113C checkpoint crash sweep includes obsolete generation cleanup sync" {
    try crashMatrix(.checkpoint, 8, null, 3);
}
fn checkpointOom(a: A) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    operate(a, t.io, tmp.dir, prepared, .checkpoint) catch |err| {
        try fsck(t.allocator, t.io, tmp.dir, "store", 8);
        try operate(t.allocator, t.io, tmp.dir, prepared, .checkpoint);
        return err;
    };
    try fsck(t.allocator, t.io, tmp.dir, "store", 8);
}
fn compactOom(a: A) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    operate(a, t.io, tmp.dir, prepared, .compaction) catch |err| {
        try fsck(t.allocator, t.io, tmp.dir, "store", 8);
        try t.expectError(error.FileNotFound, tmp.dir.openDir(t.io, "target", .{}));
        return err;
    };
    try fsck(t.allocator, t.io, tmp.dir, "target", 8);
}
test "U1113C checkpoint every allocation failure preserves state and frees temporaries" {
    try t.checkAllAllocationFailures(t.allocator, checkpointOom, .{});
}
test "U1113C compaction every allocation failure preserves state and frees temporaries" {
    try t.checkAllAllocationFailures(t.allocator, compactOom, .{});
}
test "U1113C checkpoint exact image size bound and one byte over limit" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    const dir = try tmp.dir.openDir(t.io, "store", .{});
    defer dir.close(t.io);
    var bounded = limits;
    bounded.max_image_bytes = prepared.bytes.len - 1;
    try t.expectError(error.ImageLimitExceeded, checkpoint.publish(t.allocator, t.io, dir, prepared.bytes, prepared.identity, "bound", bounded));
    try fsck(t.allocator, t.io, tmp.dir, "store", 8);
    bounded.max_image_bytes += 1;
    _ = try checkpoint.publish(t.allocator, t.io, dir, prepared.bytes, prepared.identity, "bound", bounded);
    try fsck(t.allocator, t.io, tmp.dir, "store", 8);
}
test "U1113C malformed checkpoint refuses without changing CURRENT" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    prepared.bytes[prepared.bytes.len - 1] ^= 1;
    const dir = try tmp.dir.openDir(t.io, "store", .{});
    defer dir.close(t.io);
    try t.expectError(error.ChecksumMismatch, checkpoint.publish(t.allocator, t.io, dir, prepared.bytes, prepared.identity, "bad", limits));
    try t.expectEqual(@as(u64, 1), (try checkpoint.tryReadCurrent(t.allocator, t.io, dir)).?.generation);
    try fsck(t.allocator, t.io, tmp.dir, "store", 8);
}
test "U1113C duplicate checkpoint generation never overwrites selected state" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    try operate(t.allocator, t.io, tmp.dir, prepared, .checkpoint);
    try t.expectError(error.GenerationNotIncreasing, operate(t.allocator, t.io, tmp.dir, prepared, .checkpoint));
    try fsck(t.allocator, t.io, tmp.dir, "store", 8);
}
test "U1113C compaction image limit refusal exposes no target" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    var bounded = compact_options;
    bounded.max_image_bytes = checkpoint.image_header_size;
    try t.expectError(error.ImageLimitExceeded, compact.intoNewDirectory(t.allocator, t.io, tmp.dir, "store", tmp.dir, "target", bounded));
    try t.expectError(error.FileNotFound, tmp.dir.openDir(t.io, "target", .{}));
    try fsck(t.allocator, t.io, tmp.dir, "store", 8);
}
test "U1113C already compacted source refuses a second compaction" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(t.allocator, t.io, tmp.dir, 8);
    defer prepared.deinit(t.allocator);
    try compactStore(t.allocator, tmp.dir);
    try t.expectError(error.AlreadyCompacted, compact.intoNewDirectory(t.allocator, t.io, tmp.dir, "target", tmp.dir, "again", compact_options));
    try t.expectError(error.FileNotFound, tmp.dir.openDir(t.io, "again", .{}));
    try fsck(t.allocator, t.io, tmp.dir, "target", 8);
}

test "U1113C compaction record count may exceed the independent receipt cap" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var create = options;
    create.state.max_receipts = 1024;
    create.state.max_records_per_branch = 2048;
    create.journal.create_if_missing = true;
    {
        var db = try database.Database.open(t.allocator, t.io, tmp.dir, "store", create);
        defer db.close();
        var keys: [1025][2]u8 = undefined;
        var mutations: [1025]state.Mutation = undefined;
        for (&keys, &mutations, 0..) |*key, *mutation, i| {
            key.* = keyBytes(i);
            mutation.* = .{ .put = .{ .key = key, .value = &old_value } };
        }
        try commit(&db, &mutations);
        _ = try db.publishCheckpoint("independentcaps");
    }
    try compactStore(t.allocator, tmp.dir);
    try fsck(t.allocator, t.io, tmp.dir, "target", null);
    var db = try database.Database.open(t.allocator, t.io, tmp.dir, "target", options);
    defer db.close();
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try t.expectEqual(@as(usize, 1025), snap.count());
    for (0..1025) |i| try t.expectEqualSlices(u8, &old_value, snap.get(&keyBytes(i)).?);
}
