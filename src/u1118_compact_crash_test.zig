const std = @import("std");
const builtin = @import("builtin");
const rural = @import("rural");
const checkpoint = rural.checkpoint;
const compact = rural.compact;
const database = rural.database;
const journal = rural.journal;
const store_limits = rural.store_limits;
const state = rural.state_engine;
const t = std.testing;
const Io = std.Io;

const options: database.Options = .{
    .state = .{ .max_value_bytes = 96 * 1024, .max_receipts = store_limits.min_max_receipts },
    .journal = .{ .max_payload = 128 * 1024, .max_log_bytes = 1024 * 1024, .create_if_missing = false },
};
const compact_options: compact.Options = .{
    .max_payload = options.journal.max_payload,
    .max_log_bytes = options.journal.max_log_bytes,
};
const source = "source";
const target = "target";
const retry = "retry";
const keys = [_][]const u8{ "a", "b", "c", "d", "e", "f" };
const values = [_][]const u8{ "red", "green", "blue", "purple", "\x00\xff" };
const large_value = [_]u8{'x'} ** (journal.capture_chunk_bytes + 1);

const Model = struct {
    store_id: journal.StoreId,
    records: [keys.len]?[]const u8 = @splat(null),
    receipts: [32]state.Receipt = undefined,
    count: usize = 0,

    fn write(self: *Model, db: *database.Database, key: usize, value: ?[]const u8) !void {
        const sequence = self.count + 1;
        var id: state.RequestId = @splat(0);
        std.mem.writeInt(u64, id[0..8], sequence, .little);
        const mutation: state.Mutation = if (value) |bytes|
            .{ .put = .{ .key = keys[key], .value = bytes } }
        else
            .{ .delete = keys[key] };
        const command: state.Command = .{ .batch = .{
            .branch_id = 1,
            .expected_head = sequence - 1,
            .mutations = &.{mutation},
        } };
        const result = try db.transact(self.store_id, .{
            .receipt_epoch = 1,
            .context = (try db.status()).context,
            .request_id = id,
            .request_hash = state.Engine.hashCommand(command),
            .command = command,
        });
        try t.expect(!result.replayed);
        try t.expectEqual(sequence, result.receipt.sequence);
        self.receipts[self.count] = result.receipt;
        self.count = sequence;
        self.records[key] = value;
    }

    fn verify(self: *const Model, db: *database.Database) !void {
        const status = try db.status();
        try t.expect(!status.recovery_required);
        try t.expectEqual(self.store_id, status.store_id);
        try t.expectEqual(self.count, status.sequence);
        try t.expectEqual(self.count, status.receipts);
        for (self.receipts[0..self.count]) |receipt| {
            const recovered = try db.receipt(self.store_id, receipt.receipt_epoch, receipt.request_id, status.context);
            try t.expectEqualDeep(@as(?state.Receipt, receipt), recovered);
        }
        var snapshot = try db.snapshot(1, status.context);
        defer snapshot.deinit();
        try t.expectEqual(self.count, snapshot.head);
        var count: usize = 0;
        for (keys, self.records) |key, expected| {
            const actual = snapshot.get(key);
            if (expected) |value| {
                count += 1;
                try t.expectEqualSlices(u8, value, actual orelse return error.MissingRecord);
            } else {
                try t.expectEqual(null, actual);
            }
        }
        try t.expectEqual(count, snapshot.count());
    }
};

const Operation = enum {
    compact_store,
    publish_checkpoint,

    fn run(self: Operation, allocator: std.mem.Allocator, io: Io, parent: Io.Dir) !void {
        switch (self) {
            .compact_store => _ = try compact.intoNewDirectory(allocator, io, parent, source, parent, target, compact_options),
            .publish_checkpoint => {
                var db = try database.Database.open(allocator, io, parent, source, options);
                defer db.close();
                _ = try db.publishCheckpoint("next");
            },
        }
    }
};

const Event = enum { write, sync, rename, publish };
const Cut = struct { ordinal: usize, partial_write: bool = false };

fn killChild() noreturn {
    const linux = std.os.linux;
    if (linux.kill(linux.getpid(), linux.SIG.KILL) != 0) @panic("SIGKILL failed");
    unreachable;
}

// Follow u1113c_ckpt_crash_test's real Io vtable hooks and SIGKILL the child so
// none of the compactor's deferred staging cleanup runs.
const Trace = struct {
    underlying: Io,
    cut: ?Cut = null,
    events: [64]Event = undefined,
    count: usize = 0,

    fn after(self: *Trace, event: Event) void {
        self.events[self.count] = event;
        self.count += 1;
        if (self.cut) |cut| {
            if (cut.ordinal == self.count and !cut.partial_write) killChild();
        }
    }

    fn wrap(self: *Trace, table: *Io.VTable) Io {
        active = self;
        table.* = self.underlying.vtable.*;
        table.fileWritePositional = writeHook;
        table.fileSync = syncHook;
        table.dirRename = renameHook;
        table.dirRenamePreserve = preserveHook;
        return .{ .userdata = self.underlying.userdata, .vtable = table };
    }

    fn published(self: *const Trace, cut: Cut) bool {
        const completed = cut.ordinal - @intFromBool(cut.partial_write);
        return std.mem.indexOfScalar(Event, self.events[0..completed], .publish) != null;
    }
};

var active: *Trace = undefined;

fn writeHook(ctx: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
    const write = active.underlying.vtable.fileWritePositional;
    if (active.cut) |cut| {
        if (cut.partial_write and cut.ordinal == active.count + 1) {
            const bytes = if (header.len != 0) header else data[0];
            // A one-byte write has no nonempty strict prefix.
            if (bytes.len > 1) _ = try write(ctx, file, &.{}, &.{bytes[0 .. bytes.len / 2]}, 1, offset);
            killChild();
        }
    }
    const written = try write(ctx, file, header, data, splat, offset);
    active.after(.write);
    return written;
}

fn syncHook(ctx: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
    try active.underlying.vtable.fileSync(ctx, file);
    active.after(.sync);
}

fn renameHook(ctx: ?*anyopaque, old: Io.Dir, from: []const u8, new: Io.Dir, to: []const u8) Io.Dir.RenameError!void {
    try active.underlying.vtable.dirRename(ctx, old, from, new, to);
    active.after(if (std.mem.eql(u8, to, "CURRENT")) .publish else .rename);
}

fn preserveHook(ctx: ?*anyopaque, old: Io.Dir, from: []const u8, new: Io.Dir, to: []const u8) Io.Dir.RenamePreserveError!void {
    try active.underlying.vtable.dirRenamePreserve(ctx, old, from, new, to);
    active.after(if (std.mem.eql(u8, to, target)) .publish else .rename);
}

fn crash(parent: Io.Dir, operation: Operation, cut: Cut) !void {
    errdefer std.debug.print("{s} crash cut={d} partial_write={}\n", .{ @tagName(operation), cut.ordinal, cut.partial_write });
    const linux = std.os.linux;
    const pid = linux.fork();
    try t.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        if (cut.ordinal == 0) killChild();
        var threaded: Io.Threaded = .init_single_threaded;
        var trace: Trace = .{ .underlying = threaded.io(), .cut = cut };
        var table: Io.VTable = undefined;
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        operation.run(arena.allocator(), trace.wrap(&table), parent) catch |err| {
            std.debug.print("child {s}: {s}\n", .{ @tagName(operation), @errorName(err) });
            linux.exit_group(91);
        };
        linux.exit_group(92);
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

fn collectTrace(parent: Io.Dir, operation: Operation) !Trace {
    var trace: Trace = .{ .underlying = t.io };
    var table: Io.VTable = undefined;
    try operation.run(t.allocator, trace.wrap(&table), parent);
    const events = trace.events[0..trace.count];
    try t.expect(std.mem.indexOfScalar(Event, events, .write) != null);
    try t.expectEqual(@as(usize, 1), std.mem.count(Event, events, &.{.publish}));
    try t.expectEqual(Event.sync, events[events.len - 1]);
    return trace;
}

fn createSource(parent: Io.Dir) !database.Database {
    var create = options;
    create.journal.create_if_missing = true;
    return database.Database.open(t.allocator, t.io, parent, source, create);
}

const Fixture = struct { model: Model, identity: checkpoint.Identity };

fn fixture(parent: Io.Dir, covered: bool, suffix: []const u8) !Fixture {
    var db = try createSource(parent);
    defer db.close();
    var model: Model = .{ .store_id = db.store_id };
    if (covered) {
        try model.write(&db, 0, values[0]);
        try model.write(&db, 1, values[1]);
    }
    const manifest = try db.publishCheckpoint("first");
    try model.write(&db, 0, suffix);
    if (covered) try model.write(&db, 1, null);
    return .{ .model = model, .identity = manifest.identity };
}

fn journalBytes(parent: Io.Dir) ![]u8 {
    const dir = try parent.openDir(t.io, source, .{});
    defer dir.close(t.io);
    return dir.readFileAlloc(t.io, journal.file_name, t.allocator, .limited(options.journal.max_log_bytes));
}

fn selectedCheckpoint(dir: Io.Dir) !checkpoint.Identity {
    const current = (try checkpoint.tryReadCurrent(t.allocator, t.io, dir)) orelse return error.MissingCheckpoint;
    const manifest_name = checkpoint.generationName("manifest-", current.generation);
    const bytes = try dir.readFileAlloc(t.io, &manifest_name, t.allocator, .limited(checkpoint.manifest_size + 1));
    defer t.allocator.free(bytes);
    return (try checkpoint.decodeManifest(bytes)).identity;
}

fn verifySource(parent: Io.Dir, model: *const Model, original: []const u8) !checkpoint.Identity {
    var db = try database.Database.open(t.allocator, t.io, parent, source, options);
    defer db.close();
    try model.verify(&db);
    const log = &db.backend.wal.journal;
    try t.expectEqual(@as(u32, 1), log.first_segment);
    try t.expectEqual(@as(u32, 1), log.segment);
    try t.expectEqual(@as(u64, 0), log.base_sequence);
    const actual = try journalBytes(parent);
    defer t.allocator.free(actual);
    try t.expectEqualSlices(u8, original, actual);
    return selectedCheckpoint(log.dir);
}

fn verifyTarget(parent: Io.Dir, name: []const u8, model: *const Model, identity: checkpoint.Identity, original: []const u8) !void {
    var db = try database.Database.open(t.allocator, t.io, parent, name, options);
    defer db.close();
    try model.verify(&db);
    const log = &db.backend.wal.journal;
    try t.expectEqual(@as(u32, 1), log.first_segment);
    try t.expectEqual(@as(u32, 1), log.segment);
    try t.expectEqual(identity.sequence, log.base_sequence);
    try t.expectEqual(if (identity.sequence == 0) 0 else identity.journal_offset, log.base_offset);
    try t.expectEqualDeep(identity, try selectedCheckpoint(log.dir));

    const image_name = checkpoint.generationName("checkpoint-", identity.generation);
    const manifest_name = checkpoint.generationName("manifest-", identity.generation);
    const files = [_][]const u8{ journal.lock_name, journal.file_name, "CURRENT", store_limits.file_name, &image_name, &manifest_name };
    var count: usize = 0;
    var entries = log.dir.iterate();
    while (try entries.next(t.io)) |entry| {
        try t.expectEqual(.file, entry.kind);
        for (files) |expected| {
            if (std.mem.eql(u8, expected, entry.name)) break;
        } else return error.UnexpectedCompactionEntry;
        count += 1;
    }
    try t.expectEqual(files.len, count);

    const offset: usize = @intCast(identity.journal_offset);
    const bytes = try log.dir.readFileAlloc(t.io, journal.file_name, t.allocator, .limited(options.journal.max_log_bytes));
    defer t.allocator.free(bytes);
    if (identity.sequence == 0) {
        try t.expectEqualSlices(u8, original, bytes);
    } else {
        try t.expectEqual(journal.file_header_size_v3, log.header_size);
        try t.expectEqualSlices(u8, original[offset..], bytes[log.header_size..]);
    }
}

fn compactOnce(parent: Io.Dir, name: []const u8) !void {
    _ = try compact.intoNewDirectory(t.allocator, t.io, parent, source, parent, name, compact_options);
}

fn recoverCompaction(parent: Io.Dir, model: *const Model, identity: checkpoint.Identity, trace: Trace, cut: Cut) !void {
    errdefer std.debug.print("compaction checkpoint={d} cut={d} partial_write={}\n", .{ identity.generation, cut.ordinal, cut.partial_write });
    const original = try journalBytes(parent);
    defer t.allocator.free(original);
    try crash(parent, .compact_store, cut);
    try t.expectEqualDeep(identity, try verifySource(parent, model, original));
    // SIGKILL preserves an already completed rename in the running kernel.
    const published = trace.published(cut);
    if (published) {
        try verifyTarget(parent, target, model, identity, original);
    } else {
        try t.expectError(error.FileNotFound, parent.openDir(t.io, target, .{}));
    }
    // Offline compaction leaves the source in place. Reuse the original
    // destination if absent and keep a published target intact if present.
    const destination = if (published) retry else target;
    try compactOnce(parent, destination);
    try verifyTarget(parent, destination, model, identity, original);
    try parent.deleteTree(t.io, destination);
    if (published) try parent.deleteTree(t.io, target);
}

fn compactionMatrix(covered: bool, suffix: []const u8) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(tmp.dir, covered, suffix);
    const trace = try collectTrace(tmp.dir, .compact_store);
    try tmp.dir.deleteTree(t.io, target);
    try recoverCompaction(tmp.dir, &prepared.model, prepared.identity, trace, .{ .ordinal = 0 });
    for (trace.events[0..trace.count], 1..) |event, ordinal| {
        try recoverCompaction(tmp.dir, &prepared.model, prepared.identity, trace, .{ .ordinal = ordinal });
        if (event == .write) try recoverCompaction(tmp.dir, &prepared.model, prepared.identity, trace, .{ .ordinal = ordinal, .partial_write = true });
    }
}

test "R1118 compaction crash matrix with an empty checkpoint and acknowledged suffix" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try compactionMatrix(false, values[0]);
}

test "R1118 compaction crash matrix with checkpoint receipts and a multi-write suffix" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try compactionMatrix(true, &large_value);
}

fn checkpointCut(trace: Trace, cut: Cut) !void {
    errdefer std.debug.print("checkpoint cut={d} partial_write={}\n", .{ cut.ordinal, cut.partial_write });
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(tmp.dir, true, values[0]);
    const original = try journalBytes(tmp.dir);
    defer t.allocator.free(original);
    try crash(tmp.dir, .publish_checkpoint, cut);
    const selected = try verifySource(tmp.dir, &prepared.model, original);
    if (trace.published(cut)) {
        try t.expectEqual(prepared.identity.generation + 1, selected.generation);
        try t.expectEqual(prepared.model.count, selected.sequence);
    } else {
        try t.expectEqualDeep(prepared.identity, selected);
    }
    try compactOnce(tmp.dir, target);
    try verifyTarget(tmp.dir, target, &prepared.model, selected, original);
}

test "R1118 compaction consumes the selected generation after every checkpoint crash cut" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var baseline = t.tmpDir(.{});
    defer baseline.cleanup();
    _ = try fixture(baseline.dir, true, values[0]);
    const trace = try collectTrace(baseline.dir, .publish_checkpoint);
    try checkpointCut(trace, .{ .ordinal = 0 });
    for (trace.events[0..trace.count], 1..) |event, ordinal| {
        try checkpointCut(trace, .{ .ordinal = ordinal });
        if (event == .write) try checkpointCut(trace, .{ .ordinal = ordinal, .partial_write = true });
    }
}

fn randomSequence(seed: u64, trace: Trace) !void {
    errdefer std.debug.print("compact model seed=0x{x}\n", .{seed});
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const prepared = try fixture(tmp.dir, true, values[0]);
    var model = prepared.model;
    var identity = prepared.identity;
    const rounds = random.intRangeAtMost(usize, 2, 4);
    const crash_round = random.uintLessThan(usize, rounds);
    for (0..rounds) |round| {
        errdefer std.debug.print("compact model round={d}\n", .{round});
        {
            var db = try database.Database.open(t.allocator, t.io, tmp.dir, source, options);
            defer db.close();
            if (random.boolean()) identity = (try db.publishCheckpoint("property")).identity;
            for (0..random.intRangeAtMost(usize, 1, 4)) |_| {
                const key = random.uintLessThan(usize, keys.len);
                const value = if (model.records[key] != null and random.boolean())
                    null
                else
                    values[random.uintLessThan(usize, values.len)];
                try model.write(&db, key, value);
            }
        }
        // Each round has a nonempty suffix below one copy chunk, like the trace.
        if (round == crash_round or random.boolean()) {
            const ordinal = random.uintLessThan(usize, trace.count + 1);
            const partial = ordinal > 0 and trace.events[ordinal - 1] == .write and random.boolean();
            try recoverCompaction(tmp.dir, &model, identity, trace, .{ .ordinal = ordinal, .partial_write = partial });
        } else {
            const original = try journalBytes(tmp.dir);
            defer t.allocator.free(original);
            try compactOnce(tmp.dir, target);
            try verifyTarget(tmp.dir, target, &model, identity, original);
            try t.expectEqualDeep(identity, try verifySource(tmp.dir, &model, original));
            try tmp.dir.deleteTree(t.io, target);
        }
    }
}

test "R1118 compaction matches acknowledged state in 200 seeded write and crash sequences" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const seed: u64 = 0x1118_c04a;
    errdefer std.debug.print("compact model base seed=0x{x}\n", .{seed});
    var baseline = t.tmpDir(.{});
    defer baseline.cleanup();
    _ = try fixture(baseline.dir, true, values[0]);
    const trace = try collectTrace(baseline.dir, .compact_store);
    for (0..200) |sequence| try randomSequence(seed + sequence, trace);
}
