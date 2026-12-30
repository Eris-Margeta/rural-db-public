const std = @import("std");
const compact = @import("storage/compact.zig");
const database = @import("engine/database.zig");
const state = @import("engine/state.zig");
const native = @import("storage/native_backend.zig");
const format = @import("storage/grove_format.zig");
const receipt_log = @import("storage/receipt_log.zig");
const grove_index = @import("storage/grove_receipt_index.zig").Codec(format);

const t = std.testing;
const a = t.allocator;
const io = t.io;
const Database = database.Database;
const Log = receipt_log.Format2(format);
const identity: format.Format = .{ .store_id = @splat(1), .node = "local" };
const timestamp = "2026-11-18T00:00:00Z";
const wal_options: database.Options = .{
    .journal = .{ .max_payload = 4096, .max_log_bytes = 32 * 1024 },
    .state = .{ .max_receipts = @import("storage/store_limits.zig").min_max_receipts },
};
const native_options: native.Options = .{
    .mode = .create,
    .store_id = @splat(1),
    .incarnation = @splat(2),
    .receipt_cap = 3,
    .limits = .{ .max_read_bytes = 4 * 1024 * 1024 },
    .max_total_read_bytes = 32 * 1024 * 1024,
    .max_total_write_bytes = 16 * 1024 * 1024,
};

fn request(context: state.Context, epoch: u64, id: u8, command: state.Command) state.Request {
    return .{
        .context = context,
        .receipt_epoch = epoch,
        .request_id = @splat(id),
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = @splat(id ^ 0x5a),
        .command = command,
    };
}

fn put(context: state.Context, epoch: u64, id: u8, head: u64) state.Request {
    return request(context, epoch, id, .{ .batch = .{
        .branch_id = 1,
        .expected_head = head,
        .mutations = &.{.{ .put = .{ .key = "key", .value = "original" } }},
    } });
}

fn rotate(context: state.Context, epoch: u64, floor: u64, id: u8) state.Request {
    return request(context, epoch, id, .{ .rotate_receipts = .{ .expected_active = epoch, .new_floor = floor } });
}

fn commit(db: *Database, req: state.Request) !state.Receipt {
    const result = try db.transact(db.store_id, req);
    try t.expect(!result.replayed);
    return result.receipt;
}

fn lookup(db: *Database, req: state.Request) !?state.Receipt {
    return db.receipt(db.store_id, req.receipt_epoch, req.request_id, req.context);
}

fn expectReplay(db: *Database, req: state.Request, original: state.Receipt) !void {
    const before = try db.status();
    try t.expectEqualDeep(@as(?state.Receipt, original), try lookup(db, req));
    try t.expectEqualDeep(database.CommitResult{ .receipt = original, .replayed = true }, try db.transact(db.store_id, req));
    try t.expectEqualDeep(before, try db.status());
}

fn expectRefused(db: *Database, req: state.Request, expected: anyerror) !void {
    const before = try db.status();
    try t.expectError(expected, lookup(db, req));
    try t.expectError(expected, db.transact(db.store_id, req));
    try t.expectEqualDeep(before, try db.status());
}

test "R1118 receipt index preserves the exact WAL outcome across reopen, checkpoint and compaction" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var first: state.Request = undefined;
    var original: state.Receipt = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "wal", wal_options);
        defer db.close();
        first = put((try db.status()).context, 1, 1, 0);
        original = try commit(&db, first);
    }
    var suffix: state.Request = undefined;
    var suffix_receipt: state.Receipt = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "wal", wal_options);
        defer db.close();
        try expectReplay(&db, first, original);
        const checkpoint = try db.publishCheckpoint("receiptindex");
        try t.expectEqual(original.sequence, checkpoint.identity.sequence);
        try expectReplay(&db, first, original);
        suffix = put(first.context, 1, 2, original.head);
        suffix_receipt = try commit(&db, suffix);
    }
    {
        var db = try Database.open(a, io, tmp.dir, "wal", wal_options);
        defer db.close();
        try expectReplay(&db, first, original);
        try expectReplay(&db, suffix, suffix_receipt);
    }
    const result = try compact.intoNewDirectory(a, io, tmp.dir, "wal", tmp.dir, "compacted", .{
        .max_payload = wal_options.journal.max_payload,
        .max_log_bytes = wal_options.journal.max_log_bytes,
    });
    try t.expectEqual(original.sequence, result.base_sequence);
    var db = try Database.open(a, io, tmp.dir, "compacted", wal_options);
    defer db.close();
    try t.expectEqual(result.store_id, db.store_id);
    var before = try db.captureLog();
    defer before.deinit();
    try t.expectEqual(suffix_receipt.sequence, before.last_sequence);
    try expectReplay(&db, first, original);
    try expectReplay(&db, suffix, suffix_receipt);
    var after = try db.captureLog();
    defer after.deinit();
    try t.expectEqualSlices(u8, before.bytes, after.bytes);
}

test "R1118 receipt index keeps paged retries through compaction and refuses expiry and capacity explicitly" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "paged", .default_dir);
    var options = native_options;
    var first: state.Request = undefined;
    var original: state.Receipt = undefined;
    var sealed: state.Request = undefined;
    var sealed_receipt: state.Receipt = undefined;
    {
        var db = try Database.openNative(a, io, tmp.dir, "paged", options);
        defer db.close();
        const context = (try db.status()).context;
        first = put(context, 1, 1, 0);
        original = try commit(&db, first);
        var head = original.head;
        for (2..native_options.receipt_cap + 1) |id| {
            head = (try commit(&db, put(context, 1, @intCast(id), head))).head;
        }
        try t.expectEqual(native_options.receipt_cap, (try db.status()).receipts);
        try expectReplay(&db, first, original);
        try expectRefused(&db, put(context, 1, 10, head), error.ReceiptCapacity);

        _ = try commit(&db, rotate(context, 1, 1, 11));
        try expectReplay(&db, first, original);
        try expectRefused(&db, put(context, 1, 10, head), error.SealedEpoch);

        sealed = rotate(context, 2, 2, 12);
        sealed_receipt = try commit(&db, sealed);
        const status = try db.status();
        try t.expectEqual(@as(u64, 2), status.receipt_floor);
        try t.expectEqual(sealed_receipt.sequence, status.receipt_sequence_floor);
        try t.expectEqual(@as(usize, 1), status.receipts);
        try expectRefused(&db, put(context, 1, 1, head), error.ReceiptExpired);
        try expectRefused(&db, put(context, 2, 10, head), error.SealedEpoch);
        try expectReplay(&db, sealed, sealed_receipt);
        const generation = db.backend.paged.current.?.identity().generation;
        try db.backend.paged.compact(context);
        try t.expectEqual(generation + 1, db.backend.paged.current.?.identity().generation);
        try expectReplay(&db, sealed, sealed_receipt);
    }
    options.mode = .existing;
    var db = try Database.openNative(a, io, tmp.dir, "paged", options);
    defer db.close();
    const status = try db.status();
    try t.expectEqual(@as(u64, 2), status.receipt_floor);
    try t.expectEqual(@as(u64, 3), status.receipt_epoch);
    try expectRefused(&db, first, error.ReceiptExpired);
    try expectReplay(&db, sealed, sealed_receipt);
    const head = (try db.branchInfo(1, status.context)).head;
    const reused = try commit(&db, put(status.context, 3, 1, head));
    try t.expectEqual(first.request_id, reused.request_id);
    try t.expectEqual(@as(u64, 3), reused.receipt_epoch);
    try expectRefused(&db, first, error.ReceiptExpired);
}

test "R1118 receipt index preserves WAL capacity and the epoch floor across checkpoint recovery" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var options = wal_options;
    options.journal.max_log_bytes = 512 * 1024;
    var first: state.Request = undefined;
    var floor_request: state.Request = undefined;
    var floor_receipt: state.Receipt = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "wal", options);
        defer db.close();
        const context = (try db.status()).context;
        first = put(context, 1, 1, 0);
        const first_receipt = try commit(&db, first);
        for (1..options.state.max_receipts) |i| {
            var req = put(context, 1, 0, i);
            std.mem.writeInt(u64, req.request_id[0..8], i, .little);
            _ = try commit(&db, req);
        }
        const full = try db.status();
        try t.expectEqual(options.state.max_receipts, full.receipts);
        try expectReplay(&db, first, first_receipt);
        try expectRefused(&db, put(context, 1, 2, full.sequence), error.ReceiptCapacity);

        _ = try commit(&db, rotate(context, 1, 1, 3));
        try expectReplay(&db, first, first_receipt);
        floor_request = rotate(context, 2, 2, 4);
        floor_receipt = try commit(&db, floor_request);
        try expectRefused(&db, put(context, 1, 1, full.sequence), error.ReceiptExpired);
        _ = try db.publishCheckpoint("floor");
    }
    var db = try Database.open(a, io, tmp.dir, "wal", options);
    defer db.close();
    const status = try db.status();
    try t.expectEqual(@as(u64, 2), status.receipt_floor);
    try t.expectEqual(floor_receipt.sequence, status.receipt_sequence_floor);
    try t.expectEqual(@as(usize, 1), status.receipts);
    try expectRefused(&db, first, error.ReceiptExpired);
    try expectRefused(&db, put(status.context, 2, 1, 0), error.SealedEpoch);
    try expectReplay(&db, floor_request, floor_receipt);
}

fn expectConflicts(db: *Database, original: state.Request, receipt: state.Receipt) !void {
    const before = try db.status();
    var changed = original;
    changed.command.batch.expected_head = receipt.head;
    changed.command.batch.mutations = &.{.{ .put = .{ .key = "key", .value = "different" } }};
    changed.request_hash = state.Engine.hashCommand(changed.command);
    try t.expectError(error.IdempotencyConflict, db.transact(db.store_id, changed));
    changed = original;
    changed.logical_request_hash = @splat(0xff);
    try t.expectError(error.IdempotencyConflict, db.transact(db.store_id, changed));
    try t.expectEqualDeep(before, try db.status());
    try expectReplay(db, original, receipt);
}

test "R1118 receipt index refuses the same identity with a different intent in WAL and paged storage" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "paged", .default_dir);
    for ([_]bool{ false, true }) |paged| {
        var original: state.Request = undefined;
        var receipt: state.Receipt = undefined;
        {
            var db = if (paged)
                try Database.openNative(a, io, tmp.dir, "paged", native_options)
            else
                try Database.open(a, io, tmp.dir, "wal", wal_options);
            defer db.close();
            original = put((try db.status()).context, 1, 7, 0);
            receipt = try commit(&db, original);
        }
        var options = native_options;
        options.mode = .existing;
        var db = if (paged)
            try Database.openNative(a, io, tmp.dir, "paged", options)
        else
            try Database.open(a, io, tmp.dir, "wal", wal_options);
        defer db.close();
        try expectConflicts(&db, original, receipt);
    }
}

const Model = [8]?state.Receipt;

fn expectModel(db: *Database, model: Model, count: u64) !void {
    const status = try db.status();
    try t.expectEqual(count, status.sequence);
    try t.expectEqual(count, status.receipts);
    for (model, 0..) |expected, id| {
        try t.expectEqualDeep(expected, try lookup(db, put(status.context, 1, @intCast(id), 0)));
    }
}

fn walTrial(parent: std.Io.Dir, seed: u64) !void {
    var rng = std.Random.DefaultPrng.init(seed);
    const random = rng.random();
    var model: Model = @splat(null);
    var count: u64 = 0;
    var db = try Database.open(a, io, parent, "wal", wal_options);
    var opened = true;
    defer if (opened) db.close();
    const context = (try db.status()).context;
    for (0..8 + random.uintLessThan(usize, 9)) |step| {
        errdefer std.debug.print("WAL operation {d}\n", .{step});
        if (random.uintLessThan(u8, 4) == 0) {
            try expectModel(&db, model, count);
            db.close();
            opened = false;
            db = try Database.open(a, io, parent, "wal", wal_options);
            opened = true;
            try expectModel(&db, model, count);
            continue;
        }
        const id = random.uintLessThan(u8, model.len);
        if (model[id]) |expected| {
            try expectReplay(&db, put(context, 1, id, expected.head - 1), expected);
        } else {
            const req = put(context, 1, id, count);
            count += 1;
            const expected: state.Receipt = .{
                .receipt_epoch = 1,
                .sequence = count,
                .branch_id = 1,
                .head = count,
                .kind = .batch,
                .request_id = req.request_id,
                .request_hash = req.request_hash,
                .logical_request_hash = req.logical_request_hash,
            };
            try t.expectEqualDeep(expected, try commit(&db, req));
            model[id] = expected;
        }
    }
    try expectModel(&db, model, count);
    db.close();
    opened = false;
    // With no checkpoint, opening the database rebuilds the identity index from the journal.
    var rebuilt = try Database.open(a, io, parent, "wal", wal_options);
    defer rebuilt.close();
    try expectModel(&rebuilt, model, count);
    var log = try rebuilt.captureLog();
    defer log.deinit();
    try t.expectEqual(@as(u64, 0), log.base_sequence);
    try t.expectEqual(count, log.last_sequence);
}

test "R1118 receipt index WAL replay matches a naive identity map in 320 fixed-seed trials" {
    const seed: u64 = 0x1118_49dc_51a9;
    var rng = std.Random.DefaultPrng.init(seed);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    for (0..320) |trial| {
        const trial_seed = rng.random().int(u64);
        errdefer std.debug.print("receipt index seed=0x{x} trial={d} trial_seed=0x{x}\n", .{ seed, trial, trial_seed });
        try walTrial(tmp.dir, trial_seed);
        try tmp.dir.deleteTree(io, "wal");
    }
}

fn writeFile(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn initGrove(dir: std.Io.Dir) !void {
    const marker = try format.encodeFormat(a, identity);
    defer a.free(marker);
    const slot = try format.encodeCommitSlot(a, .{
        .store_id = identity.store_id,
        .node = identity.node,
        .generation = 1,
        .head = .{},
        .index = .{},
    });
    defer a.free(slot);
    try dir.createDirPath(io, "log/local");
    try writeFile(dir, "FORMAT", marker);
    try writeFile(dir, "log/heads.bin", &format.legacyRefusalSentinel());
    try writeFile(dir, "log/local/COMMIT.A", slot);
}

test "R1118 receipt index rebuilt from Grove log segments matches the live tree" {
    const seed: u64 = 0x1118_49dc_600d;
    errdefer std.debug.print("Grove receipt index seed=0x{x}\n", .{seed});
    var rng = std.Random.DefaultPrng.init(seed);
    const random = rng.random();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try initGrove(tmp.dir);
    const config: Log.Config = .{ .segment_bytes = 4096, .checkpoint_receipts = 13 };
    var log = try Log.open(a, io, tmp.dir, identity, config);
    var opened = true;
    defer if (opened) log.close();
    var model: std.ArrayList(receipt_log.Receipt) = .empty;
    defer {
        for (model.items) |receipt| receipt_log.freeReceipt(a, receipt);
        model.deinit(a);
    }
    for (0..384) |step| {
        errdefer std.debug.print("Grove receipt index operation {d}\n", .{step});
        const action = random.uintLessThan(u8, 8);
        if (action == 0) {
            log.close();
            opened = false;
            log = try Log.open(a, io, tmp.dir, identity, config);
            opened = true;
        } else if (action < 3 and model.items.len != 0) {
            const receipt = model.items[random.uintLessThan(usize, model.items.len)];
            try t.expectEqual(model.items.len, try log.importSegment(identity.node, &.{receipt}));
            const read = try log.read(a, identity.node, receipt.seq, 1);
            defer receipt_log.freeReceipts(a, read);
            try t.expectEqualDeep(&.{receipt}, read);
        } else {
            var body: [48]u8 = undefined;
            const payload = try std.fmt.bufPrint(&body, "{{\"intent\":{d}}}", .{random.int(u32)});
            try model.ensureUnusedCapacity(a, 1);
            const receipt = try log.append(identity.node, "event", timestamp, payload);
            model.appendAssumeCapacity(receipt);
            try t.expectEqual(model.items.len, receipt.seq);
        }
    }

    try log.checkpoint();
    const live = log.states.get(identity.node).?.commit.index;
    try t.expect(live.height > 1);
    const receipts = try log.read(a, identity.node, 1, model.items.len + 1);
    defer receipt_log.freeReceipts(a, receipts);
    try t.expectEqualDeep(model.items, receipts);
    log.close();
    opened = false;

    // Inspect scans the committed frames from segment files to discover their locations.
    const scanned = try Log.inspect(a, io, tmp.dir, identity);
    defer scanned.deinit(a);
    try t.expect(!scanned.unacknowledged_tail);
    try t.expectEqual(model.items.len, scanned.rows.len);
    try t.expect(scanned.commit.head.segment > 1);
    var fresh = t.tmpDir(.{});
    defer fresh.cleanup();
    var rebuilt_fs = try grove_index.Filesystem.init(io, fresh.dir, identity);
    const rebuilt = try grove_index.extend(a, &rebuilt_fs, identity, .{}, scanned.rows);
    try t.expectEqualDeep(live, rebuilt);
    var tree = try grove_index.Index.init(a, rebuilt_fs.reader(), identity, rebuilt, config.index_cache_bytes);
    defer tree.deinit();
    var live_fs = try grove_index.Filesystem.init(io, tmp.dir, identity);
    var live_tree = try grove_index.Index.init(a, live_fs.reader(), identity, live, config.index_cache_bytes);
    defer live_tree.deinit();
    for (model.items, scanned.rows) |receipt, row| {
        try t.expectEqual(receipt.hash, row.receipt_hash);
        try t.expectEqualDeep(row, try tree.lookup(receipt.seq));
        try t.expectEqualDeep(row, try live_tree.lookup(receipt.seq));
    }
    try t.expectError(error.NotFound, tree.lookup(live.boundary.seq + 1));
}

test "R1118 receipt index reopens the committed prefix beside a torn candidate page without duplicate ids" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try initGrove(tmp.dir);
    const first = blk: {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        const receipt = try log.append(identity.node, "event", timestamp, "{\"intent\":1}");
        errdefer receipt_log.freeReceipt(a, receipt);
        try log.checkpoint();
        break :blk receipt;
    };
    defer receipt_log.freeReceipt(a, first);
    const prefix = try Log.inspect(a, io, tmp.dir, identity);
    defer prefix.deinit(a);
    try t.expectEqual(@as(usize, 1), prefix.rows.len);

    // Index publication writes a private page before the second frame and COMMIT.
    const next_body = "{\"intent\":2}";
    const next_hash = try receipt_log.v1.chainHash(a, identity.node, 2, first.hash, "event", timestamp, next_body);
    const candidate = try grove_index.encodeLeaf(a, identity, &.{ prefix.rows[0], .{
        .seq = 2,
        .segment = prefix.commit.head.segment,
        .offset = prefix.commit.head.end,
        .frame_len = prefix.rows[0].frame_len,
        .receipt_hash = next_hash,
    } });
    defer a.free(candidate);
    try writeFile(tmp.dir, "log/local/index/private-00000000000000000000000000000001", candidate[0 .. candidate.len / 2]);

    const selected = blk: {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        try t.expectEqual(first.seq, try log.head(identity.node));
        try t.expectEqualDeep(prefix.commit.index, log.states.get(identity.node).?.commit.index);
        const before = try log.read(a, identity.node, 1, 3);
        defer receipt_log.freeReceipts(a, before);
        try t.expectEqualDeep(&.{first}, before);

        const second = try log.append(identity.node, "event", timestamp, next_body);
        defer receipt_log.freeReceipt(a, second);
        try t.expectEqual(@as(u64, 2), second.seq);
        try t.expectEqual(next_hash, second.hash);
        try log.checkpoint();
        try t.expectEqual(second.seq, try log.importSegment(identity.node, &.{ first, second, second }));
        const after = try log.read(a, identity.node, 1, 4);
        defer receipt_log.freeReceipts(a, after);
        try t.expectEqualDeep(&.{ first, second }, after);
        break :blk log.states.get(identity.node).?.commit.index;
    };
    try t.expectEqual(try format.indexPageDigest(candidate), selected.digest);
    {
        var reopened = try Log.open(a, io, tmp.dir, identity, .{});
        defer reopened.close();
        try t.expectEqual(@as(u64, 2), try reopened.head(identity.node));
        const read = try reopened.read(a, identity.node, 1, 3);
        defer receipt_log.freeReceipts(a, read);
        try t.expectEqual(@as(usize, 2), read.len);
        try t.expectEqual(first.seq, read[0].seq);
        try t.expectEqual(@as(u64, 2), read[1].seq);
        try t.expectEqual(next_hash, read[1].hash);
    }

    // A torn page referenced by COMMIT must fail closed instead of hiding receipts.
    var fs = try grove_index.Filesystem.init(io, tmp.dir, identity);
    var path_buf: [128]u8 = undefined;
    const path = try fs.pagePath(selected.digest, &path_buf);
    try writeFile(tmp.dir, path, candidate[0 .. candidate.len / 2]);
    try t.expectError(error.Corrupt, Log.open(a, io, tmp.dir, identity, .{}));
}

// A read touching N consecutive receipts
// looks each up twice (row and predecessor). Page bytes come from disk once
// per distinct page and are digest-verified exactly then; slot hits reuse the
// verified decode instead of re-hashing the same page per receipt.
fn syntheticRows(rows: []grove_index.Location) void {
    for (rows, 0..) |*row, i| {
        var hash: [34]u8 = @splat(0);
        std.mem.writeInt(u64, hash[2..10], i + 1, .little);
        hash[0] = format.sha256_code;
        hash[1] = format.digest_length;
        hash[33] = 0x5a;
        row.* = .{ .seq = i + 1, .segment = 1, .offset = 64 * @as(u64, i), .frame_len = 64, .receipt_hash = hash };
    }
}

test "R1215 receipt index verifies each page digest once per read, not once per receipt" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try a.alloc(grove_index.Location, 10_000);
    defer a.free(rows);
    syntheticRows(rows);
    var fs = try grove_index.Filesystem.init(io, tmp.dir, identity);
    const root = try grove_index.extend(a, &fs, identity, .{}, rows);
    try t.expectEqual(@as(u8, 2), root.height);
    // Same cache budget as the receipt log read path default.
    var index = try grove_index.Index.init(a, fs.reader(), identity, root, format.index_page_bytes * 4);
    defer index.deinit();
    const first: u64 = 4_001;
    const n: u64 = 1_000;
    var seq = first;
    while (seq < first + n) : (seq += 1) {
        try t.expectEqualDeep(rows[seq - 1], try index.lookup(seq));
        try t.expectEqualDeep(rows[seq - 2], try index.lookup(seq - 1));
    }
    // Root plus the leaves covering [first - 1, first + n - 1].
    const leaves = (first + n - 2) / format.index_fanout - (first - 2) / format.index_fanout + 1;
    const distinct = 1 + leaves;
    try t.expectEqual(index.counters.index_page_reads, index.verify.page_verifications);
    try t.expect(index.verify.page_verifications <= distinct);
    try t.expect(index.verify.slot_hits >= 4 * n - distinct);
}

test "R1215 receipt index still refuses a flipped page byte on disk" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try a.alloc(grove_index.Location, 1_000);
    defer a.free(rows);
    syntheticRows(rows);
    var fs = try grove_index.Filesystem.init(io, tmp.dir, identity);
    const root = try grove_index.extend(a, &fs, identity, .{}, rows);
    // A verified page used at the wrong position is refused on the disk read
    // and again on the cached hit: position checks run on every use.
    var misplaced = root;
    misplaced.boundary = try rows[998].boundary();
    var wrong = try grove_index.Index.init(a, fs.reader(), identity, misplaced, format.index_page_bytes * 4);
    defer wrong.deinit();
    try t.expectError(error.Corrupt, wrong.lookup(1));
    try t.expectError(error.Corrupt, wrong.lookup(1));
    try t.expectEqual(@as(u64, 1), wrong.verify.slot_hits);
    var path_buf: [256]u8 = undefined;
    const leaf_digest = blk: {
        const root_bytes = try tmp.dir.readFileAlloc(io, try fs.pagePath(root.digest, &path_buf), a, .limited(format.index_page_bytes));
        defer a.free(root_bytes);
        const decoded = try grove_index.decode(root_bytes, root.digest, identity);
        for (decoded.children()) |child| if (child.first_seq <= 500 and 500 <= child.last_seq) break :blk child.digest;
        return error.TestUnexpectedResult;
    };
    for ([_][32]u8{ root.digest, leaf_digest }) |digest| {
        const path = try fs.pagePath(digest, &path_buf);
        const bytes = try tmp.dir.readFileAlloc(io, path, a, .limited(format.index_page_bytes));
        defer a.free(bytes);
        for ([_]usize{ 20, bytes.len / 2, bytes.len - 1 }) |at| {
            bytes[at] ^= 0x01;
            try tmp.dir.writeFile(io, .{ .sub_path = path, .data = bytes });
            bytes[at] ^= 0x01;
            // Fresh read call: nothing verified yet, so the disk bytes must be checked.
            var index = try grove_index.Index.init(a, fs.reader(), identity, root, format.index_page_bytes * 4);
            defer index.deinit();
            try t.expectError(error.Corrupt, index.lookup(500));
            try t.expectError(error.Corrupt, index.lookup(499));
            try tmp.dir.writeFile(io, .{ .sub_path = path, .data = bytes });
            var healed = try grove_index.Index.init(a, fs.reader(), identity, root, format.index_page_bytes * 4);
            defer healed.deinit();
            try t.expectEqualDeep(rows[499], try healed.lookup(500));
        }
    }
    // A well-formed leaf (valid envelope checksum, same level and range) with
    // one changed row under the old digest's name: only the digest check sees it.
    const leaf_path = try fs.pagePath(leaf_digest, &path_buf);
    const original = try tmp.dir.readFileAlloc(io, leaf_path, a, .limited(format.index_page_bytes));
    defer a.free(original);
    const decoded = try grove_index.decode(original, leaf_digest, identity);
    var forged_rows: [format.index_fanout]grove_index.Location = undefined;
    @memcpy(forged_rows[0..decoded.count], decoded.leaves());
    for (forged_rows[0..decoded.count]) |*row| if (row.seq == 500) {
        row.frame_len += 1;
    };
    const forged = try grove_index.encodeLeaf(a, identity, forged_rows[0..decoded.count]);
    defer a.free(forged);
    try t.expect(!std.mem.eql(u8, forged, original));
    try tmp.dir.writeFile(io, .{ .sub_path = leaf_path, .data = forged });
    var index = try grove_index.Index.init(a, fs.reader(), identity, root, format.index_page_bytes * 4);
    defer index.deinit();
    try t.expectError(error.Corrupt, index.lookup(500));
}
