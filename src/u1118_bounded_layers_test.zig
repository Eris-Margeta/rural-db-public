const std = @import("std");
const rural = @import("rural");
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;
const Database = rural.database.Database;
const state = rural.state_engine;
const group = rural.database.commit_group;
const journal = rural.journal;

const store = "bounded";
const key = "kept";
const value = "original";
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 },
    .state = .{
        .max_mutations = 8,
        .max_key_bytes = 32,
        .max_value_bytes = 64,
        .max_request_bytes = 1024,
        .max_branches = 1,
        .max_records_per_branch = 1,
        .max_receipts = rural.store_limits.min_max_receipts,
    },
};

fn batch(head: u64, mutations: []const state.Mutation) state.Command {
    return .{ .batch = .{ .branch_id = state.main_branch, .expected_head = head, .mutations = mutations } };
}

fn request(status: rural.database.Status, command: state.Command) state.Request {
    var id = [_]u8{0} ** 16;
    std.mem.writeInt(u64, id[0..8], status.sequence + 1, .little);
    return .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

fn transact(db: *Database, command: state.Command) !rural.database.CommitResult {
    const status = try db.status();
    return db.transact(status.store_id, request(status, command));
}

const FileImage = struct {
    path: []const u8,
    bytes: []const u8,

    fn lessThan(_: void, left: FileImage, right: FileImage) bool {
        return std.mem.lessThan(u8, left.path, right.path);
    }
};

fn files(dir: std.Io.Dir, allocator: std.mem.Allocator) ![]const FileImage {
    var result: std.ArrayList(FileImage) = .empty;
    var walk = try dir.walk(allocator);
    defer walk.deinit();
    while (try walk.next(io)) |entry| {
        if (entry.kind == .directory) continue;
        try testing.expectEqual(.file, entry.kind);
        try result.append(allocator, .{
            .path = try allocator.dupe(u8, entry.path),
            .bytes = try entry.dir.readFileAlloc(io, entry.basename, allocator, .limited(options.journal.max_log_bytes)),
        });
    }
    std.mem.sort(FileImage, result.items, {}, FileImage.lessThan);
    return result.items;
}

const Fixture = struct {
    db: *Database,
    dir: std.Io.Dir,
    native: bool = false,

    fn check(f: Fixture, name: []const u8, comptime refuse: anytype, row: anytype) !void {
        errdefer std.debug.print("boundary case: {s}\n", .{name});
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const before = try files(f.dir, arena.allocator());
        try testing.expect(before.len >= 3);
        const status = try f.db.status();
        try refuse(f, status, row);
        const after = try files(f.dir, arena.allocator());
        try testing.expectEqual(before.len, after.len);
        for (before, after) |old, new| {
            try testing.expectEqualStrings(old.path, new.path);
            try testing.expectEqualSlices(u8, old.bytes, new.bytes);
        }
        const current = try f.db.status();
        try testing.expectEqual(status, current);
        if (f.native) {
            var handle = try f.db.nativeRead(state.main_branch);
            defer handle.deinit();
            const source: rural.read_view.Source = .{ .disk = &handle.view };
            var buffer: [8192]u8 = undefined;
            const record = (try source.getInto(key, &buffer, null)) orelse return error.MissingSeed;
            try testing.expectEqualStrings(value, record.value);
            return;
        }
        var snapshot = try f.db.snapshot(state.main_branch, current.context);
        defer snapshot.deinit();
        try testing.expectEqual(@as(usize, 1), snapshot.count());
        try testing.expectEqualStrings(value, snapshot.get(key) orelse return error.MissingSeed);
    }
};

fn run(comptime refuse: anytype, rows: anytype, selected: rural.database.Options) !void {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try seedWal(tmp.dir, selected);
    defer db.close();
    const fixture: Fixture = .{ .db = &db, .dir = tmp.dir };
    for (rows) |row| try fixture.check(if (@TypeOf(row) == void) "byte budget" else @tagName(row), refuse, row);
}

fn seedWal(dir: std.Io.Dir, selected: rural.database.Options) !Database {
    var db = try Database.open(a, io, dir, store, selected);
    errdefer db.close();
    const first = try transact(&db, batch(0, &.{.{ .create = .{ .key = key, .value = value } }}));
    _ = try transact(&db, batch(first.receipt.head, &.{.{ .put = .{ .key = key, .value = value } }}));
    _ = try db.publishCheckpoint("seed");
    try dir.writeFile(io, .{ .sub_path = "copy", .data = value });
    return db;
}

test "bounded layers: intent codec refuses excess mutation count, key bytes, and value bytes" {
    try run(refuseCodec, [_]Codec{ .mutations, .key_bytes, .value_bytes }, options);
}

const Codec = enum { mutations, key_bytes, value_bytes };

fn refuseCodec(f: Fixture, status: rural.database.Status, row: Codec) !void {
    const over = switch (row) {
        .mutations => &([_]state.Mutation{.{ .put = .{ .key = key, .value = value } }} ** (options.state.max_mutations + 1)),
        .key_bytes => &[_]state.Mutation{.{ .put = .{ .key = "k" ** (options.state.max_key_bytes + 1), .value = value } }},
        .value_bytes => &[_]state.Mutation{.{ .put = .{ .key = key, .value = "v" ** (options.state.max_value_bytes + 1) } }},
    };
    try testing.expectError(switch (row) {
        .mutations => error.TooManyMutations,
        .key_bytes, .value_bytes => error.TooLarge,
    }, transact(f.db, batch(status.sequence, over)));
}

// Hash preimage size for a one-mutation put, including the request envelope.
// RURALTX4 header, batch envelope, mutation header, key, and value.
const seed_intent_bytes = 120 + 20 + 9 + key.len + value.len;
const seed_request_bytes = 16 + 8 + 32 + 16 + "rural.state.command.v1\x00".len + 1 +
    24 + 1 + 8 + key.len + 8 + value.len;

test "bounded layers: state refuses excess request bytes, records, branch slots, and a staged deletion" {
    try run(refuseState, [_]State{ .records, .branch_slots, .staged_delete }, options);
    var selected = options;
    selected.state.max_request_bytes = seed_request_bytes;
    try run(refuseState, [_]State{.request_bytes}, selected);
}

const State = enum { request_bytes, records, branch_slots, staged_delete };

fn refuseState(f: Fixture, status: rural.database.Status, row: State) !void {
    switch (row) {
        .request_bytes => try testing.expectError(error.RequestTooLarge, transact(f.db, batch(status.sequence, &.{
            .{ .put = .{ .key = key, .value = value ++ "!" } },
        }))),
        .records => try testing.expectError(error.RecordLimit, transact(f.db, batch(status.sequence, &.{
            .{ .create = .{ .key = "extra", .value = value } },
        }))),
        .branch_slots => try testing.expectError(error.BranchLimit, transact(f.db, .{ .fork = .{
            .source_branch_id = state.main_branch,
            .target_branch_id = 2,
            .expected_source_head = status.sequence,
        } })),
        .staged_delete => try testing.expectError(error.RecordLimit, transact(f.db, batch(status.sequence, &.{
            .{ .delete = key },
            .{ .create = .{ .key = "replacement", .value = value } },
            .{ .create = .{ .key = "extra", .value = value } },
        }))),
    }
}

test "bounded layers: retaining one extra sealed receipt epoch refuses rotation" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var db = try seedWal(tmp.dir, options);
    defer db.close();
    for (1..3) |epoch| {
        _ = try transact(&db, .{ .rotate_receipts = .{ .expected_active = epoch, .new_floor = 1 } });
    }
    const fixture: Fixture = .{ .db = &db, .dir = tmp.dir };
    try fixture.check("sealed receipt epochs", refuseSealedEpoch, {});
}

fn refuseSealedEpoch(f: Fixture, status: rural.database.Status, _: void) !void {
    try testing.expectEqual(@as(u64, 3), status.receipt_epoch);
    try testing.expectError(error.InvalidState, transact(f.db, .{ .rotate_receipts = .{
        .expected_active = status.receipt_epoch,
        .new_floor = status.receipt_floor,
    } }));
}

test "bounded layers: commit group refuses excess members, payload bytes, or staged mutations" {
    try run(refuseGroup, [_]Group{ .members, .payload_bytes, .mutations }, options);
}

const Group = enum { members, payload_bytes, mutations };

const group_mutations = [_]state.Mutation{.{ .put = .{ .key = key, .value = value } }} ** options.state.max_mutations;

fn prepareMember(_: ?*anyopaque, _: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) !group.Decision {
    const sequence = engine.lastSequence();
    const command = batch(try engine.branchHead(state.main_branch), group_mutations[0..payload[0]]);
    return .{ .request = .{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = [_]u8{@intCast(sequence + 1)} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    } };
}

fn refuseGroup(f: Fixture, status: rural.database.Status, row: Group) !void {
    const full: group.Member = .{ .payload = &.{options.state.max_mutations}, .context = null, .prepare = prepareMember };
    const single: group.Member = .{ .payload = &.{1}, .context = null, .prepare = prepareMember };
    switch (row) {
        .members => try testing.expectError(error.InvalidGroupSize, f.db.transactGroup(status.store_id, &([_]group.Member{full} ** (group.max_members + 1)))),
        .payload_bytes => {
            const bytes = try a.alloc(u8, group.max_encoded_intents + 1);
            defer a.free(bytes);
            @memset(bytes, 0);
            try testing.expectError(error.GroupPayloadLimit, f.db.transactGroup(status.store_id, &.{
                .{ .payload = bytes, .context = null, .prepare = prepareMember },
            }));
        },
        .mutations => {
            const full_members = [_]group.Member{full} ** (group.max_total_mutations / options.state.max_mutations);
            const members = full_members ++ [_]group.Member{single};
            try testing.expectError(error.GroupMutationLimit, f.db.transactGroup(status.store_id, &members));
        },
    }
}

test "bounded layers: log capture, admission, copy, feed, and history share a byte refusal" {
    try run(refuseCapture, [_]Capture{ .log, .admit, .copy, .snapshot_log, .feed, .branch_history }, options);
}

const Capture = enum { log, admit, copy, snapshot_log, feed, branch_history };

fn refuseCapture(f: Fixture, status: rural.database.Status, row: Capture) !void {
    const bound = (try f.db.admitLogCapture(options.journal.max_log_bytes)) - 1;
    const capture: rural.database.SnapshotLogRequest = .{
        .branch_id = state.main_branch,
        .context = status.context,
        .max_log_bytes = bound,
    };
    const branch: rural.database.ExpectedBranch = .{ .id = state.main_branch, .head = status.sequence };
    switch (row) {
        .log => try testing.expectError(error.LogLimitExceeded, f.db.captureLogBounded(bound)),
        .admit => try testing.expectError(error.LogLimitExceeded, f.db.admitLogCapture(bound)),
        .copy => {
            const out = try f.dir.openFile(io, "copy", .{ .mode = .read_write });
            defer out.close(io);
            try testing.expectError(error.LogLimitExceeded, f.db.copyLogBounded(bound, out, 0));
        },
        .snapshot_log => try testing.expectError(error.LogLimitExceeded, f.db.captureSnapshotLog(capture)),
        .feed => try testing.expectError(error.LogLimitExceeded, f.db.captureFeed(capture)),
        .branch_history => try testing.expectError(error.LogLimitExceeded, f.db.captureBranchHistory(a, .{
            .context = status.context,
            .source = branch,
            .target = branch,
            .max_branches = 1,
            .max_log_bytes = bound,
        })),
    }
}

test "bounded layers: branch inventories and historical replay refuse one extra entry or frame" {
    try run(refuseHistory, [_]History{ .inventory, .branch_history, .frames }, options);
}

const History = enum { inventory, branch_history, frames };

fn refuseHistory(f: Fixture, status: rural.database.Status, row: History) !void {
    const branch: rural.database.ExpectedBranch = .{ .id = state.main_branch, .head = status.sequence };
    switch (row) {
        .inventory => try testing.expectError(error.BranchLimit, f.db.branchInventory(a, status.context, 0)),
        .branch_history => try testing.expectError(error.BranchLimit, f.db.captureBranchHistory(a, .{
            .context = status.context,
            .source = branch,
            .target = branch,
            .max_branches = 0,
            .max_log_bytes = options.journal.max_log_bytes,
        })),
        .frames => {
            var replay = try f.db.captureLog();
            defer replay.deinit();
            try testing.expectEqual(@as(u64, 2), replay.last_sequence);
            try testing.expectError(error.HistoryFrameLimit, rural.engine_history.snapshotAt(a, &replay, branch.id, branch.head, .{
                .state = options.state,
                .max_frames = 1,
            }));
        },
    }
}

test "bounded layers: journal append refuses one extra byte before touching the store" {
    var selected = options;
    const frame_bytes = rural.log_frame.header_size + seed_intent_bytes;
    selected.journal.max_log_bytes = journal.file_header_size + 3 * frame_bytes - 1;
    try run(refuseAppend, [_]Append{.log_bytes}, selected);
}

const Append = enum { log_bytes };

fn refuseAppend(f: Fixture, status: rural.database.Status, _: Append) !void {
    try testing.expectError(error.LogLimitExceeded, transact(f.db, batch(status.sequence, &.{
        .{ .put = .{ .key = key, .value = value } },
    })));
}

test "bounded layers: checkpoint refuses a nonce one byte beyond its publication bound" {
    try run(refuseCheckpoint, [_]Checkpoint{.nonce_bytes}, options);
}

const Checkpoint = enum { nonce_bytes };

fn refuseCheckpoint(f: Fixture, _: rural.database.Status, _: Checkpoint) !void {
    var intended: ?rural.checkpoint.Current = null;
    try testing.expectError(error.InvalidNonce, f.db.publishCheckpointReporting("n" ** (32 + 1), &intended));
    try testing.expectEqual(@as(?rural.checkpoint.Current, null), intended);
}

test "bounded layers: checkpoint encode, decode, and publication refuse one extra image byte" {
    try run(refuseImage, [_]Image{ .encode, .decode, .publish }, options);
}

const Image = enum { encode, decode, publish };

fn refuseImage(f: Fixture, status: rural.database.Status, row: Image) !void {
    const checkpoint = rural.checkpoint;
    const dir = try f.dir.openDir(io, store, .{});
    defer dir.close(io);
    var limits: checkpoint.Limits = .{
        .max_branches = options.state.max_branches,
        .max_receipts = options.state.max_receipts,
        .max_records_per_branch = options.state.max_records_per_branch,
        .max_key_bytes = options.state.max_key_bytes,
        .max_value_bytes = options.state.max_value_bytes,
        .max_suffix_bytes = options.journal.max_log_bytes,
        .max_frame_payload = options.journal.max_payload,
    };
    var loaded = try checkpoint.load(a, io, dir, status.store_id, limits);
    defer loaded.deinit();
    var identity = loaded.manifest.identity;
    identity.generation += 1;
    const image = &loaded.image.owned.image;
    const encoded = try checkpoint.encodeImage(a, image, identity, limits);
    defer a.free(encoded);
    limits.max_image_bytes = encoded.len - 1;
    switch (row) {
        .encode => try testing.expectError(error.ImageLimitExceeded, checkpoint.encodeImage(a, image, identity, limits)),
        .decode => try testing.expectError(error.ImageLimitExceeded, checkpoint.decodeImage(a, encoded, limits)),
        .publish => try testing.expectError(error.ImageLimitExceeded, checkpoint.publish(a, io, dir, encoded, identity, "oversize", limits)),
    }
}

test "bounded layers: native transactions and CURRENT reads refuse above profile limits" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(io, store, .fromMode(0o700));
    var db = try Database.openNative(a, io, tmp.dir, store, .{
        .mode = .create,
        .store_id = .{1} ** 16,
        .incarnation = .{2} ** 16,
        .receipt_cap = 1,
        .max_total_read_bytes = 64 * 1024 * 1024,
        .max_total_write_bytes = 32 * 1024 * 1024,
    });
    defer db.close();
    _ = try transact(&db, batch(0, &.{.{ .create = .{ .key = key, .value = value } }}));
    const fixture: Fixture = .{ .db = &db, .dir = tmp.dir, .native = true };
    for ([_]Native{ .mutations, .key_bytes, .value_bytes, .receipts, .point_reads }) |row| {
        try fixture.check(@tagName(row), refuseNative, row);
    }
}

const Native = enum { mutations, key_bytes, value_bytes, receipts, point_reads };

fn unexpectedRead(_: *anyopaque, _: *const Database.CurrentNativeRead) !void {
    return error.UnexpectedReadCallback;
}

fn refuseNative(f: Fixture, status: rural.database.Status, row: Native) !void {
    switch (row) {
        .mutations => try testing.expectError(error.MutationLimit, transact(f.db, batch(status.sequence, &([_]state.Mutation{.{ .put = .{ .key = key, .value = value } }} ** (8 + 1))))),
        .key_bytes => try testing.expectError(error.KeyTooLarge, transact(f.db, batch(status.sequence, &.{
            .{ .put = .{ .key = "k" ** (247 + 1), .value = value } },
        }))),
        .value_bytes => try testing.expectError(error.ValueTooLarge, transact(f.db, batch(status.sequence, &.{
            .{ .put = .{ .key = key, .value = "v" ** (8192 + 1) } },
        }))),
        .receipts => try testing.expectError(error.ReceiptCapacity, transact(f.db, batch(status.sequence, &.{
            .{ .put = .{ .key = key, .value = value } },
        }))),
        .point_reads => {
            var context: u8 = 0;
            try testing.expectError(error.InvalidLimits, f.db.withNativeBoundedCurrentRead(state.main_branch, 18 + 1, .{
                .context = &context,
                .invoke = unexpectedRead,
            }));
        },
    }
}

test "bounded layers: three-way merge refuses excess inputs, resolutions, and output records" {
    try run(refuseMerge, [_]Merge{ .records, .id_bytes, .value_bytes, .resolutions, .output_records }, options);
}

const Merge = enum { records, id_bytes, value_bytes, resolutions, output_records };

fn refuseMerge(_: Fixture, _: rural.database.Status, row: Merge) !void {
    const merge = rural.branch_merge;
    const limits: merge.Limits = .{ .max_records = 1, .max_id_bytes = 8, .max_value_bytes = 8 };
    const base: merge.Snapshot = .{ .branch_id = 1, .head = 1, .records = &.{} };
    const source: merge.Snapshot = .{ .branch_id = 2, .head = 2, .records = &.{.{ .id = "a", .value = value }} };
    const target: merge.Snapshot = .{ .branch_id = 1, .head = 3, .records = &.{.{ .id = "b", .value = value }} };
    switch (row) {
        .resolutions, .output_records => {
            var plan = try merge.diff(a, limits, base, source, target);
            defer plan.deinit();
            const resolutions: []const merge.Resolution = if (row == .resolutions)
                &.{ .{ .id = "a", .choice = .source }, .{ .id = "b", .choice = .target } }
            else
                &.{};
            try testing.expectError(error.LimitExceeded, merge.resolve(a, limits, &plan, source.head, target.head, resolutions));
            return;
        },
        else => {},
    }
    const records: []const merge.Record = switch (row) {
        .records => &.{ .{ .id = "a", .value = value }, .{ .id = "b", .value = value } },
        .id_bytes => &.{.{ .id = "i" ** (limits.max_id_bytes + 1), .value = value }},
        .value_bytes => &.{.{ .id = key, .value = "v" ** (limits.max_value_bytes + 1) }},
        .resolutions, .output_records => unreachable,
    };
    try testing.expectError(error.LimitExceeded, merge.diff(
        a,
        limits,
        .{ .branch_id = 1, .head = 1, .records = &.{} },
        .{ .branch_id = 2, .head = 2, .records = records },
        .{ .branch_id = 1, .head = 3, .records = &.{} },
    ));
}

test "bounded layers: durable intent encode and decode refuse one extra payload byte" {
    var selected = options;
    selected.journal.max_payload = seed_intent_bytes;
    try run(refuseIntentBytes, [_]IntentBytes{ .encode, .decode }, selected);
}

const IntentBytes = enum { encode, decode };

fn refuseIntentBytes(f: Fixture, status: rural.database.Status, row: IntentBytes) !void {
    switch (row) {
        .encode => try testing.expectError(error.TooLarge, transact(f.db, batch(status.sequence, &.{
            .{ .put = .{ .key = key, .value = value ++ "!" } },
        }))),
        .decode => {
            var replay = try f.db.captureLog();
            defer replay.deinit();
            const frame = (try replay.next()) orelse return error.MissingSeedFrame;
            try testing.expectEqual(seed_intent_bytes, frame.payload.len);
            try testing.expectError(error.TooLarge, rural.intent_codec.decode(a, frame.payload, .{
                .max_encoded_bytes = frame.payload.len - 1,
                .max_mutations = options.state.max_mutations,
                .max_key_bytes = options.state.max_key_bytes,
                .max_value_bytes = options.state.max_value_bytes,
            }));
        },
    }
}

test "bounded layers: commit-group copy-on-write estimate refuses one extra byte" {
    try run(refuseCow, [_]void{{}}, options);
}

fn refuseCow(_: Fixture, _: rural.database.Status, _: void) !void {
    try group.admitCowWork(0, 0, group.max_cow_estimate_bytes);
    try testing.expectError(error.GroupCowBudget, group.admitCowWork(0, 0, group.max_cow_estimate_bytes + 1));
}

test "bounded layers: group rejects one extra encoded intent byte after lowering" {
    var selected = options;
    selected.journal.max_payload = group.max_encoded_intents + 1;
    selected.state.max_value_bytes = group.max_encoded_intents;
    try run(refuseGroupIntent, [_]GroupIntent{.encoded_bytes}, selected);
}

const GroupIntent = enum { encoded_bytes };

fn prepareLargeMember(raw: ?*anyopaque, _: std.mem.Allocator, engine: *const state.Engine, _: []const u8) !group.Decision {
    const mutation: *const [1]state.Mutation = @ptrCast(@alignCast(raw.?));
    const command = batch(try engine.branchHead(state.main_branch), mutation);
    return .{ .request = .{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = [_]u8{99} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    } };
}

fn refuseGroupIntent(f: Fixture, status: rural.database.Status, _: GroupIntent) !void {
    const bytes = try a.alloc(u8, group.max_encoded_intents + 1 - (seed_intent_bytes - value.len));
    defer a.free(bytes);
    @memset(bytes, 'v');
    var mutation: [1]state.Mutation = .{.{ .put = .{ .key = key, .value = bytes } }};
    try testing.expectError(error.GroupIntentLimit, f.db.transactGroup(status.store_id, &.{
        .{ .payload = "", .context = &mutation, .prepare = prepareLargeMember },
    }));
}

test "bounded layers: read-view overlay refuses one extra distinct effect" {
    try run(refuseOverlay, [_]Overlay{.effects}, options);
}

const Overlay = enum { effects };

fn refuseOverlay(f: Fixture, status: rural.database.Status, _: Overlay) !void {
    var snapshot = try f.db.snapshot(state.main_branch, status.context);
    defer snapshot.deinit();
    const View = rural.read_view.Overlay;
    const keys = [_][]const u8{ "a", "b", "c", "d", "e", "f", "g", key };
    try testing.expectEqual(View.capacity, keys.len);
    var overlay = try View.init(.{ .ram = &snapshot });
    for (keys) |id| try overlay.put(id, value, null);
    try testing.expectError(error.MutationLimit, overlay.put("excess", value, null));
    const source = overlay.source();
    try testing.expectEqual(null, try source.getInto("excess", &.{}, null));
    for (keys) |id| {
        const entry = (try source.getInto(id, &.{}, null)) orelse return error.MissingOverlayEffect;
        try testing.expectEqualStrings(value, entry.value);
    }
}
