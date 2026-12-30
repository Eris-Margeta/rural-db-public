//! Durable, out-of-order multipart upload through the embedded transaction API.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const up = @import("large_upload.zig");
const arena = @import("arena.zig");
const media = @import("large_object.zig");
const writer = @import("large_writer.zig");
const e = std.testing;
const io = e.io;
const a = e.allocator;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 512 };
const access: tx.Access = .{ .scope = scope, .client = @splat(5), .authority = config.authority, .epoch = 7, .read = true, .write = true, .maintain = true };
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(6), .unit_id = @splat(7) }, .id = @splat(8), .maximum = 4 << 20 };
const source: up.Source = .{ .identity = @splat(12), .revision = 4 };
const size = media.min_part_size;

fn bind(store: *tx.Store, input: []const u8) up.Upload {
    var hash: t.Digest = undefined;
    std.crypto.hash.Blake3.hash(input, &hash, .{});
    return .{ .store = store, .access = access, .spec = .{ .id = @splat(10), .result_pin = @splat(9), .source = source, .length = input.len, .part_size = size, .raw_blake3 = hash, .class = .media, .resource = seed.resource, .parent = seed.id } };
}

fn put(u: up.Upload, serial: u64, index: u64, payload: []const u8) !void {
    const part = try u.writePart(source, serial, index, arena.blake3Multihash(payload), payload);
    defer part.receipt.?.deinit(a);
    try e.expect(!part.receipt.?.replayed);
}

fn available(s: *tx.Store, expected: u64) !void {
    try e.expectEqual(expected, (try s.balance(access, seed.resource, seed.id)).?.free);
}

test "RLO1 upload reopens sparse coverage, verifies replay and atomically exchanges pins" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "u", config, &.{seed});
    var input: [4 * size + 27]u8 = undefined;
    var random = std.Random.DefaultPrng.init(549);
    random.random().bytes(&input);
    var ranges: [4]up.Interval = undefined;
    var cursor: up.Cursor = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "u", config);
        defer store.close();
        var u = bind(&store, &input);
        (try u.begin(source, 1, 1)).deinit(a);
        try available(&store, seed.maximum - input.len);
        const first = try u.missing(source, null, &ranges, 128, 10);
        try e.expectEqualSlices(up.Interval, &.{.{ .first = 0, .end = 5 }}, first.intervals);
        try e.expect(first.next == null);
        const part = input[size..][0..size];
        const hash = arena.blake3Multihash(part);
        try e.expectError(error.InvalidPart, u.writePart(source, 2, 5, hash, part));
        try e.expectError(error.InvalidLength, u.writePart(source, 2, 4, hash, part));
        try e.expectError(error.AddressMismatch, u.writePart(source, 2, 1, hash, input[0..size]));
        try put(u, 2, 1, part);
        const replay = try u.writePart(source, 2, 1, hash, part);
        defer replay.receipt.?.deinit(a);
        try e.expect(replay.receipt.?.replayed);
        try e.expect((try u.writePart(source, 3, 1, hash, part)).receipt == null);
        try e.expectError(error.SerialGap, u.writePart(source, 4, 1, hash, part));
        try e.expectError(error.PartConflict, u.writePart(source, 3, 1, arena.blake3Multihash(input[0..size]), input[0..size]));
        try put(u, 3, 3, input[3 * size .. 4 * size]);
        const p = try u.missing(source, null, &ranges, 80, 8);
        try e.expectEqualSlices(up.Interval, &.{.{ .first = 0, .end = 1 }}, p.intervals);
        cursor = p.next.?;
        try e.expectError(error.IncompleteUpload, u.finish(source, 4));
        try e.expectEqual(t.PinOp.acquire, (try store.pin(access, u.spec.id)).?.op);
        try e.expect((try store.pin(access, u.spec.result_pin)) == null);
    }
    {
        var store = try tx.open(a, io, tmp.dir, "u", config);
        defer store.close();
        var u = bind(&store, &input);
        var other = u;
        other.access.client[0] ^= 1;
        try e.expectError(error.SourceChanged, other.missing(source, cursor, &ranges, 128, 8));
        other = u;
        other.access.maintain = false;
        try e.expectError(error.AccessDenied, other.finish(source, 4));
        var changed = source;
        changed.revision += 1;
        try e.expectError(error.SourceChanged, u.missing(changed, cursor, &ranges, 128, 8));
        var stale = cursor;
        stale[20] ^= 1;
        try e.expectError(error.InvalidCursor, u.missing(source, stale, &ranges, 128, 8));
        try e.expectError(error.CreditTooSmall, u.missing(source, null, &ranges, 79, 10));
        try put(u, 4, 2, input[2 * size .. 3 * size]);
        const old = try u.missing(source, cursor, &ranges, 128, 8);
        try e.expectEqualSlices(up.Interval, &.{ .{ .first = 2, .end = 3 }, .{ .first = 4, .end = 5 } }, old.intervals);
        try e.expect(old.next == null);
        const updated = try u.missing(source, null, &ranges, 128, 8);
        try e.expectEqualSlices(up.Interval, &.{ .{ .first = 0, .end = 1 }, .{ .first = 4, .end = 5 } }, updated.intervals);
        try put(u, 5, 4, input[4 * size ..]);
        try put(u, 6, 0, input[0..size]);
        const done = try u.finish(source, 7);
        defer done.receipt.deinit(a);
        try e.expect(!done.receipt.replayed);
        try e.expectEqual(7, done.receipt.generation);
        try e.expectError(error.UploadClosed, u.missing(source, cursor, &ranges, 128, 8));
        try available(&store, seed.maximum);
        try e.expectEqual(t.PinOp.release, (try store.pin(access, u.spec.id)).?.op);
        const live = (try store.pin(access, u.spec.result_pin)).?;
        try e.expectEqual(t.RootKind.rlo1, live.kind);
        try e.expectEqual(done.root, live.root);
        // Independent streaming writer must choose the same canonical root.
        var w = try writer.Writer.init(a, &store.directory.data, .{ .part_size = size });
        defer w.deinit();
        try w.write(&input);
        try e.expectEqual(done.root, (try w.finish()).root);
    }
    var store = try tx.open(a, io, tmp.dir, "u", config);
    defer store.close();
    const u = bind(&store, &input);
    const replay = try u.finish(source, 7);
    defer replay.receipt.deinit(a);
    try e.expect(replay.receipt.replayed);
    try e.expectEqual(replay.root, (try store.pin(access, u.spec.result_pin)).?.root);
    try available(&store, seed.maximum);
}

test "RLO1 upload digest failure cancels once and a different upload retains shared bytes" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "u", config, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "u", config);
    defer store.close();
    const input = "ordered model weights";
    var bad = bind(&store, input);
    bad.spec.raw_blake3[0] ^= 1;
    var good = bind(&store, input);
    good.spec.id = @splat(13);
    good.spec.result_pin = @splat(14);
    good.spec.class = .model;
    (try bad.begin(source, 1, 1)).deinit(a);
    (try good.begin(source, 2, 2)).deinit(a);
    try put(bad, 3, 0, input);
    try put(good, 4, 0, input);
    try e.expectError(error.ContentMismatch, bad.finish(source, 5));
    try available(&store, seed.maximum - 2 * input.len);
    (try bad.cancel(source, 5)).deinit(a);
    const replay = try bad.cancel(source, 5);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectError(error.UploadClosed, bad.finish(source, 6));
    try available(&store, seed.maximum - input.len);
    const done = try good.finish(source, 6);
    defer done.receipt.deinit(a);
    try available(&store, seed.maximum);
    try e.expectEqual(done.root, (try store.pin(access, good.spec.result_pin)).?.root);
}

test "RLO1 upload zero bytes and a partial second page use canonical roots" {
    for ([_]usize{ 0, size * media.fanout + 11 }) |length| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        try tx.create(a, io, tmp.dir, "u", config, &.{seed});
        var store = try tx.open(a, io, tmp.dir, "u", config);
        defer store.close();
        const input = try a.alloc(u8, length);
        defer a.free(input);
        var random = std.Random.DefaultPrng.init(91);
        random.random().bytes(input);
        const u = bind(&store, input);
        (try u.begin(source, 1, 1)).deinit(a);
        for (0..u.spec.count()) |i| {
            const start = i * size;
            try put(u, i + 2, i, input[start..@min(start + size, input.len)]);
        }
        var storage: [2]up.Interval = undefined;
        var rest: ?up.Cursor = null;
        while (true) {
            const p = try u.missing(source, rest, &storage, 96, 7);
            try e.expectEqual(0, p.intervals.len);
            rest = p.next orelse break;
        }
        const done = try u.finish(source, u.spec.count() + 2);
        defer done.receipt.deinit(a);
        var w = try writer.Writer.init(a, &store.directory.data, .{ .part_size = size });
        defer w.deinit();
        try w.write(input);
        try e.expectEqual(done.root, (try w.finish()).root);
        try available(&store, seed.maximum);
    }
}

test "RLO1 upload lost publication resolves without releasing the staging reservation twice" {
    const slots = @import("transaction_slots.zig");
    const Fault = struct {
        fn inject(_: *anyopaque, step: slots.Step) !void {
            if (step == .directory_sync) return error.Injected;
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const input = "verified segment";
    try tx.create(a, io, tmp.dir, "u", config, &.{seed});
    {
        var store = try tx.open(a, io, tmp.dir, "u", config);
        defer store.close();
        const u = bind(&store, input);
        (try u.begin(source, 1, 1)).deinit(a);
        try put(u, 2, 0, input);
        var fault: u8 = 0;
        store.hook = .{ .context = &fault, .visit = Fault.inject };
        try e.expectError(error.OutcomeUnknown, u.finish(source, 3));
        try e.expectError(error.OutcomeUnknown, u.cancel(source, 3));
    }
    var store = try tx.open(a, io, tmp.dir, "u", config);
    defer store.close();
    const u = bind(&store, input);
    const recovered = try u.finish(source, 3);
    defer recovered.receipt.deinit(a);
    try e.expect(recovered.receipt.replayed);
    try e.expectEqual(t.PinOp.release, (try store.pin(access, u.spec.id)).?.op);
    try e.expectEqual(recovered.root, (try store.pin(access, u.spec.result_pin)).?.root);
    try available(&store, seed.maximum);
    try e.expectError(error.OperationConflict, u.cancel(source, 3));
    try e.expectError(error.CompareFailed, u.cancel(source, 4));
    try e.expectEqual(3, store.head.generation);
}

test "RLO1 upload damaged coverage never advertises a complete transfer" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const input = "staged part";
    try tx.create(a, io, tmp.dir, "u", config, &.{seed});
    {
        var store = try tx.open(a, io, tmp.dir, "u", config);
        defer store.close();
        const u = bind(&store, input);
        (try u.begin(source, 1, 1)).deinit(a);
        try put(u, 2, 0, input);
        const name = arena.hexName(arena.blake3Multihash(input));
        try store.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
        var buf: [1]up.Interval = undefined;
        try e.expectError(error.Corrupt, u.missing(source, null, &buf, 80, 1));
        try e.expectError(error.OutcomeUnknown, u.finish(source, 3));
    }
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, "u", config));
}

test "RLO1 upload staging hold and pin require a complete terminal transition" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const other_seed: tx.Seed = .{ .resource = .{ .account_id = seed.resource.account_id, .unit_id = @splat(22) }, .id = seed.id, .maximum = seed.maximum };
    try tx.create(a, io, tmp.dir, "u", config, &.{ seed, other_seed });
    const payload = "one complete part";
    var other = access;
    other.client = @splat(42);
    {
        var store = try tx.open(a, io, tmp.dir, "u", config);
        defer store.close();
        const u = bind(&store, payload);
        (try u.begin(source, 1, 1)).deinit(a);
        const pin = (try store.pin(access, u.spec.id)).?;
        var release = pin;
        release.op = .release;
        var raw: t.Commit = .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = 2, .reply = pin.root, .pins = &.{release} };
        try expectCommitDenied(&store, access, raw);

        var allocation: t.grants.Allocation = .{
            .scope = scope,
            .resource = seed.resource,
            .reservation_id = u.spec.id,
            .parent_reservation_id = seed.id,
            .previous_generation = 1,
            .operation = .return_unused,
            .quantity = payload.len,
        };
        raw.pins = &.{};
        raw.allocations = &.{allocation};
        try expectCommitDenied(&store, access, raw);
        raw.client = other.client;
        raw.serial = 1;
        try expectCommitDenied(&store, other, raw);
        try e.expectError(error.Pending, store.retire(access, .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 }));
        try e.expectEqual(t.PinOp.acquire, (try store.pin(access, u.spec.id)).?.op);
        try available(&store, seed.maximum - payload.len);

        // The same reservation ID belongs to an independent row in another unit.
        allocation.resource = other_seed.resource;
        allocation.operation = .reserve;
        raw.allocations = &.{allocation};
        (try store.commit(other, raw)).deinit(a);
        allocation.operation = .return_unused;
        raw.allocations = &.{allocation};
        raw.serial = 2;
        (try store.commit(other, raw)).deinit(a);
    }
    var store = try tx.open(a, io, tmp.dir, "u", config);
    defer store.close();
    const u = bind(&store, payload);
    try available(&store, seed.maximum - payload.len);
    try put(u, 2, 0, payload);
    const finished = try u.finish(source, 3);
    defer finished.receipt.deinit(a);
    try available(&store, seed.maximum);
    var result_pin = (try store.pin(access, u.spec.result_pin)).?;
    result_pin.op = .release;
    (try store.commit(access, .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = 4, .reply = finished.root, .pins = &.{result_pin} })).deinit(a);
    try e.expectEqual(t.PinOp.release, (try store.pin(access, u.spec.result_pin)).?.op);
    _ = try store.retire(access, .{ .scope = scope, .client = access.client, .through = 4, .expected_floor = 0 });
}

fn expectCommitDenied(store: *tx.Store, caller: tx.Access, request: t.Commit) !void {
    const result = store.commit(caller, request);
    defer if (result) |ok| ok.deinit(a) else |_| {};
    try e.expectError(error.AccessDenied, result);
}

const StageMeter = struct {
    count: usize = 0,
    allow_staging: bool = true,

    fn request(_: *anyopaque, _: t.Id, _: t.Request) bool {
        return true;
    }

    fn inspect(_: *anyopaque, _: t.Id) bool {
        return true;
    }

    fn stage(ptr: *anyopaque, _: t.Id, _: usize) bool {
        const self: *StageMeter = @ptrCast(@alignCast(ptr));
        self.count += 1;
        return self.allow_staging;
    }
};

test "RLO1 upload exact Begin and part retries after finish do not stage again" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "u", config, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "u", config);
    defer store.close();
    const input = "single part replay";
    const address = arena.blake3Multihash(input);
    var u = bind(&store, input);
    var meter: StageMeter = .{};
    u.access.policy = .{ .context = &meter, .allow = StageMeter.request, .allow_stage = StageMeter.stage, .allow_inspect = StageMeter.inspect };
    const begin = try u.begin(source, 1, 1);
    defer begin.deinit(a);
    const part = (try u.writePart(source, 2, 0, address, input)).receipt.?;
    defer part.deinit(a);
    try e.expectEqual(2, meter.count);
    (try u.finish(source, 3)).receipt.deinit(a);
    const staged = meter.count;
    meter.allow_staging = false;

    const begin_replay = try u.begin(source, 1, 1);
    defer begin_replay.deinit(a);
    try e.expect(begin_replay.replayed);
    try e.expectEqualSlices(u8, begin.bytes, begin_replay.bytes);
    const part_replay = (try u.writePart(source, 2, 0, address, input)).receipt.?;
    defer part_replay.deinit(a);
    try e.expect(part_replay.replayed);
    try e.expectEqualSlices(u8, part.bytes, part_replay.bytes);
    try e.expectError(error.UploadClosed, u.writePart(source, 4, 0, address, input));
    var wrong = u;
    wrong.spec.source.revision += 1;
    try e.expectError(error.SourceChanged, wrong.writePart(wrong.spec.source, 2, 0, address, input));
    try e.expectEqual(staged, meter.count);
}

fn expectUploadReplayFull(result: anyerror!tx.Result) !void {
    defer if (result) |ok| ok.deinit(a) else |_| {};
    try e.expectError(error.ReplayFull, result);
}

fn uploadPosition(store: *tx.Store, generation: u64, replies: u64) !void {
    const current = try store.describe(access, .{ .scope = scope });
    try e.expectEqual(generation, current.generation);
    try e.expectEqual(replies, current.live_replies);
}

fn ordinaryUploadCompetitor(caller: tx.Access, serial: u64, address: t.Hash) t.Commit {
    return .{ .scope = caller.scope, .epoch = caller.epoch, .client = caller.client, .serial = serial, .reply = address };
}

test "RLO1 upload Begin reserves every part reply at the exact boundary before staging" {
    const Scenario = struct {
        max_replies: u64,
        length: usize,
        admitted: bool,
    };
    const scenarios = [_]Scenario{
        .{ .max_replies = 4, .length = 1, .admitted = false },
        .{ .max_replies = 5, .length = 1, .admitted = true },
        .{ .max_replies = 5, .length = size + 1, .admitted = false },
    };
    const input: [size + 1]u8 = @splat(1);
    for (scenarios) |scenario| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        var cfg = config;
        cfg.max_replies = scenario.max_replies;
        try tx.create(a, io, tmp.dir, "u", cfg, &.{seed});
        var store = try tx.open(a, io, tmp.dir, "u", cfg);
        defer store.close();
        var upload = bind(&store, input[0..scenario.length]);
        var meter: StageMeter = .{ .allow_staging = scenario.admitted };
        upload.access.policy = .{
            .context = &meter,
            .allow = StageMeter.request,
            .allow_stage = StageMeter.stage,
            .allow_inspect = StageMeter.inspect,
        };
        // One reply for Begin, one per unwritten part, and three reserved
        // grant records (the seed envelope and the staging reservation).
        if (scenario.admitted) {
            const begin = try upload.begin(source, 1, 1);
            defer begin.deinit(a);
            try e.expect(!begin.replayed);
            try e.expectEqual(1, meter.count);
            try uploadPosition(&store, 1, 1);
            try available(&store, seed.maximum - scenario.length);
        } else {
            try expectUploadReplayFull(upload.begin(source, 1, 1));
            try e.expectEqual(0, meter.count);
            try uploadPosition(&store, 0, 0);
            try available(&store, seed.maximum);
            try e.expect((try store.pin(access, upload.spec.id)) == null);
            try store.checkUnusedSerial(access, 1);
        }
    }
}

test "RLO1 upload exact part reply capacity survives lost Begin and part replies and still finishes" {
    const Fault = struct {
        fn inject(_: *anyopaque, step: @import("transaction_slots.zig").Step) !void {
            if (step == .directory_sync) return error.Injected;
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = config;
    cfg.max_replies = 6;
    try tx.create(a, io, tmp.dir, "u", cfg, &.{seed});
    var input: [size + 1]u8 = @splat(2);
    input[size] = 3;
    const first = input[0..size];
    const last = input[size..];
    const first_address = arena.blake3Multihash(first);
    const last_address = arena.blake3Multihash(last);
    var outsider = access;
    outsider.client = @splat(42);
    var fault_context: u8 = 0;
    const hook = @import("transaction_slots.zig").Hook{ .context = &fault_context, .visit = Fault.inject };

    {
        var store = try tx.open(a, io, tmp.dir, "u", cfg);
        defer store.close();
        const upload = bind(&store, &input);
        store.hook = hook;
        try e.expectError(error.OutcomeUnknown, upload.begin(source, 1, 1));
        try e.expectError(error.OutcomeUnknown, upload.begin(source, 1, 1));
    }
    {
        var store = try tx.open(a, io, tmp.dir, "u", cfg);
        defer store.close();
        var upload = bind(&store, &input);
        var meter: StageMeter = .{ .allow_staging = false };
        upload.access.policy = .{
            .context = &meter,
            .allow = StageMeter.request,
            .allow_stage = StageMeter.stage,
            .allow_inspect = StageMeter.inspect,
        };
        const staging = (try store.pin(access, upload.spec.id)).?;
        const competing = ordinaryUploadCompetitor(outsider, 1, staging.root);
        try expectUploadReplayFull(store.commit(outsider, competing));
        try store.checkUnusedSerial(outsider, 1);
        // A denied writer cannot fill the arena with orphan outcomes while
        // an admitted upload needs the remaining physical storage.
        const canonical = try tx.wire.encode(a, .{ .commit = competing });
        defer a.free(canonical);
        const would_reply = try @import("transaction_outcome.zig").encode(a, competing, tx.wire.digest(canonical), store.head.generation + 1);
        defer a.free(would_reply);
        try e.expectError(error.NotFound, store.directory.data.verifyLooseBlob(arena.blake3Multihash(would_reply)));

        const begin = try upload.begin(source, 1, 1);
        defer begin.deinit(a);
        const duplicate = try upload.begin(source, 1, 1);
        defer duplicate.deinit(a);
        try e.expect(begin.replayed and duplicate.replayed);
        try e.expectEqual(1, begin.generation);
        try e.expectEqualSlices(u8, begin.bytes, duplicate.bytes);
        try e.expectEqual(0, meter.count);
        try available(&store, seed.maximum - input.len);
        try uploadPosition(&store, 1, 1);

        meter.allow_staging = true;
        const placed = (try upload.writePart(source, 2, 0, first_address, first)).receipt.?;
        defer placed.deinit(a);
        meter.allow_staging = false;
        const replay = (try upload.writePart(source, 2, 0, first_address, first)).receipt.?;
        defer replay.deinit(a);
        try e.expect(!placed.replayed and replay.replayed);
        try e.expectEqualSlices(u8, placed.bytes, replay.bytes);
        try e.expectEqual(1, meter.count);
        try expectUploadReplayFull(store.commit(outsider, competing));
        try uploadPosition(&store, 2, 2);

        meter.allow_staging = true;
        store.hook = hook;
        try e.expectError(error.OutcomeUnknown, upload.writePart(source, 3, 1, last_address, last));
    }
    {
        var store = try tx.open(a, io, tmp.dir, "u", cfg);
        defer store.close();
        const upload = bind(&store, &input);
        const staging = (try store.pin(access, upload.spec.id)).?;
        const competing = ordinaryUploadCompetitor(outsider, 1, staging.root);
        try expectUploadReplayFull(store.commit(outsider, competing));
        const reissued = (try upload.writePart(source, 3, 1, last_address, last)).receipt.?;
        defer reissued.deinit(a);
        try e.expect(reissued.replayed);
        try e.expectEqual(3, reissued.generation);
        try uploadPosition(&store, 3, 3);

        const completed = try upload.finish(source, 4);
        defer completed.receipt.deinit(a);
        const again = try upload.finish(source, 4);
        defer again.receipt.deinit(a);
        try e.expect(!completed.receipt.replayed and again.receipt.replayed);
        try e.expectEqual(completed.root, again.root);
        try e.expectEqualSlices(u8, completed.receipt.bytes, again.receipt.bytes);
        try e.expectEqual(completed.root, (try store.pin(access, upload.spec.result_pin)).?.root);
        try available(&store, seed.maximum);
        try uploadPosition(&store, 4, 4);
        // The last outcome belongs to the result pin, even after Finish.
        try expectUploadReplayFull(store.commit(outsider, competing));
        var release = (try store.pin(access, upload.spec.result_pin)).?;
        release.op = .release;
        var close = ordinaryUploadCompetitor(access, 5, completed.root);
        close.pins = (&release)[0..1];
        (try store.commit(access, close)).deinit(a);
        try uploadPosition(&store, 5, 5);
    }
}

test "RLO1 upload Cancel releases unused part reply capacity for a fresh reservation" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = config;
    cfg.max_replies = 6;
    try tx.create(a, io, tmp.dir, "u", cfg, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "u", cfg);
    defer store.close();
    const input: [size + 1]u8 = @splat(9);
    const upload = bind(&store, &input);
    (try upload.begin(source, 1, 1)).deinit(a);
    const staging = (try store.pin(access, upload.spec.id)).?;
    var outsider = access;
    outsider.client = @splat(42);
    var request = ordinaryUploadCompetitor(outsider, 1, staging.root);
    var grant: t.grants.Allocation = .{
        .scope = scope,
        .resource = seed.resource,
        .parent_reservation_id = seed.id,
        .reservation_id = @splat(43),
        .previous_generation = (try store.balance(access, seed.resource, seed.id)).?.generation,
        .operation = .reserve,
        .quantity = 10,
    };
    request.allocations = &.{grant};
    try expectUploadReplayFull(store.commit(outsider, request));

    const canceled = try upload.cancel(source, 2);
    defer canceled.deinit(a);
    const replay = try upload.cancel(source, 2);
    defer replay.deinit(a);
    try e.expect(!canceled.replayed and replay.replayed);
    try e.expectEqualSlices(u8, canceled.bytes, replay.bytes);
    try e.expectEqual(t.PinOp.release, (try store.pin(access, upload.spec.id)).?.op);
    try e.expect((try store.pin(access, upload.spec.result_pin)) == null);
    try available(&store, seed.maximum);
    try uploadPosition(&store, 2, 2);

    grant.previous_generation = (try store.balance(access, seed.resource, seed.id)).?.generation;
    request.allocations = &.{grant};
    const reserved = try store.commit(outsider, request);
    defer reserved.deinit(a);
    try e.expect(!reserved.replayed);
    try available(&store, seed.maximum - grant.quantity);
    try uploadPosition(&store, 3, 3);
}

// BEGIN VECTORS
const window_cases =
    \\begin 1 3 2 0
    \\part 2 3 1 0
    \\reopen 2 3 1 0
    \\retry 2 3 1 0
    \\cancel 3 1 0 0
    \\bound 3 3 0 0
    \\finish 4 1 0 1
    \\release 5 1 0 0
;
// END VECTORS

fn checkWindow(store: *tx.Store, name: []const u8) !void {
    var buf: [128]u8 = undefined;
    const actual = try std.fmt.bufPrint(&buf, "{s} {d} {d} {d} {d}", .{ name, store.head.live_replies, store.finish_debt, store.part_debt, store.pin_debt });
    var rows = std.mem.tokenizeScalar(u8, window_cases, '\n');
    while (rows.next()) |row| {
        if (std.mem.startsWith(u8, row, name)) return e.expectEqualStrings(row, actual);
    }
    return error.UnknownPrediction;
}

test "RLO1 upload Bend2 predicts reply credit across both terminal decisions" {
    const input: [size + 1]u8 = @splat(18);
    var cfg = config;
    cfg.max_replies = 6;
    for ([_]bool{ false, true }) |publish| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        try tx.create(a, io, tmp.dir, "u", cfg, &.{seed});
        {
            var store = try tx.open(a, io, tmp.dir, "u", cfg);
            defer store.close();
            const upload = bind(&store, &input);
            (try upload.begin(source, 1, 1)).deinit(a);
            try checkWindow(&store, "begin");
            try put(upload, 2, 1, input[size..]);
            try checkWindow(&store, "part");
        }
        var store = try tx.open(a, io, tmp.dir, "u", cfg);
        defer store.close();
        const upload = bind(&store, &input);
        try checkWindow(&store, "reopen");
        const tail = input[size..];
        const again = (try upload.writePart(source, 2, 1, arena.blake3Multihash(tail), tail)).receipt.?;
        defer again.deinit(a);
        try e.expect(again.replayed);
        try checkWindow(&store, "retry");
        if (!publish) {
            (try upload.cancel(source, 3)).deinit(a);
            try checkWindow(&store, "cancel");
            continue;
        }
        try put(upload, 3, 0, input[0..size]);
        try checkWindow(&store, "bound");
        const done = try upload.finish(source, 4);
        defer done.receipt.deinit(a);
        try checkWindow(&store, "finish");
        var pin = (try store.pin(access, upload.spec.result_pin)).?;
        pin.op = .release;
        var q = ordinaryUploadCompetitor(access, 5, done.root);
        q.pins = (&pin)[0..1];
        (try store.commit(access, q)).deinit(a);
        try checkWindow(&store, "release");
    }
}

test "RU-10 collection staged part invalidates an offline offer and remains a replay dependency" {
    const gc = @import("collection.zig");
    const Fixture = @import("collection_survivors.zig").Fixture;
    const Host = struct {
        fn allow(ctx: *anyopaque, request: gc.Request, _: *const gc.Proof) bool {
            const expected: *const gc.Request = @ptrCast(@alignCast(ctx));
            return std.meta.eql(request, expected.*);
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = config;
    cfg.collection_enabled = true;
    try tx.create(a, io, tmp.dir, "upload", cfg, &.{seed});
    const input = [_]u8{0x3c} ** (size + 17);
    const part = input[size..];
    const hash = arena.blake3Multihash(part);
    var fixture = try Fixture.init(hash, part.len, scope);
    const proof = try fixture.proof();
    var request: gc.Request = .{ .slot = undefined, .candidate = .{ .address = hash, .length = part.len }, .copy_revision = 1, .external_pins = @splat(21), .tombstone_floor = 0, .leaving = fixture.leaving };
    const policy: gc.Policy = .{ .context = &request, .allow = Host.allow };
    {
        var store = try tx.open(a, io, tmp.dir, "upload", cfg);
        defer store.close();
        try e.expectEqual(hash, try store.stage(access, part));
        request.slot = store.directory.slot;
    }
    const offer = try gc.offer(a, io, tmp.dir, "upload", cfg, request, &proof, policy, .{});
    {
        var store = try tx.open(a, io, tmp.dir, "upload", cfg);
        defer store.close();
        const u = bind(&store, &input);
        (try u.begin(source, 1, 1)).deinit(a);
        try put(u, 2, 1, part);
        request.slot = store.directory.slot;
    }
    try e.expectError(error.StalePlan, gc.apply(a, io, tmp.dir, "upload", cfg, request, offer, &proof, policy, .{}));
    try e.expectError(error.Referenced, gc.offer(a, io, tmp.dir, "upload", cfg, request, &proof, policy, .{}));
    var store = try tx.open(a, io, tmp.dir, "upload", cfg);
    defer store.close();
    const u = bind(&store, &input);
    var gaps: [2]up.Interval = undefined;
    const missing = try u.missing(source, null, &gaps, 128, 10);
    try e.expectEqualSlices(up.Interval, &.{.{ .first = 0, .end = 1 }}, missing.intervals);
    try available(&store, seed.maximum - input.len);
}

test "transaction space counts sparse upload parts and carries a reader pin across reopen" {
    const Guard = struct {
        last: tx.space.Proposal = undefined,
        deny: bool = false,
        fn check(ptr: *anyopaque, p: tx.space.Proposal) bool {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.last = p;
            return !self.deny;
        }
    };
    var guard: Guard = .{};
    var cfg = config;
    cfg.space = .{ .context = &guard, .admit = Guard.check };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "guarded";
    var input: [size + 31]u8 = undefined;
    var random = std.Random.DefaultPrng.init(156);
    random.random().bytes(&input);
    try tx.create(a, io, tmp.dir, leaf, cfg, &.{seed});
    {
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        const u = bind(&store, &input);
        guard.deny = true;
        try e.expectError(error.NoSpaceLeft, u.begin(source, 1, 1));
        try e.expectEqual(2, guard.last.after.unbound_parts);
        try e.expectEqual(0, store.part_debt);
        try available(&store, seed.maximum);
        guard.deny = false;
        (try u.begin(source, 1, 1)).deinit(a);
        try e.expectEqual(2, store.part_debt);
        try put(u, 2, 1, input[size..]);
        try e.expectEqual(2, guard.last.before.unbound_parts);
        try e.expectEqual(1, guard.last.after.unbound_parts);
        try e.expectEqual(0, guard.last.after.reader_pins);
    }
    {
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        try e.expectEqual(1, guard.last.after.unbound_parts);
        const u = bind(&store, &input);
        const first = input[0..size];
        const hash = arena.blake3Multihash(first);
        guard.deny = true;
        try e.expectError(error.NoSpaceLeft, u.writePart(source, 3, 0, hash, first));
        try e.expect(guard.last.writes.allocation_bytes > size);
        try e.expectError(error.NotFound, store.directory.data.verifyLooseBlob(hash));
        try e.expectEqual(1, store.part_debt);
        guard.deny = false;
        try put(u, 3, 0, first);
        try e.expectEqual(0, guard.last.after.unbound_parts);
        const finished = try u.finish(source, 4);
        defer finished.receipt.deinit(a);
        try e.expectEqual(.commit, guard.last.kind);
        try e.expectEqual(1, guard.last.after.reader_pins);
        try e.expectEqual(1, guard.last.after.grants);
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = 4 });
        try e.expectEqual(1, guard.last.after.reader_pins);
    }
    var store = try tx.open(a, io, tmp.dir, leaf, cfg);
    defer store.close();
    try e.expectEqual(.reopen, guard.last.kind);
    try e.expectEqual(1, guard.last.after.reader_pins);
    try e.expectEqual(0, guard.last.after.unbound_parts);
    const u = bind(&store, &input);
    const actual = try store.verifyPinnedObject(access, u.spec.result_pin);
    try e.expectEqual(u.spec.raw_blake3, actual.raw_blake3);
    try available(&store, seed.maximum);
}
