const std = @import("std");
const arena = @import("arena.zig");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const rlo = @import("large_object.zig");
const scrub = @import("scrub.zig");
const e = std.testing;
const io = e.io;
const a = e.allocator;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .client = @splat(5), .read = true, .write = true, .maintain = true };
const other: tx.Access = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .client = @splat(12), .read = true, .maintain = true };
const name = "scrub";
const key = "media/active";
const part_size = rlo.min_part_size;
const tail = "last bytes";
const two_children = rlo.header_bytes + 2 * @sizeOf(t.Hash);

const Staged = struct {
    root: t.Hash,
    first: t.Hash,
    length: u64,

    fn target(self: Staged, generation: u64, pin_id: u8, copy_revision: u64) scrub.Target {
        return .{ .key = key, .generation = generation, .pin_id = @splat(pin_id), .root = self.root, .length = self.length, .copy_revision = copy_revision };
    }
};

fn manifest(store: *tx.Store, level: u8, length: u64, children: []const t.Hash, position: rlo.Position) !t.Hash {
    var scratch: [rlo.max_page_bytes]u8 = undefined;
    const raw = try rlo.encode(&scratch, .{ .level = level, .part_size = part_size, .length = length }, children, position);
    return store.stage(access, raw);
}

fn stage(store: *tx.Store, fill: u8, deep: bool) !Staged {
    var data: [part_size]u8 = @splat(fill);
    const first = try store.stage(access, &data);
    const last = try store.stage(access, tail);
    if (!deep) return .{
        .root = try manifest(store, 0, part_size + tail.len, &.{ first, last }, .root),
        .first = first,
        .length = part_size + tail.len,
    };
    const boundary = part_size * rlo.fanout;
    const children = [_]t.Hash{first} ** rlo.fanout;
    const left = try manifest(store, 0, boundary, &children, .nonroot);
    const right = try manifest(store, 0, tail.len, &.{last}, .nonroot);
    return .{
        .root = try manifest(store, 1, boundary + tail.len, &.{ left, right }, .root),
        .first = first,
        .length = boundary + tail.len,
    };
}

fn publish(store: *tx.Store, target: scrub.Target, serial: u64, previous: ?scrub.Target, kind: t.RootKind) !void {
    const q: t.Commit = .{
        .scope = scope,
        .epoch = access.epoch,
        .client = access.client,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = if (previous) |old| old.generation else 0, .address = if (previous) |old| old.root else null }},
        .writes = &.{.{ .key = key, .address = target.root }},
        .pins = &.{.{ .id = target.pin_id, .kind = kind, .root = target.root, .owner = access.client, .op = .acquire }},
        .reply = target.root,
    };
    const receipt = try store.commit(access, q);
    defer receipt.deinit(a);
    try e.expectEqual(target.generation, receipt.generation);
}

fn expectPaused(store: *tx.Store, target: scrub.Target, cursor: *?scrub.Cursor, budget: *scrub.Budget, offset: u64) !void {
    try e.expectEqualDeep(scrub.Outcome.paused, try scrub.step(store, access, target, cursor, budget));
    try e.expectEqual(offset, cursor.*.?.offset);
}

test "custody scrub resumes a hierarchical closure across reopen and charges each repeated path" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, name, config, &.{});
    var target: scrub.Target = undefined;
    var raw: [scrub.Cursor.size]u8 = undefined;
    const depth_cost = two_children + rlo.max_page_bytes;
    {
        var store = try tx.open(a, io, tmp.dir, name, config);
        defer store.close();
        target = (try stage(&store, 'a', true)).target(1, 21, 1);
        try publish(&store, target, 1, null, .rlo1);
        var cursor: ?scrub.Cursor = null;
        var budget: scrub.Budget = .{ .operations = 3, .bytes = depth_cost + part_size };
        try expectPaused(&store, target, &cursor, &budget, part_size);
        try e.expectEqualDeep(scrub.Budget{ .operations = 0, .bytes = 0 }, budget);
        raw = try cursor.?.encode();
        try e.expectEqualSlices(u8, "RSC1\x02\x00\x00\x00", raw[0..8]);
        try e.expectEqual(@as(u64, part_size), std.mem.readInt(u64, raw[186..194], .little));
        try e.expectError(error.InvalidCursor, scrub.Cursor.restoreTrusted(raw[0 .. raw.len - 1]));
        var wrong_class = raw;
        wrong_class[4] = 1;
        try e.expectError(error.InvalidCursor, scrub.Cursor.restoreTrusted(&wrong_class));
        var damaged = raw;
        damaged[186] ^= 1;
        try e.expectError(error.InvalidCursor, scrub.Cursor.restoreTrusted(&damaged));
    }
    var store = try tx.open(a, io, tmp.dir, name, config);
    defer store.close();
    var cursor: ?scrub.Cursor = try scrub.Cursor.restoreTrusted(&raw);

    var limited: scrub.Budget = .{ .operations = 3, .bytes = depth_cost };
    try expectPaused(&store, target, &cursor, &limited, part_size);
    try e.expectEqualDeep(scrub.Budget{ .operations = 0, .bytes = 0 }, limited);
    var misaligned = cursor.?;
    misaligned.offset += 1;
    var invalid: ?scrub.Cursor = try scrub.Cursor.restoreTrusted(&try misaligned.encode());
    var ample: scrub.Budget = .{ .operations = 140, .bytes = 1 << 20 };
    try e.expectError(error.InvalidCursor, scrub.step(&store, access, target, &invalid, &ample));
    try e.expectEqual(0, invalid.?.offset);

    const before = ample;
    try e.expectEqualDeep(scrub.Outcome.verified, try scrub.step(&store, access, target, &cursor, &ample));
    try e.expectEqual(target.length, cursor.?.offset);
    try e.expectEqual(rlo.fanout - 1 + 4, before.operations - ample.operations);
    const remaining = target.length - part_size;
    try e.expectEqual(depth_cost + rlo.header_bytes + @sizeOf(t.Hash) + remaining, before.bytes - ample.bytes);
    // Completing a pass cannot be used to mint another verified result from
    // a saved EOF offset. The next pass returns to the first byte.
    var zero: scrub.Budget = .{ .operations = 0, .bytes = 0 };
    try expectPaused(&store, target, &cursor, &zero, 0);
}

test "custody scrub rejects a stale binding and restarts a changed generation or copy" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, name, config, &.{});
    var store = try tx.open(a, io, tmp.dir, name, config);
    defer store.close();
    const old = (try stage(&store, 'a', false)).target(1, 21, 1);
    const new = (try stage(&store, 'b', false)).target(2, 22, 1);
    try publish(&store, old, 1, null, .rlo1);
    var cursor: ?scrub.Cursor = null;
    var first: scrub.Budget = .{ .operations = 2, .bytes = two_children + part_size };
    try expectPaused(&store, old, &cursor, &first, part_size);
    const checkpoint = try cursor.?.encode();
    try publish(&store, new, 2, old, .rlo1);
    var ample: scrub.Budget = .{ .operations = 4, .bytes = 1 << 20 };
    try e.expectEqualDeep(scrub.Outcome{ .unavailable = error.BindingChanged }, try scrub.step(&store, access, old, &cursor, &ample));
    try e.expectEqual(0, cursor.?.offset);

    // An allowance that fits the final part and its root cannot complete
    // a different generation whose first part has never been observed.
    cursor = try scrub.Cursor.restoreTrusted(&checkpoint);
    var last: scrub.Budget = .{ .operations = 2, .bytes = two_children + tail.len };
    try expectPaused(&store, new, &cursor, &last, 0);
    first = .{ .operations = 2, .bytes = two_children + part_size };
    try expectPaused(&store, new, &cursor, &first, part_size);
    var repaired = new;
    repaired.copy_revision += 1;
    last = .{ .operations = 2, .bytes = two_children + tail.len };
    try expectPaused(&store, repaired, &cursor, &last, 0);
    try e.expectEqualDeep(scrub.Outcome.verified, try scrub.step(&store, access, repaired, &cursor, &ample));
}

test "custody scrub distinguishes wrong custody from damage under a durable typed pin" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, name, config, &.{});
    var store = try tx.open(a, io, tmp.dir, name, config);
    defer store.close();
    const object = try stage(&store, 'a', false);
    const raw_pin = object.target(1, 21, 1);
    const target = object.target(2, 22, 2);
    try publish(&store, raw_pin, 1, null, .blob);
    var cursor: ?scrub.Cursor = null;
    var ample: scrub.Budget = .{ .operations = 12, .bytes = 1 << 20 };
    const denied: scrub.Outcome = .{ .unavailable = error.PinUnavailable };
    try e.expectEqualDeep(denied, try scrub.step(&store, access, raw_pin, &cursor, &ample));
    try e.expectEqual(12, ample.operations);
    try publish(&store, target, 2, raw_pin, .rlo1);
    try e.expectEqualDeep(denied, try scrub.step(&store, other, target, &cursor, &ample));
    try e.expectEqual(12, ample.operations);

    var wrong_length = target;
    wrong_length.length -= 1;
    try e.expectEqualDeep(scrub.Outcome{ .corrupt = error.InvalidObjectLength }, try scrub.step(&store, access, wrong_length, &cursor, &ample));
    try e.expectEqual(0, cursor.?.offset);
    try e.expectEqual(11, ample.operations);

    var first: scrub.Budget = .{ .operations = 2, .bytes = two_children + part_size };
    try expectPaused(&store, target, &cursor, &first, part_size);
    const prior = try cursor.?.encode();
    const hex = arena.hexName(object.first);
    const path = hex[4..6].* ++ "/" ++ hex;
    const corrupted: [part_size]u8 = @splat('z');
    try store.directory.data.dir.writeFile(io, .{ .sub_path = path, .data = &corrupted });
    cursor = try scrub.Cursor.restoreTrusted(&prior);
    var changed = target;
    changed.copy_revision += 1;
    const before = ample;
    try e.expectEqualDeep(scrub.Outcome{ .corrupt = error.Corrupt }, try scrub.step(&store, access, changed, &cursor, &ample));
    try e.expectEqual(0, cursor.?.offset);
    try e.expectEqual(2, before.operations - ample.operations);
    try e.expectEqual(two_children + part_size, before.bytes - ample.bytes);
    // Repeat the failed read with new charges, then distinguish a missing
    // committed part from a missing pin that grants no observed closure.
    try e.expectEqualDeep(scrub.Outcome{ .corrupt = error.Corrupt }, try scrub.step(&store, access, target, &cursor, &ample));
    try e.expectEqual(4, before.operations - ample.operations);
    try store.directory.data.dir.deleteFile(io, path);
    try e.expectEqualDeep(scrub.Outcome{ .corrupt = error.Corrupt }, try scrub.step(&store, access, target, &cursor, &ample));
    try e.expectEqual(6, before.operations - ample.operations);
    try e.expectEqual(two_children * 3 + part_size * 2, before.bytes - ample.bytes);
}

test "custody scrub journal resumes only a durable prefix after reply loss and resets after repair" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, name, config, &.{});
    var target: scrub.Target = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, name, config);
        defer store.close();
        target = (try stage(&store, 'a', false)).target(1, 21, 1);
        try publish(&store, target, 1, null, .rlo1);
        const j: scrub.Journal = .{ .store = &store, .access = access };
        var tiny: scrub.Budget = .{ .operations = 1, .bytes = two_children };
        const empty = try j.advance(target, 0, 2, &tiny);
        defer empty.deinit(a);
        try e.expect(empty.receipt == null and empty.position.sequence == 0);
        const fail = struct {
            fn lose(_: *anyopaque, cut: @import("transaction_slots.zig").Step) !void {
                if (cut == .directory_sync) return error.Injected;
            }
        }.lose;
        store.hook = .{ .context = &target, .visit = fail };
        var first: scrub.Budget = .{ .operations = 2, .bytes = two_children + part_size };
        try e.expectError(error.OutcomeUnknown, j.advance(target, 0, 2, &first));
    }
    {
        var store = try tx.open(a, io, tmp.dir, name, config);
        defer store.close();
        const j: scrub.Journal = .{ .store = &store, .access = access };
        const prior = try j.position(target.pin_id);
        try e.expectEqual(1, prior.sequence);
        try e.expectEqual(2, prior.serial);
        try e.expectEqual(part_size, prior.cursor.?.offset);
        var last: scrub.Budget = .{ .operations = 2, .bytes = two_children + tail.len };
        try e.expectError(error.ProgressChanged, j.advance(target, 0, 2, &last));
        const complete = try j.advance(target, 1, 3, &last);
        defer complete.deinit(a);
        try e.expect(complete.outcome == .verified and complete.receipt != null);
        try e.expectEqual(target.length, complete.position.cursor.?.offset);
        var again: scrub.Budget = .{ .operations = 2, .bytes = two_children + part_size };
        const restart = try j.advance(target, 2, 4, &again);
        defer restart.deinit(a);
        try e.expectEqual(part_size, restart.position.cursor.?.offset);
        target.copy_revision += 1;
        var insufficient: scrub.Budget = .{ .operations = 2, .bytes = two_children + tail.len };
        const reset = try j.advance(target, 3, 5, &insufficient);
        defer reset.deinit(a);
        try e.expect(reset.outcome == .paused and reset.receipt == null);
        var enough: scrub.Budget = .{ .operations = 2, .bytes = two_children + part_size };
        const replaced = try j.advance(target, 3, 5, &enough);
        defer replaced.deinit(a);
        try e.expectEqual(part_size, replaced.position.cursor.?.offset);
        target.copy_revision -= 1;
        try e.expectError(error.StaleCopyRevision, j.advance(target, 4, 6, &enough));
        const stream = "\x00rural/scrub/1/".* ++ access.client ++ target.pin_id;
        try e.expectError(error.AccessDenied, store.commit(access, .{
            .scope = scope,
            .epoch = config.epoch,
            .client = access.client,
            .serial = 6,
            .facts = &.{.{ .stream = &stream, .sequence = 5, .kind = 1, .schema = 1, .payload = target.root }},
            .reply = target.root,
        }));
        try e.expectEqual(4, (try j.position(target.pin_id)).sequence);
    }
}
