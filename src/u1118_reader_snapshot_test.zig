const std = @import("std");
const testing = std.testing;
const state = @import("engine/state.zig");
const read_view = @import("engine/read_view.zig");
const history = @import("engine/history.zig");
const database = @import("engine/database.zig");
const grove = @import("storage/grove_read_view.zig");
const store_limits = @import("storage/store_limits.zig");

const branch = state.main_branch;
const limits: state.Limits = .{ .max_receipts = store_limits.min_max_receipts, .max_branches = 2 };
const tail_value = "unchanged\x00\xff";

fn request(command: state.Command, context: state.Context, epoch: u64, head: u64) state.Request {
    var id: [16]u8 = @splat(0);
    std.mem.writeInt(u64, id[0..8], head + 1, .little);
    return .{
        .receipt_epoch = epoch,
        .context = context,
        .request_id = id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

fn batch(head: u64, mutations: []const state.Mutation) state.Command {
    return .{ .batch = .{ .branch_id = branch, .expected_head = head, .mutations = mutations } };
}

fn commit(engine: *state.Engine, mutations: []const state.Mutation) !void {
    const head = try engine.branchHead(branch);
    var prepared = try engine.prepare(request(batch(head, mutations), engine.currentContext(), engine.receipt_epochs.active, head));
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

fn revisionKey(buffer: *[16]u8, revision: usize) ![]const u8 {
    return std.fmt.bufPrint(buffer, "b-{d:0>3}", .{revision});
}

fn revisionValue(revision: usize) [3]u8 {
    return .{ 0, @intCast(revision), 0xff };
}

fn seed(engine: *state.Engine) !void {
    try commit(engine, &.{
        .{ .put = .{ .key = "z", .value = tail_value } },
        .{ .put = .{ .key = "a", .value = &revisionValue(0) } },
    });
}

fn commitRevision(engine: *state.Engine, revision: usize) !void {
    var key_buffer: [16]u8 = undefined;
    const key = try revisionKey(&key_buffer, revision);
    const value = revisionValue(revision);
    try commit(engine, &.{
        .{ .put = .{ .key = key, .value = &value } },
        .{ .put = .{ .key = "a", .value = &value } },
    });
}

fn expectRow(source: read_view.Source, cursor: *read_view.Cursor, key: []const u8, value: []const u8) !void {
    var buffer: [16]u8 = undefined;
    const found = (try source.getInto(key, &buffer, null)) orelse return error.TestExpectedEqual;
    try testing.expectEqualStrings(value, found.value);
    const entry = (try cursor.next()) orelse return error.TestExpectedEqual;
    try testing.expectEqualStrings(key, entry.key);
    try testing.expectEqualStrings(value, entry.value);
}

fn expectRevision(view: *const state.Snapshot, revision: usize) !void {
    try testing.expectEqual(@as(u64, revision + 1), view.head);
    try testing.expectEqual(revision + 2, view.count());
    const source: read_view.Source = .{ .ram = view };
    var cursor = try source.range(null, null, null, null);
    defer cursor.deinit();

    try expectRow(source, &cursor, "a", &revisionValue(revision));
    var key_buffer: [16]u8 = undefined;
    for (1..revision + 1) |i| {
        try expectRow(source, &cursor, try revisionKey(&key_buffer, i), &revisionValue(i));
    }
    try expectRow(source, &cursor, "z", tail_value);
    try testing.expectEqual(null, try cursor.next());

    var buffer: [16]u8 = undefined;
    try testing.expectEqual(null, try source.getInto(try revisionKey(&key_buffer, revision + 1), &buffer, null));
}

fn expectHeldAfter(writes: usize) !void {
    var engine = try state.Engine.init(testing.allocator, limits);
    defer engine.deinit();
    try seed(&engine);
    var held = try engine.snapshot(branch);
    defer held.deinit();

    for (1..writes + 1) |revision| try commitRevision(&engine, revision);
    var latest = try engine.snapshot(branch);
    defer latest.deinit();
    try expectRevision(&latest, writes);
    try expectRevision(&held, 0);
}

test "reader snapshot: held view survives 1 further commit" {
    try expectHeldAfter(1);
}

test "reader snapshot: held view survives 10 further commits" {
    try expectHeldAfter(10);
}

test "reader snapshot: held view survives 100 further commits" {
    try expectHeldAfter(100);
}

test "reader snapshot: releasing a held view reclaims the superseded map" {
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    var engine = try state.Engine.init(counter.allocator(), limits);
    defer engine.deinit();
    try seed(&engine);

    var bytes_while_pinned: usize = undefined;
    {
        var held = try engine.snapshot(branch);
        defer held.deinit();
        try commitRevision(&engine, 1);
        try expectRevision(&held, 0);
        try testing.expectEqual(@as(usize, 1), engine.store.readerCount());
        bytes_while_pinned = counter.allocated_bytes - counter.freed_bytes;
    }
    try testing.expectEqual(@as(usize, 0), engine.store.readerCount());
    try testing.expect(counter.allocated_bytes - counter.freed_bytes < bytes_while_pinned);

    var latest = try engine.snapshot(branch);
    defer latest.deinit();
    try expectRevision(&latest, 1);
}

test "reader snapshot: 50 successive live roots remain consistent in reverse order" {
    var engine = try state.Engine.init(testing.allocator, limits);
    defer engine.deinit();
    try seed(&engine);

    var views: [50]state.Snapshot = undefined;
    var opened: usize = 0;
    defer for (views[0..opened]) |*view| view.deinit();
    for (&views, 0..) |*view, revision| {
        if (revision > 0) try commitRevision(&engine, revision);
        view.* = try engine.snapshot(branch);
        opened += 1;
    }
    var remaining = views.len;
    while (remaining > 0) {
        remaining -= 1;
        try expectRevision(&views[remaining], remaining);
    }
}

test "reader snapshot: deletion leaves the held bytes and iteration intact" {
    var engine = try state.Engine.init(testing.allocator, limits);
    defer engine.deinit();
    try seed(&engine);
    var held = try engine.snapshot(branch);
    defer held.deinit();
    try commit(&engine, &.{.{ .delete = "a" }});
    var latest = try engine.snapshot(branch);
    defer latest.deinit();

    try expectRevision(&held, 0);
    try testing.expectEqual(@as(usize, 1), latest.count());
    const source: read_view.Source = .{ .ram = &latest };
    var buffer: [16]u8 = undefined;
    try testing.expectEqual(null, try source.getInto("a", &buffer, null));
    var cursor = try source.range(null, null, null, null);
    defer cursor.deinit();
    try expectRow(source, &cursor, "z", tail_value);
    try testing.expectEqual(null, try cursor.next());
}

test "reader snapshot: a reconstructed root survives later journal commits" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try database.Database.open(testing.allocator, testing.io, tmp.dir, "db", .{
        .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 },
        .state = limits,
    });
    defer db.close();

    var status = try db.status();
    const initial = batch(0, &.{
        .{ .put = .{ .key = "z", .value = tail_value } },
        .{ .put = .{ .key = "a", .value = &revisionValue(0) } },
    });
    _ = try db.transact(status.store_id, request(initial, status.context, status.receipt_epoch, 0));
    var original = blk: {
        var replay = try db.captureLog();
        defer replay.deinit();
        break :blk try history.snapshotAt(testing.allocator, &replay, branch, 1, .{ .state = limits });
    };
    defer original.deinit();

    status = try db.status();
    const next = batch(1, &.{
        .{ .put = .{ .key = "b-001", .value = &revisionValue(1) } },
        .{ .put = .{ .key = "a", .value = &revisionValue(1) } },
    });
    _ = try db.transact(status.store_id, request(next, status.context, status.receipt_epoch, 1));

    var replay = try db.captureLog();
    defer replay.deinit();
    var latest = try history.snapshotAt(testing.allocator, &replay, branch, 2, .{ .state = limits });
    defer latest.deinit();
    try expectRevision(&latest, 1);
    try expectRevision(&original, 0);
}

const GroveRow = struct { key: []const u8, value: []const u8 };

fn expectGrove(view: *const grove.Root, scratch: []u8, rows: []const GroveRow) !void {
    try testing.expectEqual(@as(u64, rows.len), try view.len(scratch));
    {
        const listing = try view.list(scratch, "");
        try testing.expectEqual(rows.len, listing.entries.len);
        for (rows, listing.entries) |row, entry| {
            try testing.expectEqualStrings(row.key, entry.name);
            const leaf = entry.leaf orelse return error.TestExpectedEqual;
            try testing.expectEqual(grove.arena.blake3Multihash(row.value), leaf[1..35].*);
        }
    }
    for (rows) |row| {
        const leaf = (try view.get(scratch, row.key)) orelse return error.TestExpectedEqual;
        try testing.expectEqualStrings(row.value, try view.blob(scratch, leaf[1..35].*, null));
    }
}

fn groveLeaf(store: *grove.arena.Arena, bytes: []const u8) !grove.Leaf {
    var leaf: grove.Leaf = @splat(0);
    leaf[1..35].* = try store.put(bytes);
    std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    return leaf;
}

test "reader snapshot: GROVE keeps acknowledged roots through 1, 10 and 100 seals" {
    const uuid = [_]u8{7} ** 16;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try grove.arena.Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();

    var tree: grove.map.ArenaTree = .{
        .allocator = testing.allocator,
        .source = &store,
        .root = try store.put(&.{ 0, 0, 0, 0, 0 }),
    };
    {
        var fork = try tree.fork();
        defer fork.deinit();
        try fork.set("z", try groveLeaf(&store, tail_value));
        try fork.set("a", try groveLeaf(&store, &revisionValue(0)));
        tree.root = try fork.seal();
    }

    var scratch: [16384]u8 = undefined;
    {
        var held = try grove.Root.capture(&store, uuid, tree.root, &scratch);
        defer held.release();
        for (1..101) |revision| {
            const value = revisionValue(revision);
            var fork = try tree.fork();
            defer fork.deinit();
            try fork.set("a", try groveLeaf(&store, &value));
            if (revision == 1) {
                try fork.set("z", null);
                try fork.set("b", try groveLeaf(&store, "added"));
                try fork.set("c", try groveLeaf(&store, "also added"));
            }
            tree.root = try fork.seal();

            if (revision == 1 or revision == 10 or revision == 100) {
                var latest = try grove.Root.capture(&store, uuid, tree.root, &scratch);
                defer latest.release();
                try expectGrove(&latest, &scratch, &.{
                    .{ .key = "a", .value = &value },
                    .{ .key = "b", .value = "added" },
                    .{ .key = "c", .value = "also added" },
                });
                try testing.expectEqual(null, try latest.get(&scratch, "z"));
                try expectGrove(&held, &scratch, &.{
                    .{ .key = "a", .value = &revisionValue(0) },
                    .{ .key = "z", .value = tail_value },
                });
                try testing.expectEqual(null, try held.get(&scratch, "b"));
            }
        }
        try testing.expectEqual(@as(usize, 1), store.read_pins);
    }
    try testing.expectEqual(@as(usize, 0), store.read_pins);
}
