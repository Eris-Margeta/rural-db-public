const std = @import("std");
const rural = @import("rural");
const kv = rural.numeric_kv;
const a = std.testing.allocator;
const signed = kv.Value{ .signed = 7 };
fn expectValue(root: *const rural.state_engine.Snapshot, key: []const u8, value: kv.Value) !void {
    try std.testing.expect(kv.equal(value, (try kv.get(root, key)).?));
}
fn seed(session: *rural.ram.Session) !void {
    var root = try session.snapshot(1);
    defer root.deinit();
    var plan = try kv.lower(a, &root, 0, &.{ .{ .create = .{ .key = "quantity", .value = signed } }, .{ .create = .{ .key = "count", .value = .{ .unsigned = 9007199254740993 } } } }, .{});
    defer plan.deinit();
    _ = try session.transact(1, .{1} ** 16, plan.command, null);
}
test "lossless numeric codec independent byte vectors and hostile envelopes" {
    const cases = [_]struct { value: kv.Value, bytes: [10]u8 }{
        .{ .value = .{ .signed = std.math.minInt(i64) }, .bytes = .{1,1,0,0,0,0,0,0,0,128} },
        .{ .value = .{ .signed = std.math.maxInt(i64) }, .bytes = .{1,1,255,255,255,255,255,255,255,127} },
        .{ .value = .{ .unsigned = std.math.maxInt(u64) }, .bytes = .{1,2,255,255,255,255,255,255,255,255} },
        .{ .value = .{ .unsigned = 9007199254740993 }, .bytes = .{1,2,1,0,0,0,0,0,32,0} },
        .{ .value = .{ .signed = -1 }, .bytes = .{1,1,255,255,255,255,255,255,255,255} },
        .{ .value = .{ .unsigned = 0 }, .bytes = .{1,2,0,0,0,0,0,0,0,0} },
    };
    for (cases) |c| { try std.testing.expectEqualSlices(u8, &c.bytes, &kv.encode(c.value)); try std.testing.expect(kv.equal(c.value, try kv.decode(&c.bytes))); }
    try std.testing.expect(!kv.equal(.{ .signed = 0 }, .{ .unsigned = 0 }));
    try std.testing.expectError(error.InvalidNumericValue, kv.decode(&.{1,2}));
    try std.testing.expectError(error.UnsupportedVersion, kv.decode(&.{2,2,0,0,0,0,0,0,0,0}));
    try std.testing.expectError(error.InvalidNumericValue, kv.decode(&.{1,3,0,0,0,0,0,0,0,0}));
}
test "owned immutable numeric plan replays original add without recomputing and survives root close" {
    var session = try rural.ram.Session.init(a, .{ .state_limits = .{ .max_receipts = 32, .max_records_per_branch = 64, .max_mutations = 32, .max_branches = 4 } });
    defer session.deinit();
    try seed(&session);
    var root = try session.snapshot(1);
    var key = [_]u8{'q','u','a','n','t','i','t','y'};
    var plan = try kv.lower(a, &root, 1, &.{ .{ .add = .{ .key = &key, .expected = signed, .delta = .{ .signed = -2 } } }, .{ .add = .{ .key = "count", .expected = .{ .unsigned = 9007199254740993 }, .delta = .{ .unsigned = 1 } } } }, .{});
    defer plan.deinit();
    root.deinit(); @memset(&key, 'x');
    const first = try session.transact(1, .{2} ** 16, plan.command, null);
    const replay = try session.transact(1, .{2} ** 16, plan.command, null);
    try std.testing.expect(!first.replayed and replay.replayed);
    try std.testing.expectEqualDeep(first.receipt, replay.receipt);
    var latest = try session.snapshot(1);
    defer latest.deinit();
    try expectValue(&latest, "quantity", .{ .signed = 5 });
    try expectValue(&latest, "count", .{ .unsigned = 9007199254740994 });
    try std.testing.expectError(error.HeadConflict, kv.lower(a, &latest, 1, &.{.{ .add = .{ .key = "quantity", .expected = signed, .delta = .{ .signed = -2 } } }}, .{}));
    session.close();
    try expectValue(&latest, "quantity", .{ .signed = 5 });
    try std.testing.expectEqualDeep(plan.hash, rural.state_engine.Engine.hashCommand(plan.command));
}
test "numeric decisions refuse atomic CAS existence overflow kind and bounded input failures" {
    var session = try rural.ram.Session.init(a, .{ .state_limits = .{ .max_receipts = 32, .max_records_per_branch = 64, .max_mutations = 32, .max_branches = 4 } }); defer session.deinit(); try seed(&session);
    var root = try session.snapshot(1); defer root.deinit();
    try std.testing.expectError(error.RecordExists, kv.lower(a, &root, 1, &.{.{ .create = .{ .key = "quantity", .value = signed } }}, .{}));
    try std.testing.expectError(error.NotFound, kv.lower(a, &root, 1, &.{.{ .delete = .{ .key = "absent", .expected = signed } }}, .{}));
    try std.testing.expectError(error.CompareConflict, kv.lower(a, &root, 1, &.{.{ .replace = .{ .key = "quantity", .expected = .{ .unsigned = 7 }, .value = signed } }}, .{}));
    try std.testing.expectError(error.KindMismatch, kv.lower(a, &root, 1, &.{.{ .add = .{ .key = "quantity", .expected = signed, .delta = .{ .unsigned = 1 } } }}, .{}));
    try std.testing.expectError(error.Overflow, kv.lower(a, &root, 1, &.{ .{ .create = .{ .key = "unpublished", .value = signed } }, .{ .add = .{ .key = "quantity", .expected = signed, .delta = .{ .signed = std.math.maxInt(i64) } } } }, .{}));
    try std.testing.expectError(error.DuplicateKey, kv.lower(a, &root, 1, &.{ .{ .delete = .{ .key = "quantity", .expected = signed } }, .{ .delete = .{ .key = "quantity", .expected = signed } } }, .{}));
    try std.testing.expectError(error.MutationLimit, kv.lower(a, &root, 1, &.{.{ .delete = .{ .key = "quantity", .expected = signed } }}, .{ .max_mutations = 0 }));
    try std.testing.expectError(error.KeyTooLarge, kv.lower(a, &root, 1, &.{.{ .delete = .{ .key = "quantity", .expected = signed } }}, .{ .max_key_bytes = 1 }));
    try std.testing.expectError(error.ValueTooLarge, kv.lower(a, &root, 1, &.{.{ .replace = .{ .key = "quantity", .expected = signed, .value = signed } }}, .{ .max_value_bytes = 9 }));
    try std.testing.expectError(error.RequestTooLarge, kv.lower(a, &root, 1, &.{.{ .delete = .{ .key = "quantity", .expected = signed } }}, .{ .max_request_bytes = 1 }));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1)); try std.testing.expect((try kv.get(&root, "unpublished")) == null);
    var protected = root; protected.branch_id = 2; // Borrowed view only, never deinit this alias.
    try std.testing.expectError(error.ForbiddenBranch, kv.get(&protected, "quantity"));
    try std.testing.expectError(error.ForbiddenBranch, kv.lower(a, &protected, 1, &.{.{ .delete = .{ .key = "quantity", .expected = signed } }}, .{}));
}
test "raw numeric namespace corruption refuses typed decisions without repair or publication" {
    var session = try rural.ram.Session.init(a, .{ .state_limits = .{ .max_receipts = 32, .max_records_per_branch = 64, .max_mutations = 32, .max_branches = 4 } }); defer session.deinit();
    _ = try session.transact(1, .{1} ** 16, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = kv.namespace ++ "x", .value = "bad" } }} } }, null);
    var root = try session.snapshot(1); defer root.deinit();
    try std.testing.expectError(error.InvalidNumericValue, kv.get(&root, "x"));
    try std.testing.expectError(error.InvalidNumericValue, kv.lower(a, &root, 1, &.{.{ .create = .{ .key = "x", .value = signed } }}, .{}));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
}
fn allocationScenario(allocator: std.mem.Allocator) !void {
    var session = try rural.ram.Session.init(a, .{ .state_limits = .{ .max_receipts = 32, .max_records_per_branch = 64, .max_mutations = 32, .max_branches = 4 } }); defer session.deinit(); try seed(&session);
    var root = try session.snapshot(1); defer root.deinit();
    var plan = try kv.lower(allocator, &root, 1, &.{.{ .replace = .{ .key = "quantity", .expected = signed, .value = .{ .unsigned = std.math.maxInt(u64) } } }}, .{});
    defer plan.deinit();
    _ = try session.transact(1, .{2} ** 16, plan.command, null);
    var latest = try session.snapshot(1); defer latest.deinit();
    try expectValue(&latest, "quantity", .{ .unsigned = std.math.maxInt(u64) });
}
test "numeric plan allocation failures roll back every owned byte" { try std.testing.checkAllAllocationFailures(a, allocationScenario, .{}); }
test "command hash describes emitted payload rather than operation intent" {
    var session = try rural.ram.Session.init(a, .{ .state_limits = .{ .max_receipts = 32, .max_records_per_branch = 64, .max_mutations = 32, .max_branches = 4 } }); defer session.deinit(); try seed(&session);
    var root = try session.snapshot(1); defer root.deinit();
    var add = try kv.lower(a, &root, 1, &.{.{ .add = .{ .key = "quantity", .expected = signed, .delta = .{ .signed = 0 } } }}, .{}); defer add.deinit();
    var replace = try kv.lower(a, &root, 1, &.{.{ .replace = .{ .key = "quantity", .expected = signed, .value = signed } }}, .{}); defer replace.deinit();
    try std.testing.expectEqualDeep(add.hash, replace.hash);
}
test "numeric durable and RAM publication retain full unsigned bytes through reopen fork and image" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: rural.database.Options = .{
        .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
        .state = .{ .max_receipts = 1024, .max_records_per_branch = 64, .max_branches = 4 },
    };
    const source_key = "literal/a\x00b\n\x1b\"";
    const source_start = kv.Value{ .unsigned = std.math.maxInt(u64) };
    const source_end = kv.Value{ .unsigned = std.math.maxInt(u64) - 1 };
    const target_start = kv.Value{ .unsigned = 9007199254740993 };
    const target_end = kv.Value{ .unsigned = 9007199254740994 };

    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    var db_open = true;
    defer if (db_open) db.close();
    const original = try db.status();

    var memory = try rural.ram.Session.init(a, .{ .state_limits = options.state });
    defer memory.deinit();
    {
        var root = try memory.snapshot(1);
        defer root.deinit();
        var seed_plan = try kv.lower(a, &root, 0, &.{
            .{ .create = .{ .key = source_key, .value = source_start } },
            .{ .create = .{ .key = "target", .value = target_start } },
            .{ .create = .{ .key = "delta", .value = .{ .signed = std.math.minInt(i64) } } },
        }, options.state);
        defer seed_plan.deinit();
        const seed_id = .{1} ** 16;
        const ram_seed = try memory.transact(original.receipt_epoch, seed_id, seed_plan.command, null);
        const durable_seed = try db.transact(original.store_id, .{
            .receipt_epoch = original.receipt_epoch,
            .context = original.context,
            .request_id = seed_id,
            .request_hash = seed_plan.hash,
            .command = seed_plan.command,
        });
        try std.testing.expectEqualDeep(ram_seed.receipt, durable_seed.receipt);
    }

    var plan = blk: {
        var root = try db.snapshot(1, original.context);
        defer root.deinit();
        try expectValue(&root, source_key, source_start);
        try expectValue(&root, "target", target_start);
        break :blk try kv.lower(a, &root, 1, &.{
            .{ .replace = .{ .key = source_key, .expected = source_start, .value = source_end } },
            .{ .add = .{ .key = "target", .expected = target_start, .delta = .{ .unsigned = 1 } } },
        }, options.state);
    };
    defer plan.deinit();
    const request: rural.state_engine.Request = .{
        .receipt_epoch = original.receipt_epoch,
        .context = original.context,
        .request_id = .{2} ** 16,
        .request_hash = plan.hash,
        .logical_request_hash = .{0x37} ** 32,
        .command = plan.command,
    };
    const ram_result = try memory.transact(request.receipt_epoch, request.request_id, request.command, request.logical_request_hash);
    const first = try db.transact(original.store_id, request);
    try std.testing.expect(!first.replayed);
    try std.testing.expectEqualDeep(ram_result.receipt, first.receipt);
    try std.testing.expectEqual(request.receipt_epoch, first.receipt.receipt_epoch);
    try std.testing.expectEqualDeep(request.request_id, first.receipt.request_id);
    try std.testing.expectEqualDeep(request.request_hash, first.receipt.request_hash);
    try std.testing.expectEqualDeep(request.logical_request_hash, first.receipt.logical_request_hash);
    try std.testing.expectEqual(@as(u64, 2), first.receipt.head);
    {
        var committed = try db.snapshot(1, original.context);
        defer committed.deinit();
        try std.testing.expectEqual(first.receipt.head, committed.head);
        try expectValue(&committed, source_key, source_end);
        try expectValue(&committed, "target", target_end);
    }

    db.close();
    db_open = false;
    db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    db_open = true;
    const replay = try db.transact(original.store_id, request);
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqualDeep(first.receipt, replay.receipt);
    var durable_root = try db.snapshot(1, request.context);
    defer durable_root.deinit();
    try std.testing.expectEqual(first.receipt.head, durable_root.head);
    try expectValue(&durable_root, source_key, source_end);
    try expectValue(&durable_root, "target", target_end);
    try expectValue(&durable_root, "delta", .{ .signed = std.math.minInt(i64) });

    _ = try memory.fork(1, .{3} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 2 });
    var child = try memory.snapshot(3); defer child.deinit();
    var edit = try kv.lower(a, &child, 3, &.{.{ .add = .{ .key = "delta", .expected = .{ .signed = std.math.minInt(i64) }, .delta = .{ .signed = 1 } } }}, options.state); defer edit.deinit();
    _ = try memory.transact(1, .{4} ** 16, edit.command, null);
    var image = try memory.exportImage(a); defer image.deinit();
    var imported = try rural.ram.Session.importImage(a, .{ .state_limits = options.state }, &image.image); defer imported.deinit();
    var recovered = try imported.snapshot(3); defer recovered.deinit();
    try expectValue(&recovered, "delta", .{ .signed = std.math.minInt(i64) + 1 });
    try expectValue(&child, "delta", .{ .signed = std.math.minInt(i64) });
    const imported_replay = try imported.transact(1, .{4} ** 16, edit.command, null);
    try std.testing.expect(imported_replay.replayed);
    var parent = try imported.snapshot(1); defer parent.deinit();
    try expectValue(&parent, "delta", .{ .signed = std.math.minInt(i64) });
}
test "hard numeric key and operation boundaries and unsigned overflow refuse publication" {
    var session = try rural.ram.Session.init(a, .{ .state_limits = .{ .max_receipts = 32, .max_records_per_branch = 64, .max_mutations = 32, .max_branches = 4 } }); defer session.deinit();
    var root = try session.snapshot(1); defer root.deinit();
    var keys: [33][256]u8 = undefined; var ops: [33]kv.Operation = undefined;
    for (&keys, 0..) |*key, i| { @memset(key, 'a'); key[0] = @intCast(i); ops[i] = .{ .create = .{ .key = key, .value = .{ .unsigned = std.math.maxInt(u64) } } }; }
    try std.testing.expectError(error.MutationLimit, kv.lower(a, &root, 0, &ops, .{}));
    const oversized = [_]u8{'a'} ** 257;
    try std.testing.expectError(error.KeyTooLarge, kv.get(&root, &oversized));
    try std.testing.expectError(error.KeyTooLarge, kv.get(&root, ""));
    var plan = try kv.lower(a, &root, 0, ops[0..32], .{}); defer plan.deinit();
    _ = try session.transact(1, .{1} ** 16, plan.command, null);
    var latest = try session.snapshot(1); defer latest.deinit();
    try expectValue(&latest, &keys[31], .{ .unsigned = std.math.maxInt(u64) });
    try std.testing.expectError(error.Overflow, kv.lower(a, &latest, 1, &.{.{ .add = .{ .key = &keys[0], .expected = .{ .unsigned = std.math.maxInt(u64) }, .delta = .{ .unsigned = 1 } } }}, .{}));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
}
test "mixed numeric transfer and deletion publishes one root while old observation remains exact" {
    var session = try rural.ram.Session.init(a, .{ .state_limits = .{ .max_receipts = 32, .max_records_per_branch = 64, .max_mutations = 32, .max_branches = 4 } }); defer session.deinit(); try seed(&session);
    var old = try session.snapshot(1); defer old.deinit();
    var plan = try kv.lower(a, &old, 1, &.{ .{ .add = .{ .key = "quantity", .expected = signed, .delta = .{ .signed = -7 } } }, .{ .replace = .{ .key = "count", .expected = .{ .unsigned = 9007199254740993 }, .value = .{ .unsigned = 9007199254741000 } } }, .{ .create = .{ .key = "temporary", .value = .{ .signed = std.math.minInt(i64) } } } }, .{}); defer plan.deinit();
    const result = try session.transact(1, .{2} ** 16, plan.command, null);
    try std.testing.expectEqual(@as(u64, 2), result.receipt.head);
    var latest = try session.snapshot(1); defer latest.deinit();
    try expectValue(&old, "quantity", signed);
    try expectValue(&latest, "quantity", .{ .signed = 0 });
    try expectValue(&latest, "count", .{ .unsigned = 9007199254741000 });
    try std.testing.expectError(error.Overflow, kv.lower(a, &latest, 2, &.{.{ .add = .{ .key = "temporary", .expected = .{ .signed = std.math.minInt(i64) }, .delta = .{ .signed = -1 } } }}, .{}));
    var deletion = try kv.lower(a, &latest, 2, &.{.{ .delete = .{ .key = "temporary", .expected = .{ .signed = std.math.minInt(i64) } } }}, .{}); defer deletion.deinit();
    _ = try session.transact(1, .{3} ** 16, deletion.command, null);
    var final_root = try session.snapshot(1); defer final_root.deinit();
    try std.testing.expect((try kv.get(&final_root, "temporary")) == null);
    try expectValue(&latest, "temporary", .{ .signed = std.math.minInt(i64) });
}
