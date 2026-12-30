const std = @import("std");
const rural = @import("rural");
const catalog = rural.branch_catalog;
const pins = rural.branch_pins;
const Database = rural.database.Database;
const state = rural.state_engine;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

fn request(db: *Database, id: u8, command: state.Command) !state.Request {
    return .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
}

test "branch catalog retains recursive lineage after parent deletion" {
    var branches = try catalog.Catalog.init(std.testing.allocator, .{ .max_live = 8, .max_lifetime = 12, .max_depth = 4 });
    defer branches.deinit();
    try branches.registerMain("main");
    try branches.registerFork(3, 1, 10, "alpha");
    try branches.registerFork(4, 3, 20, "beta");
    try branches.registerFork(5, 4, 30, "gamma");
    try branches.registerDrop(3);
    const child = try branches.byId(4);
    const grandchild = try branches.byName("gamma");
    try std.testing.expect(child.deleted == false);
    try std.testing.expectEqual(@as(u64, 3), child.parent_id);
    try std.testing.expectEqual(@as(u64, 20), child.base_head);
    try std.testing.expectEqual(@as(usize, 3), grandchild.depth);
}

test "branch catalog rejects control branches, reused names, and depth overflow" {
    var branches = try catalog.Catalog.init(std.testing.allocator, .{ .max_live = 4, .max_lifetime = 4, .max_depth = 1 });
    defer branches.deinit();
    try branches.registerMain("main");
    try std.testing.expectError(error.ReservedBranch, branches.registerFork(2, 1, 0, "control"));
    try branches.registerFork(3, 1, 1, "alpha");
    try std.testing.expectError(error.NameExists, branches.registerFork(4, 1, 1, "alpha"));
    try std.testing.expectError(error.DepthLimit, branches.registerFork(4, 3, 2, "beta"));
}

test "root pin bookkeeping retains a root until its last owner kind releases it" {
    const base: pins.Root = .{ .branch_id = 3, .head = 10 };
    const owner: pins.OwnerId = "owner\n\x1b\"12345678".*;
    const kinds = [_]pins.OwnerKind{ .snapshot, .cursor, .merge_base, .backup };
    const sibling: pins.Key = .{ .root = .{ .branch_id = 3, .head = 11 }, .kind = .snapshot, .owner = owner };
    const excess: pins.Key = .{ .root = sibling.root, .kind = .backup, .owner = owner };

    // Rotate the release order so each kind is the sole remaining pin once.
    for (0..kinds.len) |first| {
        var retained = try pins.Pins.init(std.testing.allocator, kinds.len + 1);
        defer retained.deinit();
        for (kinds) |kind| {
            const key: pins.Key = .{ .root = base, .kind = kind, .owner = owner };
            try retained.retain(key);
            try std.testing.expectError(error.PinExists, retained.retain(key));
        }
        // The duplicates consumed no slots, so the sibling still fits.
        try retained.retain(sibling);
        try std.testing.expectError(error.PinLimit, retained.retain(excess));
        try std.testing.expectError(error.UnknownPin, retained.release(excess));
        try std.testing.expect(retained.retains(base));

        for (0..kinds.len) |i| {
            const kind = kinds[(first + i) % kinds.len];
            const key: pins.Key = .{ .root = base, .kind = kind, .owner = owner };
            try retained.release(key);
            try std.testing.expectError(error.UnknownPin, retained.release(key));
            // After the final release, pin bookkeeping permits reclamation.
            try std.testing.expectEqual(i + 1 < kinds.len, retained.retains(base));
            try std.testing.expect(retained.retains(sibling.root));
        }
        try retained.release(sibling);
        try std.testing.expect(!retained.retains(sibling.root));
    }
}

test "durable catalog record reloads after parent drop without losing grandchild" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "branches", options);
    defer db.close();
    _ = try db.transact(db.store_id, try request(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "base" } }} } }));
    _ = try db.transact(db.store_id, try request(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    _ = try db.transact(db.store_id, try request(&db, 3, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } }));
    _ = try db.transact(db.store_id, try request(&db, 4, .{ .fork = .{ .source_branch_id = 3, .target_branch_id = 4, .expected_source_head = 3 } }));
    _ = try db.transact(db.store_id, try request(&db, 5, .{ .drop = .{ .branch_id = 3, .expected_head = 3 } }));
    var source_catalog = try catalog.Catalog.init(std.testing.allocator, .{ .max_live = 8, .max_lifetime = 12, .max_depth = 4 });
    defer source_catalog.deinit();
    try source_catalog.registerMain("main");
    try source_catalog.registerFork(3, 1, 1, "alpha");
    try source_catalog.registerFork(4, 3, 3, "beta");
    try source_catalog.registerDrop(3);
    const encoded = try source_catalog.serialize();
    defer std.testing.allocator.free(encoded);
    _ = try db.transact(db.store_id, try request(&db, 6, .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{.{ .create = .{ .key = catalog.record_key, .value = encoded } }} } }));
    db.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "branches", options);
    defer reopened.close();
    var control = try reopened.snapshot(2, (try reopened.status()).context);
    defer control.deinit();
    var loaded = try catalog.Catalog.deserialize(std.testing.allocator, source_catalog.limits, control.get(catalog.record_key).?);
    defer loaded.deinit();
    try std.testing.expect((try loaded.byId(3)).deleted);
    try std.testing.expectEqual(@as(u64, 3), (try loaded.byId(4)).parent_id);
    var grandchild = try reopened.snapshot(4, (try reopened.status()).context);
    defer grandchild.deinit();
    try std.testing.expectEqualStrings("base", grandchild.get("record").?);
}
