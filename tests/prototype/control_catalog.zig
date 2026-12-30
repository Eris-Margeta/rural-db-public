const std = @import("std");
const rural = @import("rural");
const catalog = rural.control_catalog;
const state = rural.state_engine;
const Database = rural.database.Database;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 8 * 1024 * 1024 }, .state = .{ .max_mutations = 256 } };
fn apply(db: *Database, id: u8, mutations: []const state.Mutation) !void {
    const status = try db.status();
    const branch = try db.branchInfo(2, status.context);
    const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = branch.head, .mutations = mutations } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = status.context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}
const activation = [_]state.Mutation{
    .{ .put = .{ .key = "control/profile", .value = catalog.intent_marker } },
    .{ .create = .{ .key = catalog.intent_key, .value = catalog.intent_value } },
};
fn loaded(a: std.mem.Allocator, db: *Database) !catalog.Catalog {
    var snapshot = try db.snapshot(2, (try db.status()).context);
    defer snapshot.deinit();
    return catalog.load(a, &snapshot, null);
}

test "profile1 and profile2 activation preserve Sky and bootstrap receipts across reopen" {
    for ([_]bool{ false, true }) |configured| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        var open = true;
        defer if (open) db.close();
        try rural.service_profile.bootstrap(&db);
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        try std.testing.expect(!(try loaded(a, &db)).intent_enabled);
        if (configured) {
            const source = try rural.sky_catalog.encodeSource(a, .{ .source_id = "s", .island_id = "i" });
            try apply(&db, 7, &.{ .{ .put = .{ .key = "control/profile", .value = "rural.service-profile/2" } }, .{ .create = .{ .key = "control/source/s", .value = source } } });
        }
        const before = try db.status();
        try apply(&db, 8, &activation);
        try std.testing.expectEqual(before.sequence + 1, (try db.status()).sequence);
        try rural.service_profile.bootstrap(&db);
        const result = try loaded(a, &db);
        try std.testing.expect(result.intent_enabled);
        try std.testing.expectEqual(@as(usize, if (configured) 1 else 0), result.sky.sources.count);
        db.close();
        open = false;
        db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        open = true;
        try rural.service_profile.bootstrap(&db);
        try std.testing.expect((try loaded(a, &db)).intent_enabled);
        try std.testing.expect((try db.receipt(db.store_id, (try db.status()).receipt_epoch, rural.service_profile.fork_request_id, (try db.status()).context)) != null);
    }
}

test "first format-2 configuration preserves both receipts until epoch retirement" {
    const profile = rural.service_profile;
    const hostile_asset = "units\n\x1b\"";
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const original_fork, const original_init = configured: {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try profile.bootstrap(&db);
        const initialized = try db.status();
        const fork = (try db.receipt(db.store_id, 1, profile.fork_request_id, initialized.context)) orelse return error.MissingForkReceipt;
        const init = (try db.receipt(db.store_id, 1, state.profile_init_id, initialized.context)) orelse return error.MissingInitializationReceipt;
        try std.testing.expectEqual(1, (try loaded(a, &db)).sky.profile_version);
        const metric = try rural.sky_catalog.encodeMetric(a, .{
            .id = "total",
            .version = 1,
            .source_metric = "amount",
            .aggregation = .sum,
            .unit = .{ .asset = hostile_asset, .scale = 0 },
        });
        try apply(&db, 7, &.{
            .{ .create = .{ .key = "control/metric/total/1", .value = metric } },
            .{ .put = .{ .key = profile.marker_key, .value = profile.configured_marker } },
        });
        break :configured .{ fork, init };
    };

    const retired_sequence = retired: {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try profile.bootstrap(&db);
        const retained = try db.status();
        try std.testing.expectEqual(1, retained.receipt_floor);
        const fork = (try db.receipt(db.store_id, 1, profile.fork_request_id, retained.context)) orelse return error.MissingForkReceipt;
        const init = (try db.receipt(db.store_id, 1, state.profile_init_id, retained.context)) orelse return error.MissingInitializationReceipt;
        try std.testing.expectEqualDeep(original_fork, fork);
        try std.testing.expectEqualDeep(original_init, init);
        const configured = (try loaded(a, &db)).sky;
        try std.testing.expectEqual(2, configured.profile_version);
        const metric = configured.metrics.get("total", 1) orelse return error.MissingConfiguredMetric;
        const unit = metric.unit orelse return error.MissingConfiguredUnit;
        try std.testing.expect(std.mem.eql(u8, hostile_asset, unit.asset));

        // Seal epoch 1, then retire it in an unpinned store.
        for ([_]u64{ 1, 2 }, 0..) |floor, i| {
            const status = try db.status();
            const command: state.Command = .{ .rotate_receipts = .{ .expected_active = status.receipt_epoch, .new_floor = floor } };
            _ = try db.transact(db.store_id, .{
                .receipt_epoch = status.receipt_epoch,
                .context = status.context,
                .request_id = .{@as(u8, @intCast(20 + i))} ** 16,
                .request_hash = state.Engine.hashCommand(command),
                .command = command,
            });
        }
        try db.validateProfileAnchor();
        const status = try db.status();
        try std.testing.expectEqual(2, status.receipt_floor);
        break :retired status.sequence;
    };

    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try profile.bootstrap(&db);
    try db.validateProfileAnchor();
    const reopened = try db.status();
    try std.testing.expectEqual(retired_sequence, reopened.sequence);
    try std.testing.expectError(error.ReceiptExpired, db.receipt(db.store_id, 1, profile.fork_request_id, reopened.context));
    try std.testing.expectError(error.ReceiptExpired, db.receipt(db.store_id, 1, state.profile_init_id, reopened.context));
}

test "profile3 refuses missing activation unknown namespaces and invalid mandate identity" {
    const cases = [_]struct { key: []const u8, value: []const u8 }{
        .{ .key = catalog.intent_key, .value = "rural.intent-fixtures/2" },
        .{ .key = "control/unknown", .value = "{}" },
        .{ .key = "control/mandate/wrong", .value = "{}" },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        try apply(&db, 7, &.{.{ .put = .{ .key = "control/profile", .value = catalog.intent_marker } }});
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        try std.testing.expectError(error.InvalidCatalog, loaded(arena.allocator(), &db));
        if (!std.mem.eql(u8, case.key, catalog.intent_key)) try apply(&db, 8, &.{.{ .create = .{ .key = catalog.intent_key, .value = catalog.intent_value } }});
        try apply(&db, 9, &.{.{ .create = .{ .key = case.key, .value = case.value } }});
        try std.testing.expectError(error.InvalidCatalog, rural.service_profile.bootstrap(&db));
    }
}

fn allocationRead(a: std.mem.Allocator, db: *Database) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    _ = try loaded(arena.allocator(), db);
}
test "combined catalog retains caller ownership with allocation rollback" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    try apply(&db, 7, &activation);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const encoded = try rural.sky_catalog.encodeSource(arena.allocator(), .{ .source_id = "s", .island_id = "i" });
    try apply(&db, 8, &.{.{ .create = .{ .key = "control/source/s", .value = encoded } }});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationRead, .{&db});
    try std.testing.expect(catalog.isFixture("fixture-a"));
    try std.testing.expect(catalog.isFixture("fixture-b"));
    try std.testing.expect(!catalog.isFixture("owner"));
    try std.testing.expect(!catalog.isFixture("fixture-a "));
}

fn capacityTerms() !rural.intent_mandate.Mandate {
    var value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    value.permitted_actions = "test_credit_transfer";
    value.permitted_evidence = "compass_summary";
    value.resource_ceiling = 1;
    return value;
}

test "combined catalog admits194 records and preserves independent mandate and Sky caps" {
    for ([_]bool{ false, true }) |with_sky| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        try apply(&db, 7, &activation);
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var mutations: std.ArrayList(state.Mutation) = .empty;
        for (0..64) |i| {
            const id: [16]u8 = .{@as(u8, @intCast(i))} ** 16;
            const record: rural.intent_records.MandateRecord = .{ .id = id, .compass_id = .{9} ** 16, .value = try capacityTerms() };
            try mutations.append(a, .{ .create = .{ .key = try rural.intent_records.mandateKey(a, id), .value = try rural.intent_consent.encode(a, .{ .kind = .shared, .mandate = record }) } });
            if (with_sky) {
                const name = try std.fmt.allocPrint(a, "s{d}", .{i});
                try mutations.append(a, .{ .create = .{ .key = try rural.sky_catalog.sourceKey(a, name), .value = try rural.sky_catalog.encodeSource(a, .{ .source_id = name, .island_id = "i" }) } });
                try mutations.append(a, .{ .create = .{ .key = try rural.sky_catalog.metricKey(a, name, 1), .value = try rural.sky_catalog.encodeMetric(a, .{ .id = name, .version = 1, .source_metric = name, .aggregation = .count }) } });
            }
        }
        try apply(&db, 8, mutations.items);
        const result = try loaded(a, &db);
        try std.testing.expectEqual(@as(usize, if (with_sky) 64 else 0), result.sky.sources.count);
        try rural.service_profile.bootstrap(&db);
        const extra: rural.intent_records.MandateRecord = .{ .id = .{99} ** 16, .compass_id = .{9} ** 16, .value = try capacityTerms() };
        try apply(&db, 9, &.{.{ .create = .{ .key = try rural.intent_records.mandateKey(a, extra.id), .value = try rural.intent_consent.encode(a, .{ .kind = .shared, .mandate = extra }) } }});
        try std.testing.expectError(error.InvalidCatalog, loaded(a, &db));
    }
}

test "canonical mandate key identity and atomic activation failures are refused" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    const before = try db.status();
    const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{ activation[0], .{ .create = .{ .key = "control/profile", .value = "collision" } } } } };
    if (db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = before.context, .request_id = .{7} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command })) |_| return error.AcceptedCollision else |_| {}
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try rural.service_profile.bootstrap(&db);
    try apply(&db, 8, &activation);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const record: rural.intent_records.MandateRecord = .{ .id = .{1} ** 16, .compass_id = .{2} ** 16, .value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100) };
    try apply(&db, 9, &.{.{ .create = .{ .key = try rural.intent_records.mandateKey(a, .{3} ** 16), .value = try rural.intent_records.encodeMandate(a, record) } }});
    try std.testing.expectError(error.InvalidCatalog, loaded(a, &db));
}

test "control catalog admits current consent2 and preserves allocation rollback" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    try apply(&db, 7, &activation);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    value.permitted_actions = "test_credit_transfer";
    value.permitted_evidence = "compass_summary";
    value.resource_ceiling = 800;
    value.participants[0] = "fixture-a";
    value.participant_count = 1;
    const old: rural.intent_records.MandateRecord = .{ .id = .{1} ** 16, .compass_id = .{2} ** 16, .value = value };
    var fresh = old;
    fresh.id = .{3} ** 16;
    const legacy = try rural.intent_records.encodeMandate(a, old);
    const current = try rural.intent_consent.encode(a, .{ .kind = .shared, .mandate = fresh });
    try apply(&db, 8, &.{.{ .create = .{ .key = try rural.intent_records.mandateKey(a, fresh.id), .value = current } }});
    try rural.service_profile.bootstrap(&db);
    try std.testing.expect((try loaded(a, &db)).intent_enabled);
    try std.testing.expectError(error.UnsupportedConsentFormat, rural.intent_consent.decode(a, legacy));
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationRead, .{&db});
}

test "wallet profile4 is explicit strict and survives bootstrap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try apply(&db, 7, &activation);
    const bytes = try rural.economy_records.encode(a, try rural.economy_records.init());
    try apply(&db, 8, &.{.{ .create = .{ .key = rural.economy_records.key, .value = bytes } }});
    try std.testing.expectError(error.InvalidCatalog, loaded(a, &db));
    try apply(&db, 9, &.{.{ .put = .{ .key = "control/profile", .value = catalog.wallet_marker } }});
    const result = try loaded(a, &db);
    try std.testing.expect(result.intent_enabled and result.wallet_enabled);
    try std.testing.expectEqual(@as(u8, 4), result.sky.profile_version);
    try rural.service_profile.bootstrap(&db);
    try apply(&db, 10, &.{.{ .put = .{ .key = rural.economy_records.key, .value = "{}" } }});
    try std.testing.expectError(error.InvalidWalletRecord, loaded(a, &db));
}

test "proposal profile5 admits task consent while profile4 refuses standalone and task records" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try apply(&db, 7, &activation);
    try apply(&db, 8, &.{ .{ .put = .{ .key = "control/profile", .value = catalog.wallet_marker } }, .{ .create = .{ .key = rural.economy_records.key, .value = try rural.economy_records.encode(a, try rural.economy_records.init()) } } });
    var value = try rural.intent_mandate.Mandate.init("fixture-a", "personal", 1, 100);
    value.permitted_actions = "local_task_create";
    value.permitted_evidence = "compass_summary";
    value.resource_ceiling = 2;
    const record: rural.intent_records.MandateRecord = .{ .id = .{1} ** 16, .compass_id = .{2} ** 16, .value = value };
    const key = try rural.intent_records.mandateKey(a, record.id);
    try apply(&db, 9, &.{.{ .create = .{ .key = key, .value = try rural.intent_records.encodeMandate(a, record) } }});
    try std.testing.expectError(error.InvalidCatalog, loaded(a, &db));
    try apply(&db, 10, &.{.{ .put = .{ .key = key, .value = try rural.intent_consent.encode(a, .{ .kind = .personal, .mandate = record }) } }});
    try std.testing.expectError(error.InvalidCatalog, loaded(a, &db));
    try apply(&db, 11, &.{.{ .put = .{ .key = "control/profile", .value = catalog.proposal_marker } }});
    const result = try loaded(a, &db);
    try std.testing.expect(result.proposals_enabled and result.wallet_enabled and result.intent_enabled);
    try std.testing.expectEqual(@as(u8, 5), result.sky.profile_version);
    try rural.service_profile.bootstrap(&db);
    const task: rural.intent_proposals.Task = .{ .id = .{3} ** 16, .proposal_id = .{3} ** 16, .owner = "fixture-a", .title = "Orphan", .rationale = "Must be refused" };
    try apply(&db, 12, &.{.{ .create = .{ .key = try rural.intent_proposals.taskKey(a, task.id), .value = try rural.intent_proposals.encodeTask(a, task) } }});
    try std.testing.expectError(error.InvalidProposalRecord, loaded(a, &db));
}


test "control catalog rejects standalone outer mandate and preserves durable records" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "standalone", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    try apply(&db, 7, &activation);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    value.permitted_actions = "test_credit_transfer";
    value.permitted_evidence = "compass_summary";
    value.resource_ceiling = 1;
    value.participants[0] = "fixture-a";
    value.participant_count = 1;
    const old: rural.intent_records.MandateRecord = .{ .id = .{1} ** 16, .compass_id = .{2} ** 16, .value = value };
    const key = try rural.intent_records.mandateKey(a, old.id);
    const bytes = try rural.intent_records.encodeMandate(a, old);
    try apply(&db, 8, &.{.{ .create = .{ .key = key, .value = bytes } }});
    const before = try db.status();
    const journal_before = try tmp.dir.readFileAlloc(std.testing.io, "standalone/journal.log", a, .limited(8 * 1024 * 1024));
    try std.testing.expectError(error.InvalidCatalog, loaded(a, &db));
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts);
    var snapshot = try db.snapshot(2, after.context);
    defer snapshot.deinit();
    try std.testing.expectEqualSlices(u8, bytes, snapshot.get(key).?);
    const journal_after = try tmp.dir.readFileAlloc(std.testing.io, "standalone/journal.log", a, .limited(8 * 1024 * 1024));
    try std.testing.expectEqualSlices(u8, journal_before, journal_after);
}
