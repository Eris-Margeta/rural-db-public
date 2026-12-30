//! Actual Application equality reads and visible whole-operation admission work.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const secondary = rural.document_index.secondary;
const a = std.testing.allocator;
const Reply = std.json.Parsed(std.json.Value);
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
    .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
        .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 },
};
const definition = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true,\"unique\":true}]}}";
fn send(app: *App, request_id: u8, head: ?u64, operation: []const u8, arguments: []const u8) !Reply {
    return sendAuthority(app, request_id, head, operation, arguments, true);
}
fn sendAuthority(app: *App, request_id: u8, head: ?u64, operation: []const u8, arguments: []const u8, can_write: bool) !Reply {
    return sendBranch(app, request_id, 1, head, operation, arguments, can_write);
}
fn sendBranch(app: *App, request_id: u8, branch: u64, head: ?u64, operation: []const u8, arguments: []const u8, can_write: bool) !Reply {
    const selected_status = try app.database.status();
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{h}) else try a.dupe(u8, "");
    defer a.free(expected);
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), selected_status.receipt_epoch, std.fmt.bytesToHex([_]u8{request_id} ** 16, .lower), branch, expected, operation, arguments,
    });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const io = app.database.io;
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = io, .body = body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (head == null) .query else .command, .principal_id = "owner", .can_write = can_write });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
fn ok(reply: *const Reply) !void {
    if (!reply.value.object.get("ok").?.bool) std.debug.print("Selective custody refusal: {s}\n", .{reply.value.object.get("error").?.object.get("code").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn command(app: *App, id: u8, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try send(app, id, head, operation, args);
    defer reply.deinit();
    try ok(&reply);
}
fn literal(app: *App, request_id: u8, predicates: []const u8, expected_id: ?[]const u8, rank: i64) !void {
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"predicates\":{s}}}", .{predicates});
    defer a.free(args);
    const reply = try send(app, request_id, null, "query", args);
    defer reply.deinit();
    try ok(&reply);
    const rows = reply.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, if (expected_id == null) 0 else 1), rows.len);
    if (expected_id) |id| {
        try std.testing.expectEqualStrings(id, rows[0].object.get("id").?.string);
        try std.testing.expectEqual(rank, try rural.document_schema.integerValue(rows[0].object.get("body").?.object.get("rank").?));
    }
}

// Trusted embedding seed is explicit; this test qualifies public reads only.
fn seedNative(db: *Database, count: usize) !void {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const owned = arena.allocator();
    const schema_value: rural.document_schema.Definition = .{ .id = "note", .version = 1,
        .fields = &.{.{ .name = "rank", .primitive = .integer, .required = true, .unique = true }} };
    var mutations = std.array_list.Managed(rural.state_engine.Mutation).init(owned);
    try mutations.append(.{ .create = .{ .key = try rural.schema_catalog.key(owned, "notes"),
        .value = try rural.schema_catalog.encode(owned, schema_value) } });
    for (0..count) |i| {
        const id = [_]u8{@intCast('a' + i)};
        var object: std.json.ObjectMap = .empty;
        try object.put(owned, "rank", .{ .integer = @intCast(i + 1) });
        try mutations.append(.{ .create = .{ .key = try rural.document.key(owned, "notes", &id),
            .value = try rural.document.encode(owned, .{ .id = &id, .collection = "notes", .schema_id = "note", .schema_version = 1,
                .revision = 1, .owner_id = "owner", .scope_id = "scope" }, .{ .object = object }) } });
        try mutations.append(.{ .create = .{ .key = try secondary.generationEntryKey(owned, 7, "notes", "rank", .{ .integer = @intCast(i + 1) }, &id), .value = "" } });
    }
    var offset: usize = 0;
    var batch_id: u8 = 41;
    while (offset < mutations.items.len) {
        const status = try db.status();
        const head = (try db.branchInfo(1, status.context)).head;
        const end = if (offset == 0) 1 else @min(offset + 8, mutations.items.len);
        const lowered: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations.items[offset..end] } };
        _ = try db.transact(status.store_id, .{ .receipt_epoch = 1, .context = status.context, .request_id = .{batch_id} ** 16,
            .request_hash = rural.state_engine.Engine.hashCommand(lowered), .command = lowered });
        offset = end; batch_id += 1;
    }
}


// Acceptance fixture only. Execution waits for independently reviewed profile
// ceilings. Fixture keys, reused raw bytes, client reply backing and tmpDir are
// external; every Database/Application-owned allocation uses the counted owner.
fn recordPhase(db: *Database, label: []const u8) !void {
    const status = try db.status();
    const owner = db.backend.paged;
    const budget = db.native_budget.?;
    std.debug.print("composed phase={s} seq={d} rows={d} file={d} fixed={d} dynamic={d} scratch={d} peak={d} requested_reads={d} requested_writes={d} reserved_reads={d} reserved_writes={d}\n", .{
        label, status.sequence, owner.current.?.recordCount(), owner.current.?.fileBytes(), budget.fixed, budget.dynamic, budget.scratch,
        budget.peak, owner.provider.read_bytes, owner.provider.write_bytes, owner.reads_reserved, owner.writes_reserved });
}
fn rotatePublic(app: *App, id: u8, epoch: u64, floor: u64) !void {
    const status = try app.database.status();
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"receipt_rotate\",\"arguments\":{{\"expected_active\":\"{d}\",\"new_floor\":\"{d}\"}}}}", .{
        std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), epoch,
        std.fmt.bytesToHex([_]u8{id} ** 16, .lower), epoch, floor }); defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const raw = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = app.database.io, .body = body, .route = .command,
        .principal_id = "owner", .can_write = true, .can_control_receipts = true,
        .deadline = std.Io.Clock.Timestamp.fromNow(app.database.io, .{ .clock = .awake, .raw = .fromSeconds(10) }) });
    var parsed = try std.json.parseFromSlice(std.json.Value, a, raw.body, .{ .allocate = .alloc_always }); defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("ok").?.bool);
}
test "composed native four MiB canonical corpus preserves public custody fork retirement and reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup(); const io = std.testing.io;
    try tmp.dir.createDir(io, "composed", .fromMode(0o700));
    // Root-approved candidate ceilings; execution also requires exact closure review.
    var native_options: rural.native_backend.Options = .{ .mode = .create, .store_id = .{151} ** 16, .incarnation = .{152} ** 16,
        .receipt_cap = 128, .limits = .{ .max_file_bytes = 24 * 1024 * 1024, .max_write_bytes = 24 * 1024 * 1024 },
        .max_total_read_bytes = 2 * 1024 * 1024 * 1024, .max_total_write_bytes = 768 * 1024 * 1024 };
    var db = try Database.openNative(a, io, tmp.dir, "composed", native_options);
    var live = true; defer if (live) db.closeChecked() catch {};
    try rural.service_profile.bootstrap(&db); try recordPhase(&db, "bootstrap");
    try seedNative(&db, 4); try recordPhase(&db, "schema-index-seed");
    var old = try db.nativeRead(1); var old_live = true; defer if (old_live) old.deinit();
    const raw_bytes = [_]u8{'x'} ** 8192;
    for (0..64) |batch| {
        var keys: [8][8]u8 = undefined; var effects: [8]rural.state_engine.Mutation = undefined;
        for (&keys, &effects, 0..) |*key, *effect, item| {
            _ = try std.fmt.bufPrint(key, "raw{d:0>5}", .{batch * 8 + item});
            effect.* = .{ .create = .{ .key = key, .value = &raw_bytes } };
        }
        const status = try db.status(); const branch = try db.branchInfo(1, status.context);
        const lowered: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = branch.head, .mutations = &effects } };
        _ = try db.transact(status.store_id, .{ .receipt_epoch = 1, .context = status.context,
            .request_id = .{@as(u8, @intCast(80 + batch))} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(lowered), .command = lowered });
        try recordPhase(&db, "raw-eight");
    }
    var point: [8192]u8 = undefined;
    try std.testing.expect((try (rural.read_view.Source{ .disk = &old.view }).getInto("raw00000", &point, null)) == null);
    old.deinit(); old_live = false;
    var app: App = .{ .database = &db, .session_id = .{153} ** 16 }; defer app.deinitLeases();
    app.maintained_index = .{ .collection = "notes", .generation = 7, .audit_limits = secondary.native_admission_limits };
    var audit: secondary.AuditWork = .{}; var lookup: secondary.LookupWork = .{}; var query: rural.performance_contract.QueryCounters = .{};
    app.index_work = &audit; app.index_lookup_work = &lookup; app.index_query_work = &query;
    try literal(&app, 200, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]", "b", 2);
    try std.testing.expectEqual(@as(usize, 521), audit.map_visits);
    audit = .{};
    try literal(&app, 201, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]", "b", 2);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    const opened_feed = try send(&app, 218, null, "collection_feed_open", "{\"collection\":\"notes\"}"); defer opened_feed.deinit(); try ok(&opened_feed);
    const opened_result = opened_feed.value.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize, 4), opened_result.get("documents").?.array.items.len);
    try std.testing.expectEqualStrings("68", opened_result.get("sequence").?.string);
    const before = try db.branchInfo(1, (try db.status()).context);
    try command(&app, 202, before.head, "replace", "{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"1\",\"body\":{\"rank\":8}}");
    audit = .{}; try literal(&app, 203, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8}]", "b", 8);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    audit = .{}; lookup = .{}; query = .{};
    try literal(&app, 216, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":99}]", null, 0);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    try std.testing.expectEqual(@as(usize, 0), lookup.document_gets);
    audit = .{}; lookup = .{}; query = .{};
    try literal(&app, 217, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8},{\"field\":\"rank\",\"operator\":\"lt\",\"value\":5}]", null, 0);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);
    for ([_][]const u8{"{\"operator\":\"count\"}", "{\"operator\":\"sum\",\"field\":\"rank\"}", "{\"operator\":\"group_count\",\"field\":\"rank\"}"}, 0..) |aggregate, index| {
        const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"aggregate\":{s}}}", .{aggregate}); defer a.free(args);
        const reply = try send(&app, @intCast(204 + index), null, "query", args); defer reply.deinit(); try ok(&reply);
        const result = reply.value.object.get("result").?.object;
        if (index == 0) try std.testing.expectEqualStrings("4", result.get("count").?.string)
        else if (index == 1) try std.testing.expectEqualStrings("16", result.get("sum").?.string)
        else {
            const groups = result.get("groups").?.array.items;
            try std.testing.expectEqual(@as(usize, 4), groups.len);
            for (groups, [_][]const u8{"1", "3", "4", "8"}) |group, rank| {
                try std.testing.expectEqualStrings(rank, group.object.get("key").?.object.get("value").?.string);
                try std.testing.expectEqualStrings("1", group.object.get("count").?.string);
            }
        }
    }
    const change_args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"cursor\":\"{s}\"}}", .{opened_result.get("cursor").?.string}); defer a.free(change_args);
    const changed = try send(&app, 219, null, "collection_feed_poll", change_args); defer changed.deinit(); try ok(&changed);
    const transactions = changed.value.object.get("result").?.object.get("transactions").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), transactions.len);
    try std.testing.expectEqualStrings("69", transactions[0].object.get("sequence").?.string);
    const changes = transactions[0].object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), changes.len);
    try std.testing.expectEqualStrings("b", changes[0].object.get("id").?.string);
    try std.testing.expectEqual(@as(i64, 8), try rural.document_schema.integerValue(changes[0].object.get("body").?.object.get("rank").?));
    try recordPhase(&db, "public-maintained-aggregates");
    app.deinitLeases();
    try command(&app, 207, (try db.branchInfo(1, (try db.status()).context)).head, "fork", "{\"target_branch_id\":\"3\"}");
    try recordPhase(&db, "public-fork");
    try command(&app, 208, (try db.branchInfo(1, (try db.status()).context)).head, "replace", "{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"2\",\"body\":{\"rank\":9}}");
    try literal(&app, 209, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":9}]", "b", 9);
    const child = try sendBranch(&app, 210, 3, null, "query", "{\"collection\":\"notes\",\"predicates\":[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8}]}", true); defer child.deinit(); try ok(&child);
    const child_rows = child.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), child_rows.len);
    try std.testing.expectEqualStrings("b", child_rows[0].object.get("id").?.string);
    try std.testing.expectEqual(@as(i64, 8), try rural.document_schema.integerValue(child_rows[0].object.get("body").?.object.get("rank").?));
    app.deinitLeases(); try rotatePublic(&app, 211, 1, 1);
    try std.testing.expectEqual(@as(u64, 1772), db.backend.paged.current.?.recordCount());
    try recordPhase(&db, "pre-retirement-maximum");
    try rotatePublic(&app, 212, 2, 2);
    try std.testing.expectEqual(@as(u64, 73), (try db.status()).sequence);
    try std.testing.expectEqual(@as(u64, 1047), db.backend.paged.current.?.recordCount());
    try recordPhase(&db, "retired");
    try std.testing.expectEqual(@as(u64, 71), (try db.branchInfo(1, (try db.status()).context)).head);
    try std.testing.expectEqual(@as(u64, 70), (try db.branchInfo(3, (try db.status()).context)).head);
    try db.backend.paged.compact((try db.status()).context); try db.backend.paged.reclaim();
    try recordPhase(&db, "compact");
    try std.testing.expect(db.backend.paged.provider.read_bytes <= 2 * 1024 * 1024 * 1024);
    try std.testing.expect(db.backend.paged.provider.write_bytes <= 768 * 1024 * 1024);
    const first_reads = db.backend.paged.provider.read_bytes;
    const first_writes = db.backend.paged.provider.write_bytes;
    const first_reserved_reads = db.backend.paged.reads_reserved;
    const first_reserved_writes = db.backend.paged.writes_reserved;
    const peak = db.native_budget.?.peak; try std.testing.expect(peak <= 1024 * 1024);
    app.deinitLeases(); live = false; try db.closeChecked();
    // The same proof ledger spans both owners; reopen receives only remaining
    // actual provider-request ceilings. Reservations are reported separately.
    native_options.max_total_read_bytes -= first_reads;
    native_options.max_total_write_bytes -= first_writes;
    native_options.mode = .existing; db = try Database.openNative(a, io, tmp.dir, "composed", native_options); live = true;
    var reopened = try db.nativeRead(1); var reopened_live = true; defer if (reopened_live) reopened.deinit();
    const entry = (try (rural.read_view.Source{ .disk = &reopened.view }).getInto("raw00511", &point, null)).?;
    try std.testing.expectEqualSlices(u8, &raw_bytes, entry.value);
    reopened.deinit(); reopened_live = false;
    try literal(&app, 213, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":9}]", "b", 9);
    const recovered = try db.status();
    try std.testing.expectEqual(@as(u64, 73), recovered.sequence);
    try std.testing.expectEqual(@as(u64, 73), recovered.receipt_sequence_floor);
    try std.testing.expectEqual(@as(u64, 3), recovered.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 2), recovered.receipt_floor);
    try std.testing.expectEqual(@as(usize, 1), recovered.receipts);
    try std.testing.expectEqual(@as(u64, 1047), db.backend.paged.current.?.recordCount());
    try std.testing.expect(db.native_budget.?.peak <= 1024 * 1024);
    const snapshot = try send(&app, 214, null, "collection_feed_open", "{\"collection\":\"notes\"}"); defer snapshot.deinit(); try ok(&snapshot);
    const feed = snapshot.value.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize, 4), feed.get("documents").?.array.items.len);
    try std.testing.expectEqualStrings("73", feed.get("sequence").?.string);
    const poll_args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"cursor\":\"{s}\"}}", .{feed.get("cursor").?.string}); defer a.free(poll_args);
    const poll = try send(&app, 215, null, "collection_feed_poll", poll_args); defer poll.deinit(); try ok(&poll);
    try std.testing.expectEqual(@as(usize, 0), poll.value.object.get("result").?.object.get("transactions").?.array.items.len);
    try std.testing.expect(db.native_budget.?.peak <= 1024 * 1024);
    const total_reads = first_reads + db.backend.paged.provider.read_bytes;
    const total_writes = first_writes + db.backend.paged.provider.write_bytes;
    try std.testing.expect(total_reads <= 2 * 1024 * 1024 * 1024);
    try std.testing.expect(total_writes <= 768 * 1024 * 1024);
    std.debug.print("composed totals requested_reads={d} requested_writes={d} reservations_reads={d} reservations_writes={d} first_peak={d} second_peak={d} full_scan_allowance=17 probe_allowance=1024 max_data_generations=3 live_data_file_ceiling={d}\n", .{
        total_reads, total_writes, first_reserved_reads + db.backend.paged.reads_reserved, first_reserved_writes + db.backend.paged.writes_reserved,
        peak, db.native_budget.?.peak, @as(u64, 72 * 1024 * 1024) });
    try recordPhase(&db, "reopen");
    app.deinitLeases(); live = false; try db.closeChecked();
    try std.testing.expect(db.native_budget == null);
}
