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
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{h}) else try a.dupe(u8, "");
    defer a.free(expected);
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"1\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{request_id} ** 16, .lower), expected, operation, arguments,
    });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const io = app.database.io;
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = io, .body = body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (head == null) .query else .command, .principal_id = "owner", .can_write = true });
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

test "public maintained serial publication transfers exact proof only after durable success" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "publication", options); defer db.close();
    var app: App = .{ .database = &db, .session_id = .{17} ** 16 }; defer app.deinitLeases();
    try rural.service_profile.bootstrap(&db);
    try command(&app, 1, 0, "define_schema", definition);
    app.maintained_index = .{ .collection = "notes", .generation = 7,
        .audit_limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 } };
    try command(&app, 2, 3, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"rank\":2}}");
    var audit: secondary.AuditWork = .{};
    var lookup: secondary.LookupWork = .{};
    var query: rural.performance_contract.QueryCounters = .{};
    app.index_work = &audit; app.index_lookup_work = &lookup; app.index_query_work = &query;
    try literal(&app, 200, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]", "b", 2);
    try std.testing.expect(audit.map_visits != 0);
    try command(&app, 3, 4, "replace", "{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"1\",\"body\":{\"rank\":8}}");
    audit = .{}; lookup = .{}; query = .{};
    try literal(&app, 201, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8}]", "b", 8);
    // Proof reuse excludes admission; data lookup still reads one candidate.
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);
    try std.testing.expectEqual(@as(usize, 1), query.visited_keys);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
}

const Engine = rural.state_engine.Engine;
const Snapshot = rural.state_engine.Snapshot;
const Request = rural.state_engine.Request;
const Custody = rural.index_custody;
const GroupOwner = struct {
    store: Custody.Store = .{},
    scope: Custody.Scope,
    selected: rural.documents.MaintainedIndex,
    lowered: ?Custody.Lowered = null,
    publishes: usize = 0,
    cancels: usize = 0,
    fn prepare(raw: *anyopaque, before: *const Engine, after: *const Engine, request: *const Request) !?rural.database.PublicationCandidate {
        const self: *GroupOwner = @ptrCast(@alignCast(raw));
        var old = try before.snapshot(1); defer old.deinit();
        var next = try after.snapshot(1); defer next.deinit();
        const candidate = try self.store.prepareSuccessor(a, std.testing.io, &old, &next, self.selected, self.scope,
            self.lowered orelse return error.InvalidRequest, request, null);
        return if (candidate) |token| .{ .context = token.context, .nonce = token.nonce } else null;
    }
    fn publish(raw: *anyopaque, token: ?rural.database.PublicationCandidate) void {
        const self: *GroupOwner = @ptrCast(@alignCast(raw));
        if (token) |value| {
            if (self.store.publish(std.testing.io, .{ .context = value.context, .nonce = value.nonce })) self.publishes += 1;
        }
    }
    fn cancel(raw: *anyopaque, token: ?rural.database.PublicationCandidate) void {
        const self: *GroupOwner = @ptrCast(@alignCast(raw));
        if (token) |value| {
            if (self.store.cancel(std.testing.io, .{ .context = value.context, .nonce = value.nonce })) self.cancels += 1;
        }
    }
    fn observer(self: *GroupOwner) rural.database.PublicationObserver {
        return .{ .context = self, .prepare = prepare, .publish = publish, .cancel = cancel };
    }
};
const GroupEdit = struct {
    owner: *GroupOwner,
    id: u8,
    revision: u64,
    body: []const u8,
    fn lower(raw: ?*anyopaque, allocator: std.mem.Allocator, staged: *const Engine, _: []const u8) !rural.database.commit_group.Decision {
        const self: *GroupEdit = @ptrCast(@alignCast(raw.?));
        var snapshot = try staged.snapshot(1); defer snapshot.deinit();
        const schema_value: rural.document_schema.Definition = .{ .id = "note", .version = 1,
            .fields = &.{.{ .name = "rank", .primitive = .integer, .required = true, .unique = true }} };
        const command_value = try rural.documents.lowerMaintainedBatch(allocator, &snapshot, options.state, &.{.{
            .mode = .replace, .write = .{ .request_id = .{self.id} ** 16, .branch_id = 1, .expected_head = snapshot.head,
                .expected_revision = self.revision, .collection = "notes", .id = "b", .schema = schema_value,
                .owner_id = "owner", .scope_id = "scope", .body_json = self.body },
        }}, self.owner.selected);
        const hash = Engine.hashCommand(command_value);
        self.owner.lowered = .{ .command_hash = hash, .before_nonce = snapshot.root_nonce, .branch = 1 };
        return .{ .request = .{ .receipt_epoch = 1, .context = staged.currentContext(), .request_id = .{self.id} ** 16,
            .request_hash = hash, .command = command_value } };
    }
    fn member(self: *GroupEdit) rural.database.commit_group.Member { return .{ .context = self, .payload = "literal", .prepare = lower }; }
};

test "real maintained group publishes only the final exact private successor" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "group-publication", options); defer db.close();
    var app: App = .{ .database = &db, .session_id = .{18} ** 16 }; defer app.deinitLeases();
    try rural.service_profile.bootstrap(&db);
    try command(&app, 1, 0, "define_schema", definition);
    const selected: rural.documents.MaintainedIndex = .{ .collection = "notes", .generation = 7,
        .audit_limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 } };
    app.maintained_index = selected;
    try command(&app, 2, 3, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"rank\":2}}");
    var owner: GroupOwner = .{ .scope = .{ .store_id = db.store_id, .open_id = 1, .authority = .{5} ** 32 }, .selected = selected };
    defer owner.store.deinit();
    var initial = try db.snapshot(1, (try db.status()).context); defer initial.deinit();
    var borrow = try owner.store.acquire(a, std.testing.io, &initial, selected, owner.scope, null); borrow.deinit();
    var first: GroupEdit = .{ .owner = &owner, .id = 31, .revision = 1, .body = "{\"rank\":8}" };
    var second: GroupEdit = .{ .owner = &owner, .id = 32, .revision = 2, .body = "{\"rank\":9}" };
    var result = try db.transactGroupObserved(db.store_id, &.{ first.member(), second.member() }, null, owner.observer()); defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), result.stats.accepted);
    try std.testing.expectEqual(@as(usize, 1), owner.publishes);
    try std.testing.expectEqual(@as(usize, 1), owner.cancels);
    var after = try db.snapshot(1, (try db.status()).context); defer after.deinit();
    var audit: secondary.AuditWork = .{};
    var final = try owner.store.acquire(a, std.testing.io, &after, selected, owner.scope, &audit); defer final.deinit();
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const hit = (try final.proof.lookup(arena.allocator(), "rank", .{ .integer = 9 }, 1024)).?;
    const decoded_hit = try rural.document.decode(arena.allocator(), hit.value);
    try std.testing.expectEqualStrings("b", decoded_hit.header.id);
    try std.testing.expect((try final.proof.lookup(arena.allocator(), "rank", .{ .integer = 8 }, 1024)) == null);
}

const UnknownSync = struct {
    var target: ?std.Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        if (target) |handle| if (file.handle == handle) return error.InputOutput;
    }
};

test "unknown group sync cancels the private maintained proof without publishing trust" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = UnknownSync.sync;
    const fault_io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(a, fault_io, tmp.dir, "unknown-publication", options); defer db.close();
    var app: App = .{ .database = &db, .session_id = .{19} ** 16 }; defer app.deinitLeases();
    try rural.service_profile.bootstrap(&db);
    try command(&app, 1, 0, "define_schema", definition);
    const selected: rural.documents.MaintainedIndex = .{ .collection = "notes", .generation = 7,
        .audit_limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 } };
    app.maintained_index = selected;
    try command(&app, 2, 3, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"rank\":2}}");
    var owner: GroupOwner = .{ .scope = .{ .store_id = db.store_id, .open_id = 1, .authority = .{5} ** 32 }, .selected = selected };
    defer owner.store.deinit();
    var initial = try db.snapshot(1, (try db.status()).context); defer initial.deinit();
    var borrow = try owner.store.acquire(a, std.testing.io, &initial, selected, owner.scope, null); borrow.deinit();
    const initial_budget = owner.store.definition_bytes;
    var edit: GroupEdit = .{ .owner = &owner, .id = 41, .revision = 1, .body = "{\"rank\":8}" };
    UnknownSync.target = db.backend.wal.journal.file.handle;
    defer UnknownSync.target = null;
    var result = try db.transactGroupObserved(db.store_id, &.{edit.member()}, null, owner.observer()); defer result.deinit();
    UnknownSync.target = null;
    try std.testing.expectEqual(@as(usize, 1), result.stats.unknown);
    try std.testing.expect(result.outcomes[0] == .unknown);
    try std.testing.expectEqual(@as(usize, 0), owner.publishes);
    try std.testing.expectEqual(@as(usize, 1), owner.cancels);
    try std.testing.expectEqual(initial_budget, owner.store.definition_bytes);
    try std.testing.expectEqual(@as(usize, 0), owner.store.active);
    try std.testing.expect(db.recovery_required);
    var audit: secondary.AuditWork = .{};
    var old = try owner.store.acquire(a, std.testing.io, &initial, selected, owner.scope, &audit); defer old.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const literal_old = (try old.proof.lookup(arena.allocator(), "rank", .{ .integer = 2 }, 1024)).?;
    const decoded_old = try rural.document.decode(arena.allocator(), literal_old.value);
    try std.testing.expectEqualStrings("b", decoded_old.header.id);
    try std.testing.expect((try old.proof.lookup(arena.allocator(), "rank", .{ .integer = 8 }, 1024)) == null);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
}
