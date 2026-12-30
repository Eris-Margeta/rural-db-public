//! Bounded P24 acceptance scenarios. Native evidence is recorded separately;
//! this suite verifies durable V01 CRUD/reopen, V04 branch isolation, V05
//! intake accept/duplicate/exact analytics, V06 Compass/plan/mandate privacy
//! and revocation, V07 TEST_CREDIT conservation, V08 backup/restore, V09 five
//! Oracle MCP queries, and V10 local-only offline workflow (no model/MCP/
//! registry). Native-window walkthrough remains separate evidence.
const std = @import("std");
const rural = @import("rural");

const definition = rural.document_schema.Definition{
    .id = "scenario-record",
    .version = 1,
    .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .unique = true, .max_len = 80 }},
};

fn write(request_byte: u8, head: u64, collection: []const u8, id: []const u8, title: []const u8) rural.documents.Write {
    return .{ .request_id = .{request_byte} ** 16, .branch_id = 1, .expected_head = head, .collection = collection, .id = id, .schema = definition, .owner_id = "local-owner", .scope_id = "main-floor", .body_json = title };
}

fn documentNamespace(status: rural.database.Status) rural.documents.Namespace {
    return .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
}

test "scenarios: V01 durable ordinary CRUD and relation receipts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var database = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "scenarios", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer database.close();
    var service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &database);
    const namespace = documentNamespace(try database.status());
    const project = try service.create(namespace, write(1, 0, "projects", "project", "{\"title\":\"Project\"}"));
    try std.testing.expectEqual(@as(u64, 1), project.receipt.head);
    const task = try service.create(namespace, write(2, 1, "tasks", "task", "{\"title\":\"Task\"}"));
    try std.testing.expectEqual(@as(u64, 2), task.receipt.head);
    const note = try service.create(namespace, write(3, 2, "notes", "note", "{\"title\":\"Note\"}"));
    try std.testing.expectEqual(@as(u64, 3), note.receipt.head);
    const edge = try service.createRelation(namespace, .{4} ** 16, 1, 3, .{ .id = "project-task", .from = "document/projects/project", .to = "document/tasks/task", .kind = "contains" });
    try std.testing.expectEqual(@as(u64, 4), edge.head);
    const edited = try service.replace(namespace, .{ .request_id = .{5} ** 16, .branch_id = 1, .expected_head = 4, .expected_revision = 1, .collection = "tasks", .id = "task", .schema = definition, .owner_id = "local-owner", .scope_id = "main-floor", .body_json = "{\"title\":\"Edited task\"}" });
    try std.testing.expectEqual(@as(u64, 5), edited.receipt.head);
    const deleted = try service.delete(namespace, .{ .request_id = .{6} ** 16, .branch_id = 1, .expected_head = 5, .expected_revision = 1, .collection = "notes", .id = "note", .schema = definition, .owner_id = "local-owner", .scope_id = "main-floor", .body_json = "{\"title\":\"Deleted note\"}" });
    try std.testing.expectEqual(@as(u64, 6), deleted.receipt.head);
    var visible_notes = std.array_list.Managed([]u8).init(std.testing.allocator);
    defer {
        for (visible_notes.items) |item| std.testing.allocator.free(item);
        visible_notes.deinit();
    }
    try service.list(1, "notes", &visible_notes);
    try std.testing.expectEqual(@as(usize, 0), visible_notes.items.len);
    const stored = (try service.get(1, "tasks", "task")).?;
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.indexOf(u8, stored, "Edited task") != null);
}

test "scenarios: V03 schema fields compose portable controls and disable unknown critical semantics" {
    const supported = rural.document_schema.Definition{
        .id = "garden-observation",
        .version = 1,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true, .max_len = 80 },
            .{ .name = "minutes", .primitive = .integer, .min = 0 },
            .{ .name = "details", .primitive = .object },
        },
    };
    const specs = [_]rural.visual_forms.FieldSpec{
        .{ .field = supported.fields[0], .role = .title },
        .{ .field = supported.fields[1], .role = .quantity },
        .{ .field = supported.fields[2] },
    };
    var controls: [specs.len]rural.visual_forms.Control = undefined;
    const composed = rural.visual_inspector.controls(&specs, &controls);
    try std.testing.expectEqual(@as(usize, 3), composed.len);
    try std.testing.expectEqual(rural.visual_forms.Editor.text, composed[0].editor);
    try std.testing.expectEqual(rural.visual_forms.Editor.integer, composed[1].editor);
    try std.testing.expectEqual(rural.visual_forms.Editor.structured, composed[2].editor);
    for (composed) |control| try std.testing.expect(control.writable);

    const blocked = rural.visual_forms.compose(.{
        .field = .{ .name = "dispatch-policy", .primitive = .string, .required = true },
        .critical = true,
    });
    try std.testing.expectEqual(rural.visual_forms.Editor.disabled, blocked.editor);
    try std.testing.expect(!blocked.writable);
    try std.testing.expectEqualStrings("unsupported critical semantic role", blocked.reason.?);
}

test "scenarios: V01 durable state survives reopen after edit and tombstone" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var database = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "scenarios-reopen", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
        defer database.close();
        var service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &database);
        const namespace = documentNamespace(try database.status());
        _ = try service.create(namespace, write(1, 0, "projects", "project", "{\"title\":\"Project\"}"));
        _ = try service.create(namespace, write(2, 1, "tasks", "task", "{\"title\":\"Task\"}"));
        _ = try service.create(namespace, write(3, 2, "notes", "note", "{\"title\":\"Note\"}"));
        _ = try service.replace(namespace, .{ .request_id = .{5} ** 16, .branch_id = 1, .expected_head = 3, .expected_revision = 1, .collection = "tasks", .id = "task", .schema = definition, .owner_id = "local-owner", .scope_id = "main-floor", .body_json = "{\"title\":\"Edited task\"}" });
        _ = try service.delete(namespace, .{ .request_id = .{6} ** 16, .branch_id = 1, .expected_head = 4, .expected_revision = 1, .collection = "notes", .id = "note", .schema = definition, .owner_id = "local-owner", .scope_id = "main-floor", .body_json = "{\"title\":\"Deleted note\"}" });
    }
    var reopened = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "scenarios-reopen", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer reopened.close();
    var service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &reopened);
    const stored = (try service.get(1, "tasks", "task")).?;
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.indexOf(u8, stored, "Edited task") != null);
    var visible_notes = std.array_list.Managed([]u8).init(std.testing.allocator);
    defer {
        for (visible_notes.items) |item| std.testing.allocator.free(item);
        visible_notes.deinit();
    }
    try service.list(1, "notes", &visible_notes);
    try std.testing.expectEqual(@as(usize, 0), visible_notes.items.len);
    const status = try reopened.status();
    try std.testing.expectEqual(@as(u64, 5), status.sequence);
    var snapshot = try reopened.snapshot(1, status.context);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const note = try rural.document.decode(arena.allocator(), snapshot.get("document/notes/note") orelse return error.MissingTombstone);
    try std.testing.expect(rural.document.matchesAddress(note.header, "notes", "note"));
    try std.testing.expect(note.header.deleted);
    try std.testing.expectEqual(@as(u64, 2), note.header.revision);
    const title = note.body.object.get("title") orelse return error.MissingTitle;
    try std.testing.expect(title == .string and std.mem.eql(u8, title.string, "Note"));
}

test "scenarios: V04 child grandchild isolation after parent drop and stale head refusal" {
    const Database = rural.database.Database;
    const catalog = rural.branch_catalog;
    const state = rural.state_engine;
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

    const request = struct {
        fn call(db: *Database, id: u8, command: state.Command) !state.Request {
            const status = try db.status();
            return .{
                .receipt_epoch = status.receipt_epoch,
                .context = status.context,
                .request_id = .{id} ** 16,
                .request_hash = state.Engine.hashCommand(command),
                .command = command,
            };
        }
    }.call;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "scenarios-v04", options);
    defer db.close();

    _ = try db.transact((try db.status()).store_id, try request(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "base" } }} } }));
    _ = try db.transact((try db.status()).store_id, try request(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } }));
    _ = try db.transact((try db.status()).store_id, try request(&db, 3, .{ .fork = .{ .source_branch_id = 3, .target_branch_id = 4, .expected_source_head = 2 } }));
    _ = try db.transact((try db.status()).store_id, try request(&db, 4, .{ .batch = .{ .branch_id = 3, .expected_head = 2, .mutations = &.{.{ .put = .{ .key = "record", .value = "child-edit" } }} } }));
    _ = try db.transact((try db.status()).store_id, try request(&db, 5, .{ .batch = .{ .branch_id = 4, .expected_head = 3, .mutations = &.{.{ .put = .{ .key = "record", .value = "grandchild-edit" } }} } }));
    _ = try db.transact((try db.status()).store_id, try request(&db, 6, .{ .drop = .{ .branch_id = 3, .expected_head = 4 } }));

    var main_snap = try db.snapshot(1, (try db.status()).context);
    defer main_snap.deinit();
    try std.testing.expectEqualStrings("base", main_snap.get("record").?);

    var grandchild = try db.snapshot(4, (try db.status()).context);
    defer grandchild.deinit();
    try std.testing.expectEqualStrings("grandchild-edit", grandchild.get("record").?);

    const before = (try db.status()).sequence;
    try std.testing.expectError(error.HeadConflict, db.transact((try db.status()).store_id, try request(&db, 7, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 5, .expected_source_head = 0 } })));
    try std.testing.expectEqual(before, (try db.status()).sequence);

    var branches = try catalog.Catalog.init(std.testing.allocator, .{ .max_live = 8, .max_lifetime = 12, .max_depth = 4 });
    defer branches.deinit();
    try branches.registerMain("main");
    try branches.registerFork(3, 1, 1, "child");
    try branches.registerFork(4, 3, 2, "grandchild");
    try branches.registerDrop(3);
    try std.testing.expect((try branches.byId(3)).deleted);
    try std.testing.expectEqual(@as(u64, 3), (try branches.byId(4)).parent_id);
    try std.testing.expect(!(try branches.byId(4)).deleted);
}

test "scenarios: V07 TEST_CREDIT reserve 8.00 capture 2.50 release 5.50 and lost-reply hold" {
    const ledger = rural.economy_ledger;
    const intent = rural.economy_intent;
    const simulator = rural.economy_simulator;

    var book: ledger.Ledger = .{};
    try book.addAccount("fixture-issuer", 10_000);
    try book.addAccount("garden", 0);
    try book.fundFixture(ledger.control_branch_id, "fund-garden", "fixture-issuer", "garden", 1_000);
    const before = try book.totalBalance();
    var intents: intent.Store = .{};
    _ = try intents.reserve(&book, ledger.control_branch_id, "intent-v07-000000000000000000000001", "garden", "fixture-issuer", 800);
    try std.testing.expectEqual(@as(i64, 200), book.find("garden").?.available());
    _ = try intents.capture(&book, ledger.control_branch_id, "capture-v07-0001", "intent-v07-000000000000000000000001", 250);
    _ = try intents.release(&book, ledger.control_branch_id, "release-v07-0001", "intent-v07-000000000000000000000001", 550);
    try std.testing.expectEqual(@as(i64, 750), book.find("garden").?.balance);
    try std.testing.expectEqual(@as(i64, 0), book.find("garden").?.held);
    try std.testing.expectEqual(before, try book.totalBalance());

    // Lost-reply path on a fresh ledger: reservation remains held; restart
    // reconciliation does not dispatch a second effect (ACCEPTANCE V07 clause).
    var lost_book: ledger.Ledger = .{};
    try lost_book.addAccount("fixture-issuer", 10_000);
    try lost_book.addAccount("garden", 0);
    try lost_book.fundFixture(ledger.control_branch_id, "fund-garden-lost", "fixture-issuer", "garden", 1_000);
    var lost_intents: intent.Store = .{};
    _ = try lost_intents.reserve(&lost_book, ledger.control_branch_id, "intent-v07-lost-00000000000000000001", "garden", "fixture-issuer", 800);
    const receipt = try simulator.Simulator.dispatch(&lost_intents, &lost_book, ledger.control_branch_id, true, "lost-v07-operation", "intent-v07-lost-00000000000000000001", .lost_reply);
    try std.testing.expect(receipt == null);
    try std.testing.expectEqual(intent.Status.unknown, try simulator.Simulator.reconcile(&lost_intents, "intent-v07-lost-00000000000000000001"));
    try std.testing.expectEqual(@as(i64, 200), lost_book.find("garden").?.available());
    try std.testing.expectError(error.AuthorityRecheckFailed, simulator.Simulator.dispatch(&lost_intents, &lost_book, ledger.control_branch_id, false, "later-v07-operation", "intent-v07-lost-00000000000000000001", .success));
    try std.testing.expectEqual(@as(i64, 800), lost_book.find("garden").?.held);
}

test "scenarios: V08 backup during use restores into a new directory and leaves source unchanged" {
    const Database = rural.database.Database;
    const state = rural.state_engine;
    const backup = rural.backup;
    const restore = rural.restore;
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

    const a = std.testing.allocator;
    const io = std.testing.io;
    const source_name = "scenarios-v08-source";
    const target_name = "scenarios-v08-restored";
    const backup_name = "scenarios-v08.rural";
    const request = struct {
        fn call(status: rural.database.Status, id: u8, command: state.Command) state.Request {
            return .{
                .receipt_epoch = status.receipt_epoch,
                .context = status.context,
                .request_id = .{id} ** 16,
                .request_hash = state.Engine.hashCommand(command),
                .command = command,
            };
        }
    }.call;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(a, io, tmp.dir, source_name, options);
    defer source.close();

    const original = request(try source.status(), 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "first" } }} } });
    const first = try source.transact(source.store_id, original);
    _ = try source.transact(source.store_id, request(try source.status(), 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    _ = try source.transact(source.store_id, request(try source.status(), 3, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .put = .{ .key = "record", .value = "changed" } }} } }));
    const before = try source.status();
    const journal = try tmp.dir.readFileAlloc(io, source_name ++ "/journal.log", a, .limited(options.journal.max_log_bytes));
    defer a.free(journal);
    const manifest = try backup.create(a, io, &source, tmp.dir, backup_name, .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.expectEqual(before.store_id, manifest.store_id);
    try std.testing.expectEqual(before.sequence, manifest.last_sequence);

    var restored = try restore.intoNewDirectory(a, io, tmp.dir, backup_name, target_name, options, 1024 * 1024);
    const target = &restored.database;
    const fresh = blk: {
        defer target.close();
        const status = try target.status();
        try std.testing.expect(!std.mem.eql(u8, &before.store_id, &status.store_id));
        try std.testing.expectEqual(before.sequence, status.sequence);
        try std.testing.expectEqual(before.sequence + 1, status.receipt_sequence_floor);
        try std.testing.expectEqual(@as(usize, 0), status.receipts);
        try std.testing.expectError(error.WrongStore, target.receipt(before.store_id, original.receipt_epoch, original.request_id, status.context));
        try std.testing.expect((try target.receipt(status.store_id, status.receipt_epoch, original.request_id, status.context)) == null);

        var parent = try target.snapshot(1, status.context);
        defer parent.deinit();
        var child = try target.snapshot(2, status.context);
        defer child.deinit();
        try std.testing.expectEqualStrings("changed", parent.get("record").?);
        try std.testing.expectEqualStrings("first", child.get("record").?);

        const intent = request(status, 4, .{ .batch = .{ .branch_id = 1, .expected_head = parent.head, .mutations = &.{.{ .create = .{ .key = "target-only", .value = "new" } }} } });
        const commit = try target.transact(status.store_id, intent);
        try std.testing.expect(!commit.replayed);
        try std.testing.expectEqual(before.sequence + 1, commit.receipt.sequence);
        break :blk .{ .store_id = status.store_id, .intent = intent, .receipt = commit.receipt };
    };
    var reopened = try Database.open(a, io, tmp.dir, target_name, options);
    defer reopened.close();
    const retry = try reopened.transact(fresh.store_id, fresh.intent);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(fresh.receipt, retry.receipt);
    try std.testing.expectEqual(fresh.receipt.sequence, (try reopened.status()).sequence);
    try std.testing.expectError(error.PathAlreadyExists, restore.intoNewDirectory(a, io, tmp.dir, backup_name, target_name, options, 1024 * 1024));

    const source_retry = try source.transact(before.store_id, original);
    try std.testing.expect(source_retry.replayed);
    try std.testing.expectEqual(first.receipt, source_retry.receipt);
    try std.testing.expectEqual(before.sequence, (try source.status()).sequence);
    var source_parent = try source.snapshot(1, before.context);
    defer source_parent.deinit();
    try std.testing.expectEqualStrings("changed", source_parent.get("record").?);
    try std.testing.expect(source_parent.get("target-only") == null);
    const after = try tmp.dir.readFileAlloc(io, source_name ++ "/journal.log", a, .limited(options.journal.max_log_bytes));
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, journal, after);
}

test "scenarios: V09 five Oracle MCP queries with stdio discovery and scoped denial" {
    const server = rural.mcp_server;
    const tools = rural.mcp_tools;
    const stdio = rural.mcp_stdio;
    const client_module = @import("mcp_client");
    const oracle = @import("oracle_functional");

    const Demo = struct {
        fn call(_: ?*anyopaque, _: tools.Scope, invocation: tools.Invocation) ![]const u8 {
            const plan = invocation.arguments.object.get("plan").?.string;
            if (std.mem.eql(u8, plan, "island_signups_purchases")) return "{\"content\":[{\"type\":\"text\",\"text\":\"island-a signups 2001 purchases 7998; island-b signups 1999 purchases 7998; coverage complete\"}]}";
            if (std.mem.eql(u8, plan, "compatible_conversion_per_million")) return "{\"content\":[{\"type\":\"text\",\"text\":\"island-a 3997001; island-b 4001000; compatible coverage complete\"}]}";
            if (std.mem.eql(u8, plan, "changes_around_deployment")) return "{\"content\":[{\"type\":\"text\",\"text\":\"deployment-change; coverage complete\"}]}";
            if (std.mem.eql(u8, plan, "projects_on_older_governance")) return "{\"content\":[{\"type\":\"text\",\"text\":\"project-river; evidence governance-v1\"}]}";
            if (invocation.name == .changes) return "{\"content\":[{\"type\":\"text\",\"text\":\"unchanged\"}]}";
            return "{\"content\":[{\"type\":\"text\",\"text\":\"TEST_CREDIT scale 2 island-a 799578 island-b 800100\"}]}";
        }
    };
    var gateway = server.Gateway{ .allocator = std.testing.allocator, .scope = .{ .branch_id = 1, .collection = "islands", .authority_epoch = 9 }, .dispatcher = .{ .call = Demo.call } };
    var pipe = try stdio.Session.init(std.testing.allocator, &gateway);
    defer pipe.deinit();
    var client = client_module.Client.init(std.testing.allocator, &pipe);
    const report = try oracle.run(&client);
    try pipe.finish();
    try std.testing.expectEqual(@as(usize, 5), report.exact_answers);
    try std.testing.expectEqual(@as(usize, 9), report.calls);
    try std.testing.expect(!report.tokens_measured);

    // Scoped denial: local MCP query builder rejects client authority overrides.
    const local = rural.mcp_local;
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"branch_id\":\"1\"}", .{ .allocate = .alloc_always, .parse_numbers = false });
    defer parsed.deinit();
    try std.testing.expectError(error.ScopeOverride, local.buildQuery(std.testing.allocator, "projects", @splat(7), parsed.value));
}

test "scenarios: V05 intake accept duplicate exact analytics and coverage after drain" {
    // Durable producer-path slice of V05: attempted/accepted/duplicate accounting
    // and exact analytics after drain. Native typing/camera/UI responsiveness remain
    // separate evidence.
    const App = rural.service_application.Application;
    const Database = rural.database.Database;
    const Value = std.json.Value;
    const Reply = std.json.Parsed(Value);
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

    const raw = struct {
        fn run(app: *App, body: []const u8, query: bool) !Reply {
            var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
            defer arena.deinit();
            const response = try App.dispatch(app, .{
                .allocator = arena.allocator(),
                .io = std.testing.io,
                .body = body,
                .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
                .route = if (query) .query else .command,
                .principal_id = "owner",
                .can_write = true,
            });
            return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
        }
    }.run;
    const envelope = struct {
        fn run(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
            const expected = if (head) |h| try std.fmt.allocPrint(std.testing.allocator, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, (try app.database.status()).receipt_epoch }) else try std.testing.allocator.dupe(u8, "");
            defer std.testing.allocator.free(expected);
            return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
                std.fmt.bytesToHex((try app.database.status()).store_id, .lower),
                std.fmt.bytesToHex(app.session_id, .lower),
                std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
                branch,
                expected,
                operation,
                args,
            });
        }
    }.run;
    const send = struct {
        fn run(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
            const bytes = try envelope(app, id, branch, head, operation, args);
            defer std.testing.allocator.free(bytes);
            return raw(app, bytes, head == null);
        }
    }.run;
    const ok = struct {
        fn run(reply: Reply) !void {
            try std.testing.expect(reply.value.object.get("ok").?.bool);
        }
    }.run;
    const change = struct {
        fn run(app: *App, id: u8, branch: u64, head: u64, operation: []const u8, args: []const u8) !void {
            const reply = try send(app, id, branch, head, operation, args);
            defer reply.deinit();
            try ok(reply);
        }
    }.run;
    const counts = struct {
        fn run(reply: Reply, accepted: []const u8, duplicates: []const u8) !void {
            try ok(reply);
            const result = reply.value.object.get("result").?.object;
            try std.testing.expectEqualStrings(accepted, result.get("accepted").?.string);
            try std.testing.expectEqualStrings(duplicates, result.get("duplicates").?.string);
        }
    }.run;

    const source = "{\"source_id\":\"one\",\"island_id\":\"island\"}";
    const metric = "{\"id\":\"count\",\"version\":\"1\",\"source_metric\":\"hits\",\"aggregation\":\"count\"}";
    const events = "{\"source_id\":\"one\",\"events\":[{\"event_id\":\"e1\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"10\",\"kind\":\"raw\"}]}";
    const more = "{\"source_id\":\"one\",\"events\":[{\"event_id\":\"e2\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"2\",\"event_time_ms\":\"20\",\"kind\":\"raw\"}]}";
    const analytics = "{\"metric_id\":\"count\",\"metric_version\":\"1\",\"island_id\":\"island\",\"required_sources\":[\"one\"],\"as_of_ms\":\"100\",\"start_ms\":\"0\",\"end_ms\":\"100\"}";

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "scenarios-v05", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };

    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);

    const first = try send(&app, 3, 1, 0, "ingest_events", events);
    defer first.deinit();
    try counts(first, "1", "0");
    const duplicate = try send(&app, 4, 1, 5, "ingest_events", events);
    defer duplicate.deinit();
    try counts(duplicate, "0", "1");

    const second = try send(&app, 5, 1, 6, "ingest_events", more);
    defer second.deinit();
    try counts(second, "1", "0");

    // Exact drained analytics after producer batches settle.
    const q = try send(&app, 8, 1, null, "analytics", analytics);
    defer q.deinit();
    try ok(q);
    const result = q.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("2", result.get("value").?.string);
    try std.testing.expectEqualStrings("unknown", result.get("coverage").?.object.get("external_completeness").?.string);

    // Empty batch is a proven rejection (not a silent drop).
    const empty = try send(&app, 9, 1, 7, "ingest_events", "{\"source_id\":\"one\",\"events\":[]}");
    defer empty.deinit();
    try std.testing.expect(!empty.value.object.get("ok").?.bool);
}

test "scenarios: V10 local-only offline workflow without model MCP or registry" {
    // Durable V10 slice: ordinary launch-path profile rules, local CRUD, branch,
    // backup/restore, and list/get all succeed without importing or calling MCP,
    // Oracle, model, or external-registry clients. Native lenses/Compass/UI and
    // OS-level network sandbox remain separate evidence.
    const Database = rural.database.Database;
    const state = rural.state_engine;
    const backup = rural.backup;
    const restore = rural.restore;
    const launcher = rural.launcher;
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

    const request = struct {
        fn call(db: *Database, id: u8, command: state.Command) !state.Request {
            const status = try db.status();
            return .{
                .receipt_epoch = status.receipt_epoch,
                .context = status.context,
                .request_id = .{id} ** 16,
                .request_hash = state.Engine.hashCommand(command),
                .command = command,
            };
        }
    }.call;

    // Offline profile rules: missing runtime files may be an ordinary offline
    // store; a present descriptor without credentials is never "unavailable".
    {
        var profile = std.testing.tmpDir(.{});
        defer profile.cleanup();
        const private_dir = try profile.dir.openFile(std.testing.io, ".", .{ .allow_directory = true });
        defer private_dir.close(std.testing.io);
        try private_dir.setPermissions(std.testing.io, .fromMode(0o700));
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const directory = buffer[0..try profile.dir.realPath(std.testing.io, &buffer)];
        try std.testing.expect((try launcher.loadSession(std.testing.allocator, std.testing.io, directory)) == null);

        const file = try profile.dir.createFile(std.testing.io, "runtime.json", .{ .permissions = .fromMode(0o600) });
        defer file.close(std.testing.io);
        try file.writePositionalAll(std.testing.io, "{}", 0);
        try std.testing.expectError(error.InvalidCredential, launcher.loadSession(std.testing.allocator, std.testing.io, directory));
        try std.testing.expect(!launcher.isUnavailable(error.InvalidCredential));
        try std.testing.expect(launcher.isUnavailable(error.ConnectionRefused));
    }

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "scenarios-v10", options);
    defer database.close();
    var service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &database);
    const namespace = documentNamespace(try database.status());

    _ = try service.create(namespace, write(1, 0, "projects", "offline", "{\"title\":\"Offline project\"}"));
    _ = try service.create(namespace, write(2, 1, "tasks", "task-1", "{\"title\":\"Local task\"}"));
    const edge = try service.createRelation(namespace, .{3} ** 16, 1, 2, .{ .id = "offline-task", .from = "document/projects/offline", .to = "document/tasks/task-1", .kind = "contains" });
    try std.testing.expectEqual(@as(u64, 3), edge.head);
    _ = try service.replace(namespace, .{ .request_id = .{4} ** 16, .branch_id = 1, .expected_head = 3, .expected_revision = 1, .collection = "tasks", .id = "task-1", .schema = definition, .owner_id = "local-owner", .scope_id = "main-floor", .body_json = "{\"title\":\"Local task edited\"}" });

    const stored = (try service.get(1, "tasks", "task-1")).?;
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.indexOf(u8, stored, "Local task edited") != null);

    var listed = std.array_list.Managed([]u8).init(std.testing.allocator);
    defer {
        for (listed.items) |item| std.testing.allocator.free(item);
        listed.deinit();
    }
    try service.list(1, "tasks", &listed);
    try std.testing.expectEqual(@as(usize, 1), listed.items.len);

    // Local branch fork using the branch head (not a model/registry service).
    const main_head = (try database.branchInfo(1, (try database.status()).context)).head;
    _ = try database.transact((try database.status()).store_id, try request(&database, 10, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = main_head } }));
    const branch_head = (try database.branchInfo(2, (try database.status()).context)).head;
    try std.testing.expect(branch_head >= main_head);

    const source_before = try database.status();
    const manifest = try backup.create(std.testing.allocator, std.testing.io, &database, tmp.dir, "scenarios-v10.rural", .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.expectEqual(source_before.sequence, manifest.last_sequence);

    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "scenarios-v10.rural", "scenarios-v10-restored", options, 1024 * 1024);
    defer restored.database.close();
    try std.testing.expectEqual(source_before.sequence, (try restored.database.status()).sequence);

    var restored_service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &restored.database);
    const restored_task = (try restored_service.get(1, "tasks", "task-1")).?;
    defer std.testing.allocator.free(restored_task);
    try std.testing.expect(std.mem.indexOf(u8, restored_task, "Local task edited") != null);
    try std.testing.expectEqual(source_before.sequence, (try database.status()).sequence);
}

test "scenarios: V06 Compass retire plan compare mandate privacy and revoked dispatch" {
    // Durable V06 slice through Application.dispatch, the same authenticated
    // surface as application_intent/application_mandates/application_proposals.
    const App = rural.service_application.Application;
    const J = std.json.Value;
    const Reply = std.json.Parsed(J);
    const h = struct {
        fn call(app: *App, actor: []const u8, id: u8, branch: u64, expected_head: ?u64, op: []const u8, args: []const u8) !Reply {
            var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
            defer arena.deinit();
            const a = arena.allocator();
            const expected = if (expected_head) |v| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ v, (try app.database.status()).receipt_epoch }) else "";
            const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, op, args });
            const response = try App.dispatch(app, .{ .allocator = a, .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (expected_head == null) .query else .command, .principal_id = actor, .can_write = true });
            return std.json.parseFromSlice(J, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
        }
        fn head(app: *App, branch: u64) !u64 {
            return (try app.database.branchInfo(branch, (try app.database.status()).context)).head;
        }
        fn ok(reply: Reply) !void {
            try std.testing.expect(reply.value.object.get("ok").?.bool);
        }
        fn failure(reply: Reply, code: []const u8) !void {
            try std.testing.expect(!reply.value.object.get("ok").?.bool);
            try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
        }
        fn flag(reply: Reply, name: []const u8, expected: bool) !void {
            try ok(reply);
            try std.testing.expectEqual(expected, reply.value.object.get("result").?.object.get(name).?.bool);
        }
        fn now(_: std.Io) !u64 {
            return 10;
        }
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "scenarios-v06", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 8 * 1024 * 1024 } });
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{8} ** 16, .clock_fn = h.now };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Activation order matches the service profile chain: intent -> wallet -> proposals.
    inline for (.{ .{ 1, "enable_intent" }, .{ 2, "enable_wallet" }, .{ 3, "enable_proposals" } }) |step| {
        const reply = try h.call(&app, "owner", step[0], 2, try h.head(&app, 2), step[1], "{}");
        defer reply.deinit();
        try h.ok(reply);
    }

    // Shared Compass: one qualitative priority, one unmeasured priority, one unknown signal.
    var shared = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    shared.disclosure = .shared_fragment;
    try shared.addPriority(.{ .name = "care", .definition = "care", .desired_outcome = "rest", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .{ .qualitative = "important" } });
    try shared.addPriority(.{ .name = "pace", .definition = "pace", .desired_outcome = "steady", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    try shared.addSignal(.{ .source = "journal", .observed_at_ms = 1, .unit = null, .coverage = "one day", .confidence_per_mille = 400, .kind = .inference, .value = .unmeasured });
    shared.revision = 1;
    const created = try h.call(&app, "fixture-a", 4, 1, 0, "compass_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try rural.intent_records.encodeCompass(a, .{ .id = .{0x11} ** 16, .value = shared })}));
    defer created.deinit();
    try h.ok(created);

    // Retire a priority; foreign principal cannot retire it.
    const retire_args = "{\"id\":\"11111111111111111111111111111111\",\"name\":\"care\",\"expected_revision\":\"1\"}";
    const foreign_retire = try h.call(&app, "fixture-b", 5, 1, try h.head(&app, 1), "priority_retire", retire_args);
    defer foreign_retire.deinit();
    try h.failure(foreign_retire, "forbidden");
    const retired = try h.call(&app, "fixture-a", 6, 1, try h.head(&app, 1), "priority_retire", retire_args);
    defer retired.deinit();
    try h.ok(retired);

    // Retired priority and qualitative/unknown evidence are retained.
    const personal_view = "{\"id\":\"11111111111111111111111111111111\",\"view\":\"personal\"}";
    const shared_view = "{\"id\":\"11111111111111111111111111111111\",\"view\":\"shared\"}";
    const own = try h.call(&app, "fixture-a", 7, 1, null, "compass_get", personal_view);
    defer own.deinit();
    try h.ok(own);
    const record = own.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("2", record.get("revision").?.string);
    const priorities = record.get("priorities").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), priorities.len);
    try std.testing.expect(priorities[0].object.get("retired").?.bool);
    try std.testing.expectEqualStrings("important", priorities[0].object.get("value").?.object.get("text").?.string);
    try std.testing.expect(!priorities[1].object.get("retired").?.bool);
    try std.testing.expectEqualStrings("unmeasured", priorities[1].object.get("value").?.object.get("kind").?.string);
    try std.testing.expectEqualStrings("unmeasured", record.get("signals").?.array.items[0].object.get("value").?.object.get("kind").?.string);

    // Shared view is visible to the other fixture; personal view and non-fixture owner are denied.
    const shared_ok = try h.call(&app, "fixture-b", 8, 1, null, "compass_get", shared_view);
    defer shared_ok.deinit();
    try h.ok(shared_ok);
    const foreign_personal = try h.call(&app, "fixture-b", 9, 1, null, "compass_get", personal_view);
    defer foreign_personal.deinit();
    try h.failure(foreign_personal, "forbidden");
    const owner_shared = try h.call(&app, "owner", 10, 1, null, "compass_get", shared_view);
    defer owner_shared.deinit();
    try h.failure(owner_shared, "forbidden");

    // Two-plan comparison (control-branch proposal query): separate dimensions, no score.
    const compared = try h.call(&app, "fixture-a", 11, 2, null, "plan_compare", "{\"compass_id\":\"11111111111111111111111111111111\",\"expected_compass_revision\":\"2\",\"plans\":[{\"name\":\"Rest\",\"cost\":\"Time\",\"benefit\":\"Care\",\"unknown\":\"Recovery\"},{\"name\":\"Walk\",\"cost\":\"Energy\",\"benefit\":\"Fresh air\",\"unknown\":\"Weather\"}]}");
    defer compared.deinit();
    try h.ok(compared);
    const comparison = compared.value.object.get("result").?.object;
    try std.testing.expect(comparison.get("score") == null);
    const plans = comparison.get("plans").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), plans.len);
    for (plans) |plan| {
        try std.testing.expectEqual(@as(usize, 4), plan.object.count());
        try std.testing.expect(plan.object.get("score") == null);
    }
    try std.testing.expectEqualStrings("Care", plans[0].object.get("benefit").?.string);
    try std.testing.expectEqualStrings("Weather", plans[1].object.get("unknown").?.string);
    try std.testing.expectEqualStrings("1", comparison.get("summary").?.object.get("active_priorities").?.string);
    try std.testing.expectEqualStrings("1", comparison.get("summary").?.object.get("unknown_signals").?.string);
    const stale_compare = try h.call(&app, "fixture-a", 12, 2, null, "plan_compare", "{\"compass_id\":\"11111111111111111111111111111111\",\"expected_compass_revision\":\"1\",\"plans\":[{\"name\":\"A\",\"cost\":\"c\",\"benefit\":\"b\",\"unknown\":\"u\"},{\"name\":\"B\",\"cost\":\"c\",\"benefit\":\"b\",\"unknown\":\"u\"}]}");
    defer stale_compare.deinit();
    try h.failure(stale_compare, "conflict");

    // Shared mandate bound to shared Compass revision 2.
    var shared_mandate = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 2, 100);
    shared_mandate.permitted_actions = "local_task_create";
    shared_mandate.permitted_evidence = "compass_summary";
    shared_mandate.resource_ceiling = 2;
    shared_mandate.participants[0] = "fixture-a";
    shared_mandate.participant_count = 1;
    const shared_record: rural.intent_consent.Record = .{ .kind = .shared, .mandate = .{ .id = .{0x22} ** 16, .compass_id = .{0x11} ** 16, .value = shared_mandate } };
    const made_shared = try h.call(&app, "fixture-a", 13, 2, try h.head(&app, 2), "mandate_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try rural.intent_consent.encode(a, shared_record)}));
    defer made_shared.deinit();
    try h.ok(made_shared);

    // Personal Compass + personal mandate for the privacy contrast.
    var personal = try rural.intent_compass.Compass.init("fixture-a", "personal");
    try personal.addPriority(.{ .name = "home", .definition = "home", .desired_outcome = "quiet", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    personal.revision = 1;
    const made_personal_compass = try h.call(&app, "fixture-a", 14, 1, try h.head(&app, 1), "compass_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try rural.intent_records.encodeCompass(a, .{ .id = .{0x44} ** 16, .value = personal })}));
    defer made_personal_compass.deinit();
    try h.ok(made_personal_compass);
    var personal_mandate = try rural.intent_mandate.Mandate.init("fixture-a", "personal", 1, 100);
    personal_mandate.permitted_actions = "local_task_create";
    personal_mandate.permitted_evidence = "compass_summary";
    personal_mandate.resource_ceiling = 1;
    personal_mandate.participants[0] = "fixture-a";
    personal_mandate.participant_count = 1;
    const personal_record: rural.intent_consent.Record = .{ .kind = .personal, .mandate = .{ .id = .{0x55} ** 16, .compass_id = .{0x44} ** 16, .value = personal_mandate } };
    const made_personal = try h.call(&app, "fixture-a", 15, 2, try h.head(&app, 2), "mandate_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try rural.intent_consent.encode(a, personal_record)}));
    defer made_personal.deinit();
    try h.ok(made_personal);

    const shared_mandate_get = "{\"id\":\"22222222222222222222222222222222\",\"view\":\"shared\"}";
    const personal_mandate_get = "{\"id\":\"55555555555555555555555555555555\",\"view\":\"personal\"}";
    const before = try h.call(&app, "fixture-b", 16, 2, null, "mandate_get", shared_mandate_get);
    defer before.deinit();
    try h.flag(before, "complete", false);
    try h.flag(before, "eligible", false);
    const consented = try h.call(&app, "fixture-b", 17, 2, try h.head(&app, 2), "mandate_consent", "{\"id\":\"22222222222222222222222222222222\",\"expected_revision\":\"1\"}");
    defer consented.deinit();
    try h.ok(consented);
    const eligible = try h.call(&app, "fixture-b", 18, 2, null, "mandate_get", shared_mandate_get);
    defer eligible.deinit();
    try h.flag(eligible, "complete", true);
    try h.flag(eligible, "eligible", true);

    // Private scope stays hidden: fixture-b cannot read the personal mandate,
    // the shared list omits it, and the non-fixture owner cannot read shared.
    const hidden_personal = try h.call(&app, "fixture-b", 19, 2, null, "mandate_get", personal_mandate_get);
    defer hidden_personal.deinit();
    try h.failure(hidden_personal, "forbidden");
    const owner_denied = try h.call(&app, "owner", 20, 2, null, "mandate_get", shared_mandate_get);
    defer owner_denied.deinit();
    try h.failure(owner_denied, "forbidden");
    const own_personal = try h.call(&app, "fixture-a", 21, 2, null, "mandate_get", personal_mandate_get);
    defer own_personal.deinit();
    try h.flag(own_personal, "eligible", true);
    const shared_list = try h.call(&app, "fixture-b", 22, 2, null, "mandate_list", "{\"view\":\"shared\"}");
    defer shared_list.deinit();
    try h.ok(shared_list);
    const rows = shared_list.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expectEqualStrings("22222222222222222222222222222222", rows[0].object.get("id").?.string);

    // Eligible shared mandate can prepare a proposal (still no task).
    const prepared = try h.call(&app, "fixture-a", 23, 2, try h.head(&app, 2), "proposal_prepare", "{\"id\":\"33333333333333333333333333333333\",\"mandate_id\":\"22222222222222222222222222222222\",\"expected_mandate_revision\":\"2\",\"title\":\"Inspect evidence\",\"rationale\":\"Unknown confidence remains visible\"}");
    defer prepared.deinit();
    try h.ok(prepared);

    // Revoke: mandate becomes ineligible and cannot dispatch new work.
    const revoked = try h.call(&app, "fixture-b", 24, 2, try h.head(&app, 2), "mandate_revoke", "{\"id\":\"22222222222222222222222222222222\",\"expected_revision\":\"2\"}");
    defer revoked.deinit();
    try h.ok(revoked);
    const after = try h.call(&app, "fixture-b", 25, 2, null, "mandate_get", shared_mandate_get);
    defer after.deinit();
    try h.flag(after, "eligible", false);
    const blocked_head = try h.head(&app, 2);
    const blocked = try h.call(&app, "fixture-a", 26, 2, blocked_head, "proposal_prepare", "{\"id\":\"66666666666666666666666666666666\",\"mandate_id\":\"22222222222222222222222222222222\",\"expected_mandate_revision\":\"3\",\"title\":\"Blocked\",\"rationale\":\"Revoked mandate must not dispatch\"}");
    defer blocked.deinit();
    try h.failure(blocked, "forbidden");
    try std.testing.expectEqual(blocked_head, try h.head(&app, 2));
    const tasks = try h.call(&app, "fixture-a", 27, 2, null, "task_list", "{}");
    defer tasks.deinit();
    try h.ok(tasks);
    try std.testing.expectEqual(@as(usize, 0), tasks.value.object.get("result").?.array.items.len);
}
