//! Synthetic committed-store qualification; no public cursor or corpus claim.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Snapshot = rural.state_engine.Snapshot;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 8 * 1024 * 1024 } };

const Reply = std.json.Parsed(std.json.Value);
const contracts = rural.product_contracts;
const Receipt = contracts.Receipt;

pub fn fixtureRequest(store_id: [16]u8, id: u8, branch: u64, head: ?u64, op: contracts.Operation) contracts.Request {
    return .{ .store_id = store_id, .receipt_epoch = 1, .request_id = .{id} ** 16, .branch_id = branch, .expected_head = head, .operation = op, .logical_request_hash = .{0} ** 32 };
}

fn formatMismatch(expected: []const u8, actual: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "expected \"{f}\", found \"{f}\"", .{ std.zig.fmtString(expected), std.zig.fmtString(actual) });
}

pub fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    const message = try formatMismatch(expected, actual);
    defer a.free(message);
    std.debug.print("{s}\n", .{message});
    return error.TestExpectedEqual;
}

test "restore mismatch diagnostic quotes fixture text" {
    const message = try formatMismatch("a\n\x1b\"", "b\n\x1b\"");
    defer a.free(message);
    try std.testing.expect(std.mem.eql(u8, message,
        \\expected "a\n\x1b\"", found "b\n\x1b\""
    ));
}

pub fn envelope(route: rural.product_contracts.Route, app: *App, id: [16]u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const status = try app.database.status();
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{h}) else "";
    defer if (head != null) a.free(expected);
    var epoch_buf: [64]u8 = undefined;
    const epoch = if (route == .command)
        try std.fmt.bufPrint(&epoch_buf, ",\"receipt_epoch\":\"{d}\"", .{status.receipt_epoch})
    else
        "";
    return std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\"{s},\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        rural.product_contracts.protocol, std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower),
        epoch, std.fmt.bytesToHex(id, .lower), branch, expected, operation, args,
    });
}

fn dispatch(app: *App, bytes: []const u8) !Reply {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const io = app.database.io;
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = io, .body = bytes, .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(30) }), .route = .command, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always, .parse_numbers = false });
}

pub fn runHttpTrace(app: *App, max_requests: usize, comptime trace: anytype, args: anytype) !void {
    const io = app.database.io;
    const token = [_]u8{'a'} ** 64;
    var server = try rural.service_loopback.Server.start(a, io, .{ .token = &token, .max_connections = 2, .max_requests_per_connection = max_requests });
    defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{ &server, rural.service_loopback.Handler{ .context = app, .function = App.dispatch } });
    defer serving.cancel(io) catch {};
    var session: rural.client_session.Session = .{ .descriptor = .{ .endpoint_port = server.port(), .store_id = app.database.store_id, .session_id = app.session_id, .owner_token_file = "in-process" }, .token = token };
    var remote = try session.connect(a, io, 2000);
    defer remote.close();
    try @call(.auto, trace, .{ app, &remote } ++ args);
}

pub fn sendHttpCommand(client: *rural.client_session.Persistent, bytes: []const u8) !Reply {
    const response = try client.send(a, .command, bytes, 2000);
    return response.parsed;
}

fn nonceId(nonce: u64) [16]u8 {
    var id: [16]u8 = @splat(0);
    std.mem.writeInt(u64, id[0..8], nonce, .little);
    return id;
}

fn branchHead(app: *App, branch: u64) !u64 {
    return (try app.database.branchInfo(branch, (try app.database.status()).context)).head;
}

fn send(app: *App, nonce: u64, branch: u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try envelope(.command, app, nonceId(nonce), branch, try branchHead(app, branch), operation, args);
    defer a.free(bytes);
    const reply = try dispatch(app, bytes);
    errdefer reply.deinit();
    try std.testing.expect(reply.value.object.get("ok").?.bool);
    return reply;
}
fn change(app: *App, nonce: u64, branch: u64, operation: []const u8, args: []const u8) !void { const reply = try send(app, nonce, branch, operation, args); defer reply.deinit(); }
fn define(app: *App, nonce: u64, collection: []const u8) !void {
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"{s}\",\"schema\":{{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}}]}}}}", .{collection}); defer a.free(args);
    try change(app, nonce, 1, "define_schema", args);
}
fn expectedCollections(snapshot: *const Snapshot, rows: usize, newer: bool) !void {
    var after: ?[]u8 = null; defer if (after) |key| a.free(key);
    var seen: usize = 0;
    const count: usize = if (newer) 207 else 206;
    while (true) {
        var page = try rural.snapshot_inventory.collectionPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .after_key = after }, .{ .max_rows = rows }); defer page.deinit();
        for (page.rows.items) |row| {
            try std.testing.expect(seen < count);
            const expected = if (seen < 205) try std.fmt.allocPrint(a, "schema/empty{d:0>3}", .{seen}) else try a.dupe(u8, if (seen == 205 and newer) "schema/future" else "schema/items%2Fselected"); defer a.free(expected);
            try std.testing.expectEqualStrings(expected, row.key);
            try std.testing.expect(row.schema_present);
            try std.testing.expectEqual(std.mem.eql(u8, expected, "schema/items%2Fselected"), row.documents_present);
            seen += 1;
        }
        if (after) |key| a.free(key); after = null;
        if (page.complete) { try std.testing.expect(page.continuation == null); break; }
        try std.testing.expect(page.rows.items.len > 0); after = try a.dupe(u8, page.continuation.?);
    }
    try std.testing.expectEqual(count, seen);
}
fn expectedDocuments(snapshot: *const Snapshot, rows: usize, newer: bool) !void {
    var after: ?[]u8 = null; defer if (after) |key| a.free(key);
    var seen: usize = 0;
    const count: usize = if (newer) 206 else 205;
    while (true) {
        var page = try rural.query_execute.documentPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .collection = "items/selected", .after_key = after }, .{ .max_rows = rows }); defer page.deinit();
        for (page.rows.items) |row| {
            try std.testing.expect(seen < count);
            const expected = if (seen < 205) try std.fmt.allocPrint(a, "document/items%2Fselected/id%2F{d:0>3}", .{seen}) else try a.dupe(u8, "document/items%2Fselected/later"); defer a.free(expected);
            try std.testing.expectEqualStrings(expected, row.key);
            var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
            const decoded = try rural.document.decode(arena.allocator(), row.encoded);
            try std.testing.expectEqual(seen == 101, decoded.header.deleted);
            if (!decoded.header.deleted) try std.testing.expectEqualStrings("kept", decoded.body.object.get("title").?.string);
            seen += 1;
        }
        if (after) |key| a.free(key); after = null;
        if (page.complete) break;
        try std.testing.expect(page.rows.items.len > 0); after = try a.dupe(u8, page.continuation.?);
    }
    try std.testing.expectEqual(count, seen);
}
fn expectedRelations(snapshot: *const Snapshot, rows: usize, newer: bool) !void {
    const expected = [_][]const u8{ "relation/edge/a", "relation/edge/b", "relation/later" };
    var after: ?[]u8 = null; defer if (after) |key| a.free(key);
    var seen: usize = 0;
    while (true) {
        var page = try rural.snapshot_inventory.relationPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .after_key = after }, .{ .max_rows = rows }); defer page.deinit();
        for (page.rows.items) |row| { try std.testing.expect(seen < (if (newer) @as(usize, 3) else 2)); try std.testing.expectEqualStrings(expected[seen], row.key); seen += 1; }
        if (after) |key| a.free(key); after = null;
        if (page.complete) break;
        try std.testing.expect(page.rows.items.len > 0); after = try a.dupe(u8, page.continuation.?);
    }
    try std.testing.expectEqual(if (newer) @as(usize, 3) else 2, seen);
}
fn expectedAll(snapshot: *const Snapshot, newer: bool) !void {
    for ([_]usize{ 1, 2, 199, 200 }) |rows| { try expectedCollections(snapshot, rows, newer); try expectedDocuments(snapshot, rows, newer); try expectedRelations(snapshot, rows, newer); }
}
test "committed Application pages retain literal >200 membership across fork mutations and owner close" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "store", options);
    var closed = false; defer if (!closed) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 }; defer app.deinitLeases();
    try define(&app, 1, "items/selected");
    for (0..205) |i| {
        const collection = try std.fmt.allocPrint(a, "empty{d:0>3}", .{i}); defer a.free(collection);
        try define(&app, 2 + i, collection);
        const args = try std.fmt.allocPrint(a, "{{\"collection\":\"items/selected\",\"id\":\"id/{d:0>3}\",\"body\":{{\"title\":\"kept\"}}}}", .{i}); defer a.free(args);
        try change(&app, 1000 + i, 1, "create", args);
    }
    try change(&app, 2000, 1, "delete", "{\"collection\":\"items/selected\",\"id\":\"id/101\",\"expected_revision\":\"1\"}");
    for ([_][]const u8{ "edge/a", "edge/b" }, 0..) |id, i| {
        const args = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"from\":\"document/items%2Fselected/id%2F000\",\"to\":\"document/items%2Fselected/id%2F001\",\"kind\":\"link\",\"properties\":{{\"kept\":true}}}}", .{id}); defer a.free(args);
        try change(&app, 2100 + i, 1, "create_relation", args);
    }
    try change(&app, 2200, 1, "fork", "{\"target_branch_id\":\"3\"}");
    var old = try db.snapshot(1, (try db.status()).context); defer old.deinit();
    try define(&app, 2300, "future");
    try change(&app, 2301, 1, "create", "{\"collection\":\"items/selected\",\"id\":\"later\",\"body\":{\"title\":\"kept\"}}");
    try change(&app, 2302, 1, "create_relation", "{\"id\":\"later\",\"from\":\"document/items%2Fselected/id%2F000\",\"to\":\"document/items%2Fselected/id%2F001\",\"kind\":\"link\"}");
    var fresh = try db.snapshot(1, (try db.status()).context); defer fresh.deinit();
    var child = try db.snapshot(3, (try db.status()).context); defer child.deinit();
    try expectedAll(&old, false); try expectedAll(&fresh, true); try expectedAll(&child, false);
    var collections = try rural.snapshot_inventory.collectionPage(a, &old, .{ .branch_id = 1 }, .{ .max_rows = 1 }); defer collections.deinit();
    var edges = try rural.snapshot_inventory.relationPage(a, &old, .{ .branch_id = 1 }, .{}); defer edges.deinit();
    db.close(); closed = true;
    try std.testing.expectEqualStrings("schema/empty000", collections.rows.items[0].key);
    try std.testing.expectEqualStrings("relation/edge/a", edges.rows.items[0].key);
    try expectedRelations(&old, 1, false);
}

fn recoveryMembership(db: *Database, branch: u64, newer: bool) !void {
    var snapshot = try db.snapshot(branch, (try db.status()).context); defer snapshot.deinit();
    var collections = try rural.snapshot_inventory.collectionPage(a, &snapshot, .{ .branch_id = branch }, .{}); defer collections.deinit();
    const expected_collections = [_][]const u8{ "schema/empty", "schema/n" };
    try std.testing.expect(collections.complete); try std.testing.expectEqual(expected_collections.len, collections.rows.items.len);
    for (collections.rows.items, expected_collections) |row, key| try expectText(key, row.key);
    try std.testing.expect(!collections.rows.items[0].documents_present and collections.rows.items[1].documents_present);
    var docs = try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = branch, .collection = "n" }, .{}); defer docs.deinit();
    const expected_docs = [_][]const u8{ "document/n/a", "document/n/b", "document/n/dead", "document/n/later" };
    const count: usize = if (newer) 4 else 3;
    try std.testing.expect(docs.complete); try std.testing.expectEqual(count, docs.rows.items.len);
    for (docs.rows.items, expected_docs[0..count]) |row, key| try expectText(key, row.key);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try std.testing.expect((try rural.document.decode(arena.allocator(), docs.rows.items[2].encoded)).header.deleted);
    var edges = try rural.snapshot_inventory.relationPage(a, &snapshot, .{ .branch_id = branch }, .{}); defer edges.deinit();
    try std.testing.expect(edges.complete); try std.testing.expectEqual(@as(usize, 1), edges.rows.items.len); try expectText("relation/e", edges.rows.items[0].key);
    const edge = try std.json.parseFromSlice(std.json.Value, a, edges.rows.items[0].encoded, .{ .parse_numbers = false }); defer edge.deinit();
    try expectText("document/n/a", edge.value.object.get("from").?.string);
    try expectText("document/n/b", edge.value.object.get("to").?.string);
    try expectText("9007199254740993", edge.value.object.get("properties").?.object.get("exact").?.number_string);
}
fn hex(comptime size: usize, value: []const u8) ![size]u8 {
    var bytes: [size]u8 = undefined;
    if (value.len != size * 2) return error.InvalidReceipt;
    _ = try std.fmt.hexToBytes(&bytes, value);
    return bytes;
}

pub fn readReceipt(reply: Reply) !Receipt {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
    const r = reply.value.object.get("receipt").?.object;
    return .{
        .store_id = try hex(16, r.get("store_id").?.string),
        .request_id = try hex(16, r.get("request_id").?.string),
        .engine_command_hash = try hex(32, r.get("engine_command_hash").?.string),
        .logical_request_hash = try hex(32, r.get("logical_request_hash").?.string),
        .receipt_epoch = try std.fmt.parseInt(u64, r.get("receipt_epoch").?.string, 10),
        .branch_id = try std.fmt.parseInt(u64, r.get("branch_id").?.string, 10),
        .committed_head = try std.fmt.parseInt(u64, r.get("committed_head").?.string, 10),
        .durable_position = try std.fmt.parseInt(u64, r.get("durable_position").?.string, 10),
    };
}

pub const Original = struct {
    bytes: []const u8,
    receipt: Receipt,

    pub fn replay(self: Original, app: *App) !void {
        const before = try app.database.status();
        const reply = try dispatch(app, self.bytes);
        defer reply.deinit();
        try std.testing.expectEqualDeep(self.receipt, try readReceipt(reply));
        try std.testing.expect(reply.value.object.get("result").?.object.get("replayed").?.bool);
        try std.testing.expectEqualDeep(before, try app.database.status());
    }
};

pub fn record(app: *App, id: [16]u8, branch: u64, operation: []const u8, args: []const u8) !Original {
    const bytes = try envelope(.command, app, id, branch, try branchHead(app, branch), operation, args);
    errdefer a.free(bytes);
    const reply = try dispatch(app, bytes);
    defer reply.deinit();
    const receipt = try readReceipt(reply);
    try std.testing.expect(!reply.value.object.get("result").?.object.get("replayed").?.bool);
    return .{ .bytes = bytes, .receipt = receipt };
}

pub const Step = struct {
    id: u8,
    branch: u64 = 1,
    operation: []const u8,
    arguments: []const u8,
};

// Capture the actual envelopes and receipts while populating the disk-backed source.
pub fn recordTrace(app: *App, comptime steps: []const Step) ![steps.len]Original {
    var originals: [steps.len]Original = undefined;
    for (steps, 0..) |step, i| {
        originals[i] = record(app, .{step.id} ** 16, step.branch, step.operation, step.arguments) catch |err| {
            for (originals[0..i]) |original| a.free(original.bytes);
            return err;
        };
    }
    return originals;
}

pub fn reopenRestore(source: *Database, dir: std.Io.Dir, artifact: []const u8, opts: rural.database.Options, limit: usize) !Database {
    const before = try source.status();
    var restored = try rural.restore.intoNewDirectory(a, source.io, dir, artifact, "restored", opts, limit);
    const identity = restored.database.store_id;
    restored.database.close();
    try std.testing.expectEqual(before.store_id, restored.manifest.store_id);
    try std.testing.expectEqual(before.sequence, restored.manifest.last_sequence);
    try std.testing.expectEqualDeep(before, try source.status());
    var target = try Database.open(a, source.io, dir, "restored", opts);
    errdefer target.close();
    try std.testing.expectEqual(identity, target.store_id);
    try std.testing.expect(!std.mem.eql(u8, &identity, &source.store_id));
    return target;
}

pub fn checkAdmission(source: *Database, target: *App, originals: []const Original, comptime collection: []const u8) !void {
    const before = try source.status();
    const initial = try target.database.status();
    const source_head = (try source.branchInfo(1, before.context)).head;
    try std.testing.expectEqual(source_head, try branchHead(target, 1));
    try std.testing.expectEqual(before.sequence, initial.sequence);
    try std.testing.expectEqual(initial.sequence + 1, initial.receipt_sequence_floor);
    try std.testing.expectEqual(@as(usize, 0), initial.receipts);
    for (originals) |original| {
        try std.testing.expectEqual(before.store_id, original.receipt.store_id);
        const refused = try dispatch(target, original.bytes);
        defer refused.deinit();
        try std.testing.expect(!refused.value.object.get("ok").?.bool);
        try std.testing.expect(std.mem.eql(u8, "wrong_store", refused.value.object.get("error").?.object.get("code").?.string));
        try std.testing.expect((try target.database.receipt(initial.store_id, initial.receipt_epoch, original.receipt.request_id, initial.context)) == null);
    }
    try std.testing.expectEqualDeep(initial, try target.database.status());
    try std.testing.expectEqual(source_head, try branchHead(target, 1));

    const title = "restored\n\x1b\"";
    const args = try std.json.Stringify.valueAlloc(a, .{ .collection = collection, .id = "target-only", .body = .{ .title = title } }, .{});
    defer a.free(args);
    const id = [_]u8{99} ** 16;
    const fresh = try record(target, id, 1, "create", args);
    defer a.free(fresh.bytes);
    const committed = try target.database.status();
    try std.testing.expectEqual(initial.sequence + 1, committed.sequence);
    try std.testing.expectEqual(@as(usize, 1), committed.receipts);
    try std.testing.expectEqual(committed.store_id, fresh.receipt.store_id);
    try std.testing.expectEqual(committed.receipt_epoch, fresh.receipt.receipt_epoch);
    try std.testing.expectEqual(id, fresh.receipt.request_id);
    try std.testing.expectEqual(@as(u64, 1), fresh.receipt.branch_id);
    try std.testing.expectEqual(try branchHead(target, 1), fresh.receipt.committed_head);
    try std.testing.expectEqual(committed.sequence, fresh.receipt.durable_position);
    try fresh.replay(target);
    try std.testing.expectEqual(fresh.receipt.committed_head, try branchHead(target, 1));
    var snapshot = try target.database.snapshot(1, committed.context);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const key = "document/" ++ collection ++ "/target-only";
    const doc = try rural.document.decode(arena.allocator(), snapshot.get(key).?);
    try std.testing.expect(std.mem.eql(u8, title, doc.body.object.get("title").?.string));
    try std.testing.expectEqualDeep(before, try source.status());
    var original_snapshot = try source.snapshot(1, before.context);
    defer original_snapshot.deinit();
    try std.testing.expectEqual(source_head, original_snapshot.head);
    try std.testing.expect(original_snapshot.get(key) == null);
}

test "disk backed inventory restore isolates retries and preserves fork membership" {
    try inventoryRestore(.journal);
}

test "checkpoint-dependent v3 restore preserves literal membership branches receipts and safe refusals" {
    try inventoryRestore(.compacted);
}

fn inventoryRestore(backup: enum { journal, compacted }) !void {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var source = try Database.open(a, std.testing.io, tmp.dir, "original", options); var open = true; defer if (open) source.close();
    try rural.service_profile.bootstrap(&source);
    var app: App = .{ .database = &source, .session_id = .{1} ** 16 }; defer app.deinitLeases();
    try define(&app, 1, "n"); try define(&app, 2, "empty");
    const original = try record(&app, nonceId(3), 1, "create", "{\"collection\":\"n\",\"id\":\"a\",\"body\":{\"title\":\"kept\"}}");
    defer a.free(original.bytes);
    try change(&app, 4, 1, "create", "{\"collection\":\"n\",\"id\":\"b\",\"body\":{\"title\":\"kept\"}}");
    try change(&app, 5, 1, "create", "{\"collection\":\"n\",\"id\":\"dead\",\"body\":{\"title\":\"kept\"}}");
    try change(&app, 6, 1, "delete", "{\"collection\":\"n\",\"id\":\"dead\",\"expected_revision\":\"1\"}");
    try change(&app, 7, 1, "create_relation", "{\"id\":\"e\",\"from\":\"document/n/a\",\"to\":\"document/n/b\",\"kind\":\"link\",\"properties\":{\"exact\":9007199254740993}}");
    try change(&app, 8, 1, "fork", "{\"target_branch_id\":\"3\"}");
    var old = try source.snapshot(1, (try source.status()).context); defer old.deinit();
    _ = try source.publishCheckpoint("inventoryB3");
    try change(&app, 9, 1, "create", "{\"collection\":\"n\",\"id\":\"later\",\"body\":{\"title\":\"kept\"}}");
    try recoveryMembership(&source, 1, true); try recoveryMembership(&source, 3, false);
    var old_docs = try rural.query_execute.documentPage(a, &old, .{ .branch_id = 1, .collection = "n" }, .{}); defer old_docs.deinit(); try std.testing.expectEqual(@as(usize, 3), old_docs.rows.items.len);
    const identity = source.store_id;
    const parent_info = try source.branchInfo(1, (try source.status()).context);
    const child_info = try source.branchInfo(3, (try source.status()).context);
    try std.testing.expectEqual(@as(?u64, 1), child_info.parent_id);
    source.close(); open = false;
    source = try Database.open(a, std.testing.io, tmp.dir, "original", options); open = true;
    try std.testing.expectEqual(identity, source.store_id);
    try recoveryMembership(&source, 1, true);
    try recoveryMembership(&source, 3, false);
    try original.replay(&app);
    if (backup == .journal) return checkInventoryBackup(&app, tmp.dir, original, parent_info, child_info, 2);
    source.close(); open = false;
    _ = try rural.compact.intoNewDirectory(a, std.testing.io, tmp.dir, "original", tmp.dir, "compact", .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes });
    var compact = try Database.open(a, std.testing.io, tmp.dir, "compact", options); defer compact.close();
    const before = try compact.status();
    try std.testing.expect(compact.backend.wal.journal.base_sequence != 0);
    try recoveryMembership(&compact, 1, true); try recoveryMembership(&compact, 3, false);
    const current_before = try compact.backend.wal.journal.dir.readFileAlloc(std.testing.io, "CURRENT", a, .limited(1024)); defer a.free(current_before);
    try std.testing.expectError(error.CompactedCheckpointPublicationUnsupported, compact.publishCheckpoint("noroll"));
    const current_after = try compact.backend.wal.journal.dir.readFileAlloc(std.testing.io, "CURRENT", a, .limited(1024)); defer a.free(current_after);
    try expectText(current_before, current_after);
    try std.testing.expectEqual(before.sequence, (try compact.status()).sequence);
    var compact_app: App = .{ .database = &compact, .session_id = app.session_id };
    try original.replay(&compact_app);
    try checkInventoryBackup(&compact_app, tmp.dir, original, parent_info, child_info, 3);
    try std.testing.expectEqualDeep(before, try compact.status());
}

fn checkInventoryBackup(app: *App, dir: std.Io.Dir, original: Original, parent_info: rural.state_engine.BranchInfo, child_info: rural.state_engine.BranchInfo, version: u32) !void {
    const limit = 4 * 1024 * 1024;
    const db = app.database;
    const manifest = try rural.backup.create(a, db.io, db, dir, "inventory.rural", .{ .max_backup_bytes = limit });
    try std.testing.expectEqual(original.receipt.store_id, manifest.store_id);
    const bytes = try dir.readFileAlloc(db.io, "inventory.rural", a, .limited(limit));
    defer a.free(bytes);
    try std.testing.expectEqual(version, std.mem.readInt(u32, bytes[8..12], .little));
    var target = try reopenRestore(db, dir, "inventory.rural", options, limit);
    defer target.close();
    const context = (try target.status()).context;
    try std.testing.expectEqualDeep(parent_info, try target.branchInfo(1, context));
    try std.testing.expectEqualDeep(child_info, try target.branchInfo(3, context));
    try recoveryMembership(&target, 1, true);
    try recoveryMembership(&target, 3, false);
    var target_app: App = .{ .database = &target, .session_id = .{3} ** 16 };
    try checkAdmission(db, &target_app, &.{original}, "n");
    try std.testing.expectError(error.PathAlreadyExists, rural.restore.intoNewDirectory(a, db.io, dir, "inventory.rural", "restored", options, limit));
}
