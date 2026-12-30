const std = @import("std");
const rural = @import("rural");
const db = rural.database;
const state = rural.state_engine;
const documents = rural.documents;
const document = rural.document;
const schema = rural.document_schema;
const catalog = rural.schema_catalog;
const numeric = rural.numeric_kv;
const relations = rural.graph_relations;
const t = std.testing;

const branch = state.main_branch;
const request_id: state.RequestId = @splat(2);
const options: db.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const flat: schema.Definition = .{ .id = "note", .version = 1, .fields = &.{
    .{ .name = "text", .primitive = .string, .required = true },
} };
const nested: schema.Definition = .{ .id = "sample", .version = 1, .fields = &.{
    .{ .name = "reading", .primitive = .object, .required = true, .object_fields = &.{
        .{ .name = "levels", .primitive = .array, .required = true, .max_len = 2, .array_element = &.{
            .name = "element",
            .primitive = .integer,
            .min = 0,
            .max = 10,
        } },
    } },
} };
const note_body = "{\"text\":\"new note\"}";
const sample_body = "{\"reading\":{\"levels\":[0,10]}}";
const invalid_sample = "{\"reading\":{\"levels\":[0,11]}}";
const start_counter: numeric.Value = .{ .unsigned = (1 << 53) + 1 };
const edge_id = "link";
const kv_key = "kv/label";

fn write(root: *const state.Snapshot, collection: []const u8, id: []const u8, rule: schema.Definition, body: []const u8) documents.BatchItem {
    return .{ .mode = .create, .write = .{
        .request_id = request_id,
        .branch_id = root.branch_id,
        .expected_head = root.head,
        .collection = collection,
        .id = id,
        .schema = rule,
        .owner_id = "owner",
        .scope_id = "local",
        .body_json = body,
    } };
}

fn command(root: *const state.Snapshot, mutations: []const state.Mutation) state.Command {
    return .{ .batch = .{ .branch_id = root.branch_id, .expected_head = root.head, .mutations = mutations } };
}

fn request(status: db.Status, id: state.RequestId, batch: state.Command) state.Request {
    return .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = id,
        .request_hash = state.Engine.hashCommand(batch),
        .command = batch,
    };
}

fn seed(owner: *db.Database) !db.Status {
    const empty = try owner.status();
    var root = try owner.snapshot(branch, empty.context);
    defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const endpoints = try documents.lowerBatch(a, &root, options.state, &.{
        write(&root, "notes", "from", flat, "{\"text\":\"from\"}"),
        write(&root, "notes", "to", flat, "{\"text\":\"to\"}"),
    }, null);
    const counter = try numeric.lower(a, &root, root.head, &.{.{ .create = .{ .key = "count", .value = start_counter } }}, options.state);
    const seed_mutations = try std.mem.concat(a, state.Mutation, &.{ endpoints.batch.mutations, counter.command.batch.mutations, &.{
        .{ .create = .{ .key = try catalog.key(a, "samples"), .value = try catalog.encode(a, nested) } },
        .{ .create = .{ .key = kv_key, .value = "before" } },
    } });
    _ = try owner.transact(empty.store_id, request(empty, @splat(1), command(&root, seed_mutations)));
    return owner.status();
}

/// All lowerers use one pinned head. The endpoints and schema already exist at
/// that head. The arena owns the lowerers' plans and the combined mutation list.
fn lowerMixed(a: std.mem.Allocator, root: *const state.Snapshot, body: []const u8) ![]state.Mutation {
    const note = try documents.lowerBatch(a, root, options.state, &.{write(root, "notes", "new", flat, note_body)}, null);
    const counter = try numeric.lower(a, root, root.head, &.{.{ .add = .{
        .key = "count",
        .expected = start_counter,
        .delta = .{ .unsigned = 3 },
    } }}, options.state);
    const edge = try relations.createPlan(a, root, .{
        .id = edge_id,
        .from = try document.key(a, "notes", "from"),
        .to = try document.key(a, "notes", "to"),
        .kind = "related",
        .properties_json = "{\"weight\":2}",
    });
    const rule = try catalog.load(a, root, "samples");
    const sample = try documents.lowerBatch(a, root, options.state, &.{write(root, "samples", "new", rule, body)}, null);
    return std.mem.concat(a, state.Mutation, &.{
        note.batch.mutations,
        &.{.{ .put = .{ .key = kv_key, .value = "after" } }},
        counter.command.batch.mutations,
        edge.mutations,
        sample.batch.mutations,
    });
}

fn expectDocument(a: std.mem.Allocator, bytes: []const u8, rule: schema.Definition, body: []const u8) !void {
    const record = try document.decode(a, bytes);
    try t.expectEqualStrings(rule.id, record.header.schema_id);
    try t.expectEqual(rule.version, record.header.schema_version);
    try t.expect(!record.header.deleted);
    try t.expectEqualStrings(body, try std.json.Stringify.valueAlloc(a, record.body, .{}));
    try schema.validate(rule, record.body);
}

fn expectSnapshot(root: *const state.Snapshot, sequence: u64, committed: bool) !void {
    try t.expectEqual(sequence, root.head);
    try t.expectEqual(sequence, root.observed_sequence);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const note_key = try document.key(a, "notes", "new");
    const sample_key = try document.key(a, "samples", "new");
    const from = try document.key(a, "notes", "from");
    const to = try document.key(a, "notes", "to");
    const edge_key = try relations.key(a, edge_id);
    const forward = try relations.forwardKey(a, from, edge_id);
    const reverse = try relations.reverseKey(a, to, edge_id);

    try t.expectEqualDeep(nested, try catalog.load(a, root, "samples"));
    try expectDocument(a, root.get(from) orelse return error.MissingEndpoint, flat, "{\"text\":\"from\"}");
    try expectDocument(a, root.get(to) orelse return error.MissingEndpoint, flat, "{\"text\":\"to\"}");
    try t.expectEqualStrings(if (committed) "after" else "before", root.get(kv_key) orelse return error.MissingKey);
    try t.expectEqual(@as(?numeric.Value, .{ .unsigned = start_counter.unsigned + @as(u64, if (committed) 3 else 0) }), try numeric.get(root, "count"));
    if (committed) {
        try expectDocument(a, root.get(note_key) orelse return error.MissingDocument, flat, note_body);
        try expectDocument(a, root.get(sample_key) orelse return error.MissingDocument, nested, sample_body);
        const encoded_edge = try relations.encode(a, .{ .id = edge_id, .from = from, .to = to, .kind = "related", .properties_json = "{\"weight\":2}" });
        try t.expectEqualStrings(encoded_edge, root.get(edge_key) orelse return error.MissingEdge);
        try t.expectEqualStrings(edge_id, root.get(forward) orelse return error.MissingEdgeIndex);
        try t.expectEqualStrings(edge_id, root.get(reverse) orelse return error.MissingEdgeIndex);
    } else {
        for ([_][]const u8{ note_key, sample_key, edge_key, forward, reverse }) |key| {
            try t.expectEqual(@as(?[]const u8, null), root.get(key));
        }
    }
    const reached = try relations.traverse(a, root, from, .{ .max_hops = 1 });
    try t.expectEqual(@as(usize, if (committed) 2 else 1), reached.items.len);
    try t.expectEqualStrings(from, reached.items[0]);
    if (committed) try t.expectEqualStrings(to, reached.items[1]);
}

fn expectUnpublished(owner: *db.Database, baseline: db.Status, id: state.RequestId) !void {
    const status = try owner.status();
    try t.expectEqual(baseline.sequence, status.sequence);
    try t.expectEqual(baseline.receipts, status.receipts);
    try t.expect(!status.recovery_required);
    try t.expectEqual(@as(?state.Receipt, null), try owner.receipt(status.store_id, status.receipt_epoch, id, status.context));
    var root = try owner.snapshot(branch, status.context);
    defer root.deinit();
    try expectSnapshot(&root, baseline.sequence, false);
}

fn expectRollback(position: enum { first, middle, last }) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const baseline = blk: {
        var owner = try db.Database.open(t.allocator, t.io, tmp.dir, "store", options);
        defer owner.close();
        const baseline = try seed(&owner);
        var root = try owner.snapshot(branch, baseline.context);
        defer root.deinit();
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const mutations = try lowerMixed(a, &root, sample_body);
        const index = switch (position) {
            .first => 0,
            .middle => (mutations.len + 1) / 2,
            .last => mutations.len,
        };
        // Inject a well-formed create that fails during staging. The last
        // position stages every intended write before triggering rollback.
        const fault: state.Mutation = .{ .create = .{ .key = kv_key, .value = "duplicate" } };
        const injected = try std.mem.concat(a, state.Mutation, &.{ mutations[0..index], &.{fault}, mutations[index..] });
        try t.expectError(error.RecordExists, owner.transact(baseline.store_id, request(baseline, request_id, command(&root, injected))));
        try expectUnpublished(&owner, baseline, request_id);
        break :blk baseline;
    };
    var reopened = try db.Database.open(t.allocator, t.io, tmp.dir, "store", options);
    defer reopened.close();
    try expectUnpublished(&reopened, baseline, request_id);
}

test "mixed batch rolls back at the first mutation" {
    try expectRollback(.first);
}

test "mixed batch rolls back at the middle mutation" {
    try expectRollback(.middle);
}

test "mixed batch rolls back at the last mutation" {
    try expectRollback(.last);
}

test "nested validation refuses the entire mixed batch before submission" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(t.allocator, t.io, tmp.dir, "store", options);
    defer owner.close();
    const baseline = try seed(&owner);
    var root = try owner.snapshot(branch, baseline.context);
    defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();

    try t.expectError(error.RangeOutOfRange, lowerMixed(arena.allocator(), &root, invalid_sample));
    try expectUnpublished(&owner, baseline, request_id);
    _ = try owner.transact(baseline.store_id, request(baseline, request_id, command(&root, try lowerMixed(arena.allocator(), &root, sample_body))));
    var current = try owner.snapshot(branch, baseline.context);
    defer current.deinit();
    try expectSnapshot(&current, baseline.sequence + 1, true);
}

const Publication = struct {
    head: u64,
    prepared: usize = 0,
    published: usize = 0,
    cancelled: usize = 0,

    fn prepare(raw: *anyopaque, current: *const state.Engine, staged: *const state.Engine, _: *const state.Request) !?db.PublicationCandidate {
        const self: *Publication = @ptrCast(@alignCast(raw));
        try t.expectEqual(self.head, try current.branchHead(branch));
        try t.expectEqual(self.head + 1, try staged.branchHead(branch));
        self.prepared += 1;
        return null;
    }

    fn publish(raw: *anyopaque, _: ?db.PublicationCandidate) void {
        const self: *Publication = @ptrCast(@alignCast(raw));
        self.published += 1;
    }

    fn cancel(raw: *anyopaque, _: ?db.PublicationCandidate) void {
        const self: *Publication = @ptrCast(@alignCast(raw));
        self.cancelled += 1;
    }
};

test "one mixed batch publishes one head and receipt while a pinned reader stays stable" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(t.allocator, t.io, tmp.dir, "store", options);
    defer owner.close();
    const baseline = try seed(&owner);
    var root = try owner.snapshot(branch, baseline.context);
    defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();

    const mutations = try lowerMixed(arena.allocator(), &root, sample_body);
    const batch_request = request(baseline, request_id, command(&root, mutations));
    var publication: Publication = .{ .head = root.head };
    const observer: db.PublicationObserver = .{
        .context = &publication,
        .prepare = Publication.prepare,
        .publish = Publication.publish,
        .cancel = Publication.cancel,
    };
    const result = try owner.transactObserved(baseline.store_id, batch_request, null, observer);
    try t.expect(!result.replayed);
    try t.expectEqual(.local_sync, result.durability);
    try t.expectEqual(baseline.sequence + 1, result.receipt.sequence);
    try t.expectEqual(result.receipt.sequence, result.receipt.head);

    const replay = try owner.transactObserved(baseline.store_id, batch_request, null, observer);
    try t.expect(replay.replayed);
    try t.expectEqual(result.receipt, replay.receipt);
    try t.expectEqual(Publication{ .head = root.head, .prepared = 1, .published = 1 }, publication);
    const status = try owner.status();
    try t.expectEqual(result.receipt.sequence, status.sequence);
    try t.expectEqual(baseline.receipts + 1, status.receipts);
    try expectSnapshot(&root, baseline.sequence, false);
    var current = try owner.snapshot(branch, status.context);
    defer current.deinit();
    try expectSnapshot(&current, status.sequence, true);
}

test "reopen restores the mixed head and enforces the stored nested rules" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const receipt = blk: {
        var owner = try db.Database.open(t.allocator, t.io, tmp.dir, "store", options);
        defer owner.close();
        const baseline = try seed(&owner);
        var root = try owner.snapshot(branch, baseline.context);
        defer root.deinit();
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        const mutations = try lowerMixed(arena.allocator(), &root, sample_body);
        break :blk (try owner.transact(baseline.store_id, request(baseline, request_id, command(&root, mutations)))).receipt;
    };
    var owner = try db.Database.open(t.allocator, t.io, tmp.dir, "store", options);
    defer owner.close();
    const status = try owner.status();
    try t.expectEqual(receipt.sequence, status.sequence);
    try t.expectEqual(@as(?state.Receipt, receipt), try owner.receipt(status.store_id, status.receipt_epoch, request_id, status.context));
    var root = try owner.snapshot(branch, status.context);
    defer root.deinit();
    try expectSnapshot(&root, receipt.head, true);

    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rule = try catalog.load(a, &root, "samples");
    var item = write(&root, "samples", "new", rule, invalid_sample);
    item.mode = .replace;
    item.write.expected_revision = 1;
    item.write.request_id = @splat(3);
    try t.expectError(error.RangeOutOfRange, documents.replace(a, &owner, .{
        .incarnation = status.store_id,
        .receipt_epoch = status.receipt_epoch,
    }, item.write));
    const after = try owner.status();
    try t.expectEqual(status.sequence, after.sequence);
    try t.expectEqual(status.receipts, after.receipts);
    var current = try owner.snapshot(branch, after.context);
    defer current.deinit();
    try expectSnapshot(&current, receipt.head, true);
}

test "the mixed mutation limit counts both derived graph index writes" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var bounded_options = options;
    bounded_options.state.max_mutations = 6;
    var owner = try db.Database.open(t.allocator, t.io, tmp.dir, "store", bounded_options);
    defer owner.close();
    const baseline = try seed(&owner);
    var root = try owner.snapshot(branch, baseline.context);
    defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const mutations = try lowerMixed(arena.allocator(), &root, sample_body);
    try t.expectEqual(@as(usize, 7), mutations.len);
    try t.expectError(error.TooManyMutations, owner.transact(baseline.store_id, request(baseline, request_id, command(&root, mutations))));
    try expectUnpublished(&owner, baseline, request_id);
}
