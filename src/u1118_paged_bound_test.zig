const std = @import("std");
const rural = @import("rural");
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;
const Allocator = std.mem.Allocator;
const disk = rural.paged_store;
const manifest = rural.paged_manifest;
const state = rural.state_engine;
const App = rural.service_application.Application;
const Database = rural.database.Database;
const document = rural.document;
const relations = rural.graph_relations;
const merge = rural.document_merge;
const mib = 1024 * 1024;
const value_bytes = 4 * mib;
const slab_bytes = 8192;
// Fixed-storage allowance used by the independent leaf proof. Caller scratch
// for the aggregate workload is charged separately through the allocator.
const fixed_leaf_bytes = 128 * 1024;
const root: disk.RootId = .{
    .store_id = .{1} ** 16,
    .incarnation = .{2} ** 16,
    .digest = .{0} ** 32,
    .generation = 1,
    .branch_id = 1,
    .head = 1,
    .sequence = 1,
    .receipt_epoch = 1,
    .receipt_floor = 1,
    .receipt_sequence_floor = 1,
};

const LiveBytes = struct {
    live: usize = 0,
    peak: usize = 0,

    fn allocator(self: *LiveBytes) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = Allocator.noRemap, .free = free } };
    }
    fn observe(self: *LiveBytes) void {
        self.peak = @max(self.peak, self.live);
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *LiveBytes = @ptrCast(@alignCast(ctx));
        const ptr = a.rawAlloc(len, alignment, ret) orelse return null;
        self.live += len;
        self.observe();
        return ptr;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *LiveBytes = @ptrCast(@alignCast(ctx));
        if (!a.rawResize(memory, alignment, len, ret)) return false;
        self.live = self.live - memory.len + len;
        self.observe();
        return true;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *LiveBytes = @ptrCast(@alignCast(ctx));
        a.rawFree(memory, alignment, ret);
        self.live -= memory.len;
    }
};

fn writeAggregate(dir: std.Io.Dir, counted: Allocator) !manifest.Manifest {
    const value = try counted.alloc(u8, slab_bytes);
    defer counted.free(value);
    var writer = try disk.Writer.create(io, dir, "aggregate", root, .{});
    defer writer.deinit();
    var key: [32]u8 = undefined;
    for (0..value_bytes / slab_bytes) |i| {
        @memset(value, @intCast(i % 251));
        try writer.append(.{ .key = try std.fmt.bufPrint(&key, "blob/{d:0>4}", .{i}), .value = value });
    }
    try writer.append(.{ .key = "document/notes/a", .value = "tiny indexed value" });
    try writer.append(.{ .key = "index/title/tiny", .value = "document/notes/a" });
    return writer.finish();
}

fn readAggregate(dir: std.Io.Dir, descriptor: manifest.Manifest, counted: Allocator) !void {
    var cache = try rural.paged_cache.Cache.init(counted, 8);
    defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var view = try disk.openRun(counted, io, dir, "aggregate", descriptor, .{}, &cache, &pins, 1, null);
    defer view.deinit();
    const value = try counted.alloc(u8, slab_bytes);
    defer counted.free(value);
    var scan = try view.range(.{ .lower = "blob/", .upper = "document/" });
    defer scan.deinit();
    var key: [32]u8 = undefined;
    var logical_bytes: usize = 0;
    while (try scan.nextInto(&key, value, null)) |entry| {
        var expected_key: [32]u8 = undefined;
        const i = logical_bytes / slab_bytes;
        try testing.expectEqualStrings(try std.fmt.bufPrint(&expected_key, "blob/{d:0>4}", .{i}), entry.key);
        try testing.expectEqual(slab_bytes, entry.value.len);
        try testing.expect(std.mem.allEqual(u8, entry.value, @intCast(i % 251)));
        logical_bytes += entry.value.len;
    }
    try testing.expectEqual(value_bytes, logical_bytes);
    const indexed_key = try view.getInto("index/title/tiny", &key, null) orelse return error.MissingIndexEntry;
    const indexed_value = try view.getInto(indexed_key, value, null) orelse return error.MissingIndexedRecord;
    try testing.expectEqualStrings("tiny indexed value", indexed_value);
    try testing.expect(cache.counters.reads > 8);
}

test "C016 C080 4 MiB aggregate and index stay below 1 MiB accounted on write and read" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var writes: LiveBytes = .{};
    const descriptor = try writeAggregate(tmp.dir, writes.allocator());
    try testing.expectEqual(514, descriptor.records);
    try testing.expectEqual(0, writes.live);
    try testing.expect(writes.peak + fixed_leaf_bytes < mib);

    var reads: LiveBytes = .{};
    try readAggregate(tmp.dir, descriptor, reads.allocator());
    try testing.expectEqual(0, reads.live);
    try testing.expect(reads.peak + fixed_leaf_bytes < mib);
    std.debug.print("paged aggregate accounted peak bytes: write={d} read={d}\n", .{ writes.peak + fixed_leaf_bytes, reads.peak + fixed_leaf_bytes });
}

test "C016 C080 single 4 MiB leaf value needs caller buffers outside the sub-MiB working set" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const limits: manifest.Limits = .{ .max_value_bytes = value_bytes };
    var buffers: LiveBytes = .{};
    const value = try buffers.allocator().alloc(u8, value_bytes);
    defer buffers.allocator().free(value);
    @memset(value, 0x51);
    for (0..value_bytes / slab_bytes) |i| value[i * slab_bytes] = @intCast(i % 251);

    {
        var default_writer = try disk.Writer.create(io, tmp.dir, "default", root, .{});
        defer default_writer.deinit();
        try testing.expectError(error.ValueLimit, default_writer.append(.{ .key = "blob", .value = value }));
    }
    var writer = try disk.Writer.create(io, tmp.dir, "single", root, limits);
    defer writer.deinit();
    try writer.append(.{ .key = "blob", .value = value });
    const descriptor = try writer.finish();
    try testing.expectEqual(1, descriptor.records);
    try testing.expectEqual(value_bytes, buffers.live);
    try testing.expect(buffers.peak + fixed_leaf_bytes > mib);

    var reads: LiveBytes = .{};
    var cache = try rural.paged_cache.Cache.init(reads.allocator(), 8);
    defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var view = try disk.openRun(reads.allocator(), io, tmp.dir, "single", descriptor, limits, &cache, &pins, 1, null);
    defer view.deinit();
    try testing.expectError(error.BufferTooSmall, view.getInto("blob", value[0 .. value_bytes - 1], null));
    @memset(value, 0);
    const read = try view.getInto("blob", value, null) orelse return error.MissingValue;
    try testing.expectEqual(value_bytes, read.len);
    for (0..value_bytes / slab_bytes) |i| {
        const slab = read[i * slab_bytes ..][0..slab_bytes];
        try testing.expectEqual(@as(u8, @intCast(i % 251)), slab[0]);
        try testing.expect(std.mem.allEqual(u8, slab[1..], 0x51));
    }
    try testing.expect(reads.peak + fixed_leaf_bytes < mib);
    try testing.expect(reads.peak + buffers.live + fixed_leaf_bytes > mib);
}

fn notesRecord(allocator: Allocator, id: []const u8, revision: u64, body: []const u8) ![]const u8 {
    return document.encode(allocator, .{
        .id = id,
        .collection = "notes",
        .schema_id = "note",
        .schema_version = 1,
        .revision = revision,
        .owner_id = "owner",
        .scope_id = "notes",
    }, try document.parseBody(allocator, body));
}

fn request(epoch: u64, context: state.Context, command: state.Command, id: u64) state.Request {
    var identity = [_]u8{0} ** 16;
    std.mem.writeInt(u64, identity[0..8], id, .little);
    return .{ .receipt_epoch = epoch, .context = context, .request_id = identity, .request_hash = state.Engine.hashCommand(command), .command = command };
}

const Graph = struct {
    fn add(db: *Database, mutations: []const state.Mutation) !void {
        const status = try db.status();
        const head = (try db.branchInfo(1, status.context)).head;
        const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations } };
        _ = try db.transact(status.store_id, request(status.receipt_epoch, status.context, command, status.sequence + 100));
    }

    fn nodes(db: *Database, first: usize, end: usize) !void {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const owned = arena.allocator();
        var mutations: std.ArrayList(state.Mutation) = .empty;
        for (first..end) |i| {
            const id = try std.fmt.allocPrint(owned, "n{d:0>3}", .{i});
            try mutations.append(owned, .{ .create = .{ .key = try document.key(owned, "notes", id), .value = try notesRecord(owned, id, 1, "{}") } });
        }
        try add(db, mutations.items);
    }

    fn edges(db: *Database, first: usize, end: usize, comptime shape: enum { chain, fan, parallel }) !void {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const owned = arena.allocator();
        const status = try db.status();
        var snapshot = try db.snapshot(1, status.context);
        defer snapshot.deinit();
        var batch: std.ArrayList(state.Mutation) = .empty;
        for (first..end) |i| {
            const id = try std.fmt.allocPrint(owned, "e{d:0>4}", .{i});
            const from = try std.fmt.allocPrint(owned, "document/notes/n{d:0>3}", .{if (shape == .chain) i else 0});
            const to = try std.fmt.allocPrint(owned, "document/notes/n{d:0>3}", .{if (shape == .parallel) 1 else i + 1});
            const lowered = try relations.createPlan(owned, &snapshot, .{ .id = id, .from = from, .to = to, .kind = "link" });
            try batch.appendSlice(owned, lowered.mutations);
            if (batch.items.len == 300) {
                try add(db, batch.items);
                batch.clearRetainingCapacity();
            }
        }
        if (batch.items.len > 0) try add(db, batch.items);
    }

    fn query(db: *Database, hops: usize, expected_nodes: ?usize) !void {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const owned = arena.allocator();
        var app: App = .{ .database = db, .session_id = .{1} ** 16 };
        const status = try db.status();
        const body = try std.fmt.allocPrint(owned, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"graph\",\"arguments\":{{\"start\":\"document/notes/n000\",\"max_hops\":\"{d}\"}}}}", .{ std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), status.receipt_epoch, "02" ** 16, hops });
        const response = try App.dispatch(&app, .{
            .allocator = owned,
            .io = io,
            .body = body,
            .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
            .route = .query,
            .principal_id = "owner",
            .can_write = true,
        });
        const value = try std.json.parseFromSliceLeaky(std.json.Value, owned, response.body, .{});
        if (expected_nodes) |count| {
            try testing.expect(value.object.get("ok").?.bool);
            const result = value.object.get("result").?.array.items;
            try testing.expectEqual(count, result.len);
            for (result, 0..) |node, i| {
                var key: [32]u8 = undefined;
                try testing.expectEqualStrings(try std.fmt.bufPrint(&key, "document/notes/n{d:0>3}", .{i}), node.string);
            }
        } else {
            try testing.expect(!value.object.get("ok").?.bool);
            try testing.expectEqualStrings("limit_exceeded", value.object.get("error").?.object.get("code").?.string);
            try testing.expect(value.object.get("result") == null);
        }
    }
};

const graph_options: rural.database.Options = .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * mib } };

test "C022 graph Application accepts four hops and refuses five" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "store", graph_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    try Graph.nodes(&db, 0, 6);
    try Graph.edges(&db, 0, 5, .chain);
    try Graph.query(&db, 4, 5);
    try Graph.query(&db, 5, null);
}

test "C022 graph Application accepts 200 nodes and refuses 201" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "store", graph_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    try Graph.nodes(&db, 0, 201);
    try Graph.edges(&db, 0, 199, .fan);
    try Graph.query(&db, 1, 200);
    try Graph.edges(&db, 199, 200, .fan);
    try Graph.query(&db, 1, null);
}

test "C022 graph Application accepts 1000 traversed edges and refuses 1001" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "store", graph_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    try Graph.nodes(&db, 0, 2);
    try Graph.edges(&db, 0, 1000, .parallel);
    try Graph.query(&db, 1, 2);
    try Graph.edges(&db, 1000, 1001, .parallel);
    try Graph.query(&db, 1, null);
}

fn commit(engine: *state.Engine, command: state.Command, id: u64) !void {
    var prepared = try engine.prepare(request(engine.receipt_epochs.active, engine.currentContext(), command, id));
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

fn set(snapshot: *state.Snapshot, key: []const u8, value: []const u8) !void {
    const next = try snapshot.data.put(key, value);
    snapshot.data.deinit();
    snapshot.data = next;
}

fn putSchema(owned: Allocator, snapshot: *state.Snapshot) !void {
    const schema = try rural.schema_catalog.encode(owned, .{ .id = "note", .version = 1, .fields = &.{.{ .name = "title", .primitive = .string }} });
    try set(snapshot, try rural.schema_catalog.key(owned, "notes"), schema);
}

fn fork(engine: *state.Engine) !void {
    try commit(engine, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 0 } }, 1);
}

fn addMergeRecord(owned: Allocator, base: *state.Snapshot, source: *state.Snapshot, index: usize) !void {
    const id = try std.fmt.allocPrint(owned, "n{d:0>3}", .{index});
    const key = try document.key(owned, "notes", id);
    try set(base, key, try notesRecord(owned, id, 1, "{\"title\":\"base\"}"));
    try set(source, key, try notesRecord(owned, id, 2, "{\"title\":\"source\"}"));
}

const MergeWork = struct {
    checkpoints: usize = 0,

    fn count(context: ?*anyopaque) anyerror!void {
        const self: *MergeWork = @ptrCast(@alignCast(context.?));
        self.checkpoints += 1;
    }
};

test "C077 document merge measures 128 replacements and refuses 129" {
    var engine = try state.Engine.init(a, .{ .max_receipts = 4 });
    defer engine.deinit();
    try fork(&engine);
    var base = try engine.snapshot(1);
    defer base.deinit();
    var source = try engine.snapshot(3);
    defer source.deinit();
    var fixture = std.heap.ArenaAllocator.init(a);
    defer fixture.deinit();
    const owned = fixture.allocator();
    try putSchema(owned, &base);
    try putSchema(owned, &source);
    for (0..128) |i| try addMergeRecord(owned, &base, &source, i);

    var measured: LiveBytes = .{};
    var work: MergeWork = .{};
    {
        var results = std.heap.ArenaAllocator.init(measured.allocator());
        defer results.deinit();
        const start = std.Io.Clock.Timestamp.now(io, .awake);
        const plan = try merge.compare(results.allocator(), root.store_id, "notes", &base, &source, &base, .{ .checkpoint = MergeWork.count, .context = &work });
        const writes = try merge.resolve(results.allocator(), &plan, .{2} ** 16, &.{});
        const elapsed = start.untilNow(io);
        try testing.expectEqual(128, plan.changes.len);
        try testing.expectEqual(128, writes.len);
        for (writes, 0..) |item, i| {
            var id: [4]u8 = undefined;
            try testing.expectEqualStrings(try std.fmt.bufPrint(&id, "n{d:0>3}", .{i}), item.write.id);
            try testing.expectEqual(1, item.write.expected_revision.?);
            try testing.expectEqualStrings("{\"title\":\"source\"}", item.write.body_json);
        }
        try testing.expect(work.checkpoints >= 128);
        std.debug.print("document merge: replacements={d} comparison checkpoints={d} result allocator peak bytes={d} compare+resolve us={d}\n", .{ writes.len, work.checkpoints, measured.peak, elapsed.raw.toMicroseconds() });
    }
    try testing.expectEqual(0, measured.live);
    try addMergeRecord(owned, &base, &source, 128);
    try testing.expectError(error.MergeLimit, merge.compare(owned, root.store_id, "notes", &base, &source, &base, null));
}

test "C077 document merge admits 8 MiB of snapshot values and refuses one extra byte" {
    var engine = try state.Engine.init(a, .{ .max_receipts = 4 });
    defer engine.deinit();
    try fork(&engine);
    var base = try engine.snapshot(1);
    defer base.deinit();
    var source = try engine.snapshot(3);
    defer source.deinit();
    var fixture = std.heap.ArenaAllocator.init(a);
    defer fixture.deinit();
    const owned = fixture.allocator();
    try putSchema(owned, &base);
    try putSchema(owned, &source);
    try addMergeRecord(owned, &base, &source, 0);
    const schema_key = try rural.schema_catalog.key(owned, "notes");
    const source_bytes = source.get(schema_key).?.len + source.get("document/notes/n000").?.len;
    const filler = try owned.alloc(u8, 8 * mib - source_bytes + 1);
    @memset(filler, 'x');
    try set(&source, "unrelated", filler[0 .. filler.len - 1]);
    const plan = try merge.compare(owned, root.store_id, "notes", &base, &source, &base, null);
    try testing.expectEqual(1, plan.changes.len);
    try set(&source, "unrelated", filler);
    try testing.expectError(error.MergeLimit, merge.compare(owned, root.store_id, "notes", &base, &source, &base, null));
}
