const std = @import("std");
const worker = @import("rural").visual_service_worker;
const Worker = worker.Worker;
const view = worker.view;
var entered: std.Io.Event = .unset;
var release: std.Io.Event = .unset;
var exited: std.atomic.Value(bool) = .init(false);

fn delayed(a: std.mem.Allocator, io: std.Io, directory: []const u8, expected: ?[16]u8, branch: u64, collection: []const u8) !view.Snapshot {
    const scratch = try a.dupe(u8, "owned until drain");
    defer a.free(scratch);
    defer exited.store(true, .release);
    entered.set(io);
    try release.wait(io);
    try std.testing.expectEqualStrings("directory", directory);
    try std.testing.expectEqualStrings("items", collection);
    try std.testing.expectEqual(@as(u64, 7), branch);
    try std.testing.expect(expected == null);
    const records = try a.alloc([]u8, 1);
    errdefer a.free(records);
    records[0] = try a.dupe(u8, "record");
    errdefer a.free(records[0]);
    const schema_json = try a.dupe(u8, "owned schema");
    return .{ .stamp = .{ .store_id = @splat(0), .branch_id = branch, .snapshot = 1, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 }, .records = records, .schema_json = schema_json };
}
fn fail(_: std.mem.Allocator, _: std.Io, _: []const u8, _: ?[16]u8, _: u64, _: []const u8) !view.Snapshot {
    return error.TestLoadFailure;
}
fn reset() void {
    entered = .unset;
    release = .unset;
    exited.store(false, .release);
}
fn waitDone(w: *Worker) !void {
    while (!w.done.load(.acquire)) try std.Io.sleep(w.io, .fromMilliseconds(1), .awake);
}

test "service worker pending read is nonblocking, busy until consumed, and transfers ownership" {
    reset();
    const a = std.testing.allocator;
    const io = std.testing.io;
    var w = try Worker.init(a, io, "directory");
    var closed = false;
    defer if (!closed) w.deinit();
    w.load_fn = delayed;
    var collection = [_]u8{ 'i', 't', 'e', 'm', 's' };
    try w.start(null, 7, &collection);
    collection[0] = 'X';
    try entered.wait(io);
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectError(error.Busy, w.start(null, 7, "items"));
    release.set(io);
    try waitDone(&w);
    try std.testing.expectError(error.Busy, w.start(null, 7, "items"));
    var result = (try w.poll()).?;
    defer result.deinit(a);
    try std.testing.expect((try w.poll()) == null);
    w.deinit();
    closed = true;
    try std.testing.expectEqualStrings("record", result.documents.records[0]);
    try std.testing.expectEqualStrings("owned schema", result.documents.schema_json.?);
}

test "service worker loader failure is delivered once and allows retry" {
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.load_fn = fail;
    for (0..2) |_| {
        try w.start(null, 7, "items");
        try waitDone(&w);
        try std.testing.expectError(error.TestLoadFailure, w.poll());
        // The failing loader created no payload for deinit to free if this assertion fails.
        errdefer w.result = null;
        try std.testing.expect(w.result == null);
        try std.testing.expect((try w.poll()) == null);
    }
}

test "service worker transfers a successful retry after a loader failure" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.load_fn = fail;
    try w.start(null, 7, "items");
    try waitDone(&w);
    try std.testing.expectError(error.TestLoadFailure, w.poll());

    w.load_fn = delayed;
    try w.start(null, 7, "items");
    try entered.wait(w.io);
    release.set(w.io);
    try waitDone(&w);
    var recovered = (try w.poll()).?;
    defer recovered.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.eql(u8, "record", recovered.documents.records[0]));
    try std.testing.expect((try w.poll()) == null);
}

test "service worker cancellation drains loader before reclaiming inputs" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    w.load_fn = delayed;
    try w.start(null, 7, "items");
    try entered.wait(w.io);
    w.deinit();
    try std.testing.expect(exited.load(.acquire));
}

fn allocations(a: std.mem.Allocator) !void {
    var w = try Worker.init(a, std.testing.io, "directory");
    defer w.deinit();
    w.load_fn = fail;
    try w.start(null, 7, "items");
    try waitDone(&w);
    try std.testing.expectError(error.TestLoadFailure, w.poll());
}
test "service worker init and failed start allocation rollback" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocations, .{});
}

test "service worker deinit reclaims completed unread snapshot" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.load_fn = delayed;
    try w.start(null, 7, "items");
    release.set(w.io);
    try waitDone(&w);
}

fn resultAllocations(a: std.mem.Allocator) !void {
    reset();
    var w = try Worker.init(a, std.testing.io, "directory");
    defer w.deinit();
    w.load_fn = delayed;
    release.set(w.io);
    try w.start(null, 7, "items");
    try waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit(a);
    try std.testing.expectEqualStrings("record", result.documents.records[0]);
    try std.testing.expectEqualStrings("owned schema", result.documents.schema_json.?);
}
test "service worker background allocation failure drains and frees partial output" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, resultAllocations, .{});
}

fn delayedRelations(a: std.mem.Allocator, io: std.Io, directory: []const u8, expected: ?[16]u8, branch: u64, source: []const u8) !worker.relations.Snapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const copied = try arena.allocator().dupe(u8, source);
    defer exited.store(true, .release);
    entered.set(io);
    try release.wait(io);
    try std.testing.expectEqualStrings("directory", directory);
    try std.testing.expectEqualStrings("document/items/a", source);
    try std.testing.expectEqual(@as(u64, 7), branch);
    try std.testing.expect(expected == null);
    return .{ .arena = arena, .stamp = .{ .store_id = @splat(0), .branch_id = branch, .snapshot = 1, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 }, .source = copied, .edges = &.{} };
}
test "relation worker copies selection, shares admission, and transfers arena beyond shutdown" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    var closed = false;
    defer if (!closed) w.deinit();
    w.relations_load_fn = delayedRelations;
    var selected = "document/items/a".*;
    try w.startRelations(null, 7, &selected);
    selected[0] = 'X';
    try entered.wait(w.io);
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectError(error.Busy, w.start(null, 7, "items"));
    release.set(w.io);
    try waitDone(&w);
    try std.testing.expectError(error.Busy, w.startRelations(null, 7, "document/items/a"));
    var result = (try w.poll()).?;
    defer result.deinit(std.testing.allocator);
    w.deinit();
    closed = true;
    try std.testing.expectEqualStrings("document/items/a", result.relations.source);
}
test "relation worker cancellation drains arena owner" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    w.relations_load_fn = delayedRelations;
    try w.startRelations(null, 7, "document/items/a");
    try entered.wait(w.io);
    w.deinit();
    try std.testing.expect(exited.load(.acquire));
}
fn relationAllocations(a: std.mem.Allocator) !void {
    reset();
    var w = try Worker.init(a, std.testing.io, "directory");
    defer w.deinit();
    w.relations_load_fn = delayedRelations;
    release.set(w.io);
    try w.startRelations(null, 7, "document/items/a");
    try waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit(a);
}
test "relation worker allocation rollback and unread payload cleanup" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, relationAllocations, .{});
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.relations_load_fn = delayedRelations;
    release.set(w.io);
    try w.startRelations(null, 7, "document/items/a");
    try waitDone(&w);
}

fn delayedSky(a: std.mem.Allocator, io: std.Io, directory: []const u8, expected: [16]u8, query: worker.sky.Query) !worker.sky.Snapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    defer exited.store(true, .release);
    entered.set(io);
    try release.wait(io);
    try std.testing.expectEqualStrings("directory", directory);
    try std.testing.expectEqual([_]u8{1} ** 16, expected);
    try std.testing.expectEqualStrings("metric", query.metric_id);
    try std.testing.expectEqualStrings("island", query.island_id);
    try std.testing.expectEqualStrings("source", query.required_sources[0]);
    const owned = arena.allocator();
    var copied = query;
    copied.metric_id = try owned.dupe(u8, query.metric_id);
    copied.island_id = try owned.dupe(u8, query.island_id);
    const sources = try owned.alloc([]const u8, 1);
    sources[0] = try owned.dupe(u8, query.required_sources[0]);
    copied.required_sources = sources;
    return .{ .arena = arena, .stamp = .{ .store_id = expected, .branch_id = 1, .snapshot = 3, .schema_version = 1, .metric_version = 1, .authority_epoch = 2, .coverage_position = 3 }, .query = copied, .summary = .{ .value = 9007199254740993, .definition = .{ .id = copied.metric_id, .version = 1, .source_metric = copied.metric_id, .aggregation = .count }, .coverage = .{ .expected_sources = 1, .covered_sources = 1, .processed_position = 3 }, .main_head = 3, .control_head = 2, .observed_sequence = 3, .processed_position = 3 } };
}
fn skyQuery() worker.sky.Query {
    return .{ .metric_id = "metric", .metric_version = 1, .island_id = "island", .required_sources = &.{"source"}, .as_of_ms = 20, .start_ms = 0, .end_ms = 20 };
}
fn delayedCatalog(a: std.mem.Allocator, io: std.Io, _: []const u8, _: ?[16]u8) !worker.sky.CatalogSnapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    defer exited.store(true, .release);
    entered.set(io);
    try release.wait(io);
    return .{ .arena = arena, .stamp = .{ .store_id = @splat(1), .branch_id = 2, .snapshot = 2, .schema_version = 1, .metric_version = 0, .authority_epoch = 2, .coverage_position = 3 }, .control_head = 2, .config = .{} };
}
test "Sky worker owns every query slice before async launch and transfers result" {
    reset();
    const a = std.testing.allocator;
    var w = try Worker.init(a, std.testing.io, "directory");
    var closed = false;
    defer if (!closed) w.deinit();
    w.sky_analytics_load_fn = delayedSky;
    var input = std.heap.ArenaAllocator.init(a);
    var q = skyQuery();
    q.metric_id = try input.allocator().dupe(u8, q.metric_id);
    q.island_id = try input.allocator().dupe(u8, q.island_id);
    const sources = try input.allocator().alloc([]const u8, 1);
    sources[0] = try input.allocator().dupe(u8, "source");
    q.required_sources = sources;
    try w.startSkyAnalytics(@splat(1), q);
    @memset(@constCast(q.metric_id), 'X');
    @memset(@constCast(q.island_id), 'Y');
    @memset(@constCast(sources[0]), 'Z');
    input.deinit();
    try entered.wait(w.io);
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectError(error.Busy, w.startSkyCatalog(null));
    release.set(w.io);
    try waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit(a);
    w.deinit();
    closed = true;
    try std.testing.expectEqualStrings("source", result.sky_analytics.query.required_sources[0]);
    try std.testing.expectEqual(@as(i64, 9007199254740993), result.sky_analytics.summary.value);
}
test "Sky worker cancellation drains query and catalog callbacks" {
    for (0..2) |kind| {
        reset();
        var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
        w.sky_analytics_load_fn = delayedSky;
        w.sky_catalog_load_fn = delayedCatalog;
        if (kind == 0) try w.startSkyAnalytics(@splat(1), skyQuery()) else try w.startSkyCatalog(null);
        try entered.wait(w.io);
        w.deinit();
        try std.testing.expect(exited.load(.acquire));
    }
}
fn skyAllocations(a: std.mem.Allocator) !void {
    reset();
    var w = try Worker.init(a, std.testing.io, "directory");
    defer w.deinit();
    w.sky_analytics_load_fn = delayedSky;
    release.set(w.io);
    try w.startSkyAnalytics(@splat(1), skyQuery());
    try waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit(a);
    try std.testing.expect(w.query == null and w.query_arena == null);
}
test "Sky worker allocation failures release query arena and partial callback output" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, skyAllocations, .{});
}
test "Sky worker shutdown reclaims unread catalog and analytics snapshots" {
    for (0..2) |kind| {
        reset();
        var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
        defer w.deinit();
        w.sky_analytics_load_fn = delayedSky;
        w.sky_catalog_load_fn = delayedCatalog;
        release.set(w.io);
        if (kind == 0) try w.startSkyAnalytics(@splat(1), skyQuery()) else try w.startSkyCatalog(null);
        try waitDone(&w);
    }
}
fn failSky(_: std.mem.Allocator, _: std.Io, _: []const u8, _: [16]u8, _: worker.sky.Query) !worker.sky.Snapshot {
    return error.TestLoadFailure;
}
test "Sky worker rejects invalid queries before admission and releases failed job for retry" {
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.sky_analytics_load_fn = failSky;
    var q = skyQuery();
    q.required_sources = &.{ "source", "source" };
    try std.testing.expectError(error.InvalidSkyQuery, w.startSkyAnalytics(@splat(1), q));
    try std.testing.expect(w.future == null and w.query_arena == null);
    for (0..2) |_| {
        try w.startSkyAnalytics(@splat(1), skyQuery());
        try waitDone(&w);
        try std.testing.expectError(error.TestLoadFailure, w.poll());
        try std.testing.expect(w.query == null and w.query_arena == null);
        try std.testing.expect((try w.poll()) == null);
    }
}

fn delayedBranches(a: std.mem.Allocator, io: std.Io, directory: []const u8, expected: ?[16]u8) !worker.branches.Snapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const entries = try arena.allocator().alloc(worker.branches.Entry, 1);
    defer exited.store(true, .release);
    entered.set(io);
    try release.wait(io);
    try std.testing.expectEqualStrings("directory", directory);
    try std.testing.expect(expected == null);
    entries[0] = .{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 0, .deleted = false, .record_count = 0 };
    return .{ .arena = arena, .entries = entries, .observed_sequence = 0, .stamp = .{ .store_id = @splat(0), .branch_id = 1, .snapshot = 0, .schema_version = 1, .metric_version = 0, .authority_epoch = 1, .coverage_position = 0 } };
}
test "branch inventory worker stays nonblocking and transfers owned snapshot" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.branches_load_fn = delayedBranches;
    try w.startBranches(null);
    try entered.wait(w.io);
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectError(error.Busy, w.startBranches(null));
    release.set(w.io);
    try waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 1), result.branches.entries[0].id);
}
test "branch inventory cancellation drains before freeing owned result storage" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    w.branches_load_fn = delayedBranches;
    try w.startBranches(null);
    try entered.wait(w.io);
    w.deinit();
    try std.testing.expect(exited.load(.acquire));
}
fn mergeQuery() worker.merge.Query {
    return .{ .source_branch_id = 3, .source_head = 7, .target_branch_id = 1, .target_head = 5, .collection = "notes" };
}
fn delayedMerge(a: std.mem.Allocator, io: std.Io, directory: []const u8, expected: ?[16]u8, query: worker.merge.Query) !worker.merge.Snapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    defer exited.store(true, .release);
    entered.set(io);
    try release.wait(io);
    try std.testing.expectEqualStrings("directory", directory);
    try std.testing.expect(expected == null);
    try std.testing.expectEqualStrings("notes", query.collection);
    try std.testing.expectEqual(@as(u64, 3), query.source_branch_id);
    try std.testing.expectEqual(@as(u64, 5), query.target_head);
    var owned = query;
    owned.collection = try arena.allocator().dupe(u8, query.collection);
    return .{ .arena = arena, .stamp = .{ .store_id = @splat(1), .branch_id = 1, .snapshot = 5, .schema_version = 1, .metric_version = 0, .authority_epoch = 2, .coverage_position = 7 }, .query = owned, .base_head = 2, .plan_hash = @splat(9), .changes = &.{} };
}
test "merge worker owns collection before callback reads and result survives shutdown" {
    reset();
    const a = std.testing.allocator;
    var w = try Worker.init(a, std.testing.io, "directory");
    var closed = false;
    defer if (!closed) w.deinit();
    w.merge_load_fn = delayedMerge;
    const collection = try a.dupe(u8, "notes");
    var query = mergeQuery();
    query.collection = collection;
    w.startMerge(null, query) catch |err| {
        a.free(collection);
        return err;
    };
    @memset(collection, 'X');
    a.free(collection);
    try entered.wait(w.io);
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectError(error.Busy, w.startBranches(null));
    try std.testing.expectError(error.Busy, w.startMerge(null, mergeQuery()));
    release.set(w.io);
    try waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit(a);
    try std.testing.expect(w.merge_query == null and w.collection == null);
    try std.testing.expect((try w.poll()) == null);
    w.deinit();
    closed = true;
    try std.testing.expectEqualStrings("notes", result.merge.query.collection);
    try std.testing.expectEqual(@as(u8, 9), result.merge.plan_hash[0]);
}
fn mergeAllocations(a: std.mem.Allocator) !void {
    reset();
    var w = try Worker.init(a, std.testing.io, "directory");
    defer w.deinit();
    w.merge_load_fn = delayedMerge;
    release.set(w.io);
    try w.startMerge(null, mergeQuery());
    try waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit(a);
    try std.testing.expectEqualStrings("notes", result.merge.query.collection);
}
test "merge worker OOM releases copied input and partial result" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, mergeAllocations, .{});
}
test "merge worker drains cancellation and reclaims completed unread result" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    w.merge_load_fn = delayedMerge;
    try w.startMerge(null, mergeQuery());
    try entered.wait(w.io);
    w.deinit();
    try std.testing.expect(exited.load(.acquire));
    reset();
    var unread = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer unread.deinit();
    unread.merge_load_fn = delayedMerge;
    release.set(unread.io);
    try unread.startMerge(null, mergeQuery());
    try waitDone(&unread);
}
fn failMerge(_: std.mem.Allocator, _: std.Io, _: []const u8, _: ?[16]u8, _: worker.merge.Query) !worker.merge.Snapshot {
    return error.TestLoadFailure;
}
test "merge worker validates before admission and failure can be consumed then retried" {
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.merge_load_fn = failMerge;
    var invalid = mergeQuery();
    invalid.source_branch_id = invalid.target_branch_id;
    try std.testing.expectError(error.InvalidMerge, w.startMerge(null, invalid));
    try std.testing.expect(w.future == null and w.collection == null and w.merge_query == null);
    for (0..2) |_| {
        try w.startMerge(null, mergeQuery());
        try waitDone(&w);
        try std.testing.expectError(error.TestLoadFailure, w.poll());
        try std.testing.expect(w.collection == null and w.merge_query == null);
        try std.testing.expect((try w.poll()) == null);
    }
}
