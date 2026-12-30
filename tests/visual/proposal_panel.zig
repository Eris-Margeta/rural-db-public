const std = @import("std");
const m = @import("rural").visual_proposal_panel;
const a = std.testing.allocator;
const io = std.testing.io;
var entered: std.Io.Event = .unset;
var release: std.Io.Event = .unset;
var exited: std.atomic.Value(bool) = .init(false);
fn snapshot(allocator: std.mem.Allocator, principal: m.Principal, query: m.client.Query) !m.client.Snapshot {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const aa = arena.allocator();
    const entries = try aa.alloc(m.client.Entry, 0);
    const owned = try aa.dupe(u8, query.arguments);
    return .{ .arena = arena, .stamp = .{ .store_id = @splat(1), .branch_id = 2, .snapshot = 1, .schema_version = 1, .metric_version = 0, .authority_epoch = 1, .coverage_position = 1 }, .principal = principal, .query = .{ .mode = query.mode, .arguments = owned }, .proposals = entries, .tasks = &.{}, .comparison = null };
}
fn delayed(allocator: std.mem.Allocator, runtime: std.Io, directory: []const u8, _: ?[16]u8, principal: m.Principal, query: m.client.Query) !m.client.Snapshot {
    const owned = try allocator.dupe(u8, directory);
    defer allocator.free(owned);
    defer exited.store(true, .release);
    entered.set(runtime);
    try release.wait(runtime);
    try std.testing.expectEqualStrings("directory", owned);
    return snapshot(allocator, principal, query);
}
fn fail(_: std.mem.Allocator, _: std.Io, _: []const u8, _: ?[16]u8, _: m.Principal, _: m.client.Query) !m.client.Snapshot {
    return error.TestFailure;
}
fn reset() void {
    entered = .unset;
    release = .unset;
    exited.store(false, .release);
}
fn wait(w: *m.Worker) !void {
    while (!w.done.load(.acquire)) try std.Io.sleep(io, .fromMilliseconds(1), .awake);
}
test "panel changes immediately discard projection and reject late private completion" {
    var panel = m.Panel.init();
    defer panel.deinit();
    var first = m.Completion{ .generation = 0, .snapshot = try snapshot(a, .fixture_a, .{}) };
    try std.testing.expect(panel.adopt(&first));
    try std.testing.expectError(error.PendingMutation, panel.setPrincipal(.fixture_b, true));
    try std.testing.expect(panel.snapshot != null);
    var late = m.Completion{ .generation = 0, .snapshot = try snapshot(a, .fixture_a, .{}) };
    try panel.setPrincipal(.fixture_b, false);
    try std.testing.expect(panel.snapshot == null);
    try std.testing.expect(!panel.adopt(&late));
    var current = m.Completion{ .generation = panel.generation, .snapshot = try snapshot(a, .fixture_b, .{}) };
    try std.testing.expect(panel.adopt(&current));
    try panel.setQuery(.{ .mode = .tasks });
    try std.testing.expect(panel.snapshot == null);
    var wrong_query = m.Completion{ .generation = panel.generation, .snapshot = try snapshot(a, .fixture_b, .{}) };
    try std.testing.expect(!panel.adopt(&wrong_query));
    panel.readFailed();
    try std.testing.expect(panel.snapshot == null);
}
test "worker copies query and path, poll pending, busy until consumed, transferred arena survives deinit" {
    reset();
    var path = "directory".*;
    var w = try m.Worker.init(a, io, &path);
    var closed = false;
    defer if (!closed) w.deinit();
    path[0] = 'X';
    w.load_fn = delayed;
    var draft = "{}".*;
    const query = m.client.Query{ .arguments = &draft };
    try w.start(null, .fixture_b, query, 7);
    draft[0] = 'X';
    try entered.wait(io);
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectError(error.Busy, w.start(null, .owner, .{}, 9));
    release.set(io);
    try wait(&w);
    try std.testing.expectError(error.Busy, w.start(null, .owner, .{}, 9));
    var result = (try w.poll()).?;
    defer result.deinit();
    w.deinit();
    closed = true;
    try std.testing.expectEqual(@as(u64, 7), result.generation);
    try std.testing.expectEqual(m.Principal.fixture_b, result.snapshot.principal);
    try std.testing.expectEqualStrings("{}", result.snapshot.query.arguments);
}
test "cancel drains callback and errors consumed once permit retry" {
    reset();
    var w = try m.Worker.init(a, io, "directory");
    w.load_fn = delayed;
    try w.start(null, .fixture_a, .{}, 1);
    try entered.wait(io);
    w.deinit();
    try std.testing.expect(exited.load(.acquire));
    w = try m.Worker.init(a, io, "directory");
    defer w.deinit();
    w.load_fn = fail;
    try w.start(null, .fixture_a, .{}, 2);
    try wait(&w);
    try std.testing.expectError(error.TestFailure, w.poll());
    try std.testing.expect((try w.poll()) == null);
    try w.start(null, .fixture_a, .{}, 3);
    try wait(&w);
    try std.testing.expectError(error.TestFailure, w.poll());
}
fn allocation(allocator: std.mem.Allocator) !void {
    var w = try m.Worker.init(allocator, io, "directory");
    defer w.deinit();
    var p = m.Panel.init();
    defer p.deinit();
    var result = m.Completion{ .generation = 0, .snapshot = try snapshot(allocator, .fixture_a, .{}) };
    _ = p.adopt(&result);
}
test "worker and projection allocation rollback" {
    try std.testing.checkAllAllocationFailures(a, allocation, .{});
}
test "panel copies mutable query and rejects stale comparison bytes" {
    var p = m.Panel.init();
    defer p.deinit();
    var bytes = "{ }".*;
    try p.setQuery(.{ .arguments = &bytes });
    bytes[0] = 'X';
    try std.testing.expectEqualStrings("{ }", p.query.arguments);
    var stale = m.Completion{ .generation = p.generation, .snapshot = try snapshot(a, .fixture_a, .{}) };
    try std.testing.expect(!p.adopt(&stale));
}
