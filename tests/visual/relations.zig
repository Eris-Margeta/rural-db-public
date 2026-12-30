const std = @import("std");
const rural = @import("rural");
const Panel = rural.visual_relations.Panel;
const Snapshot = rural.client_relations.Snapshot;
fn snapshot(a: std.mem.Allocator, source: []const u8, head: u64, receipt_epoch: u64) !Snapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const copied = try arena.allocator().dupe(u8, source);
    return .{ .arena = arena, .source = copied, .edges = &.{}, .receipt_epoch = receipt_epoch, .stamp = .{ .store_id = .{1} ** 16, .branch_id = 1, .snapshot = head, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = head } };
}
fn lifecycle(a: std.mem.Allocator) !void {
    var source = [_]u8{ 'd', 'o', 'c', 'u', 'm', 'e', 'n', 't', '/', 't', '/', 'a' };
    var p = try Panel.init(a, &source);
    defer p.deinit(a);
    source[11] = 'z';
    try std.testing.expectEqualStrings("document/t/a", p.source);
    var wrong = try snapshot(a, "document/t/b", 90, 22);
    defer wrong.deinit();
    try std.testing.expectError(error.SelectionMismatch, p.accept(wrong, .{1} ** 16, 1));
    try std.testing.expect(!p.fresh);
    var right = try snapshot(a, "document/t/a", 37, 23);
    p.accept(right, .{1} ** 16, 1) catch |err| {
        right.deinit();
        return err;
    };
    p.beginCreate();
    @memcpy(p.storage[0][0..12], "document/t/b");
    p.lengths[0] = 12;
    @memcpy(p.storage[1][0..5], "links");
    p.lengths[1] = 5;
    const raw = "{\"nested\":{\"x\":[1,true]}}";
    @memcpy(p.storage[2][0..raw.len], raw);
    p.lengths[2] = raw.len;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var command = try p.prepare(a, arena.allocator(), .{2} ** 16, "edge");
    defer command.deinit(a);
    try std.testing.expectEqual(@as(u64, 23), command.receipt_epoch);
    const parsed = try std.json.parseFromSlice(std.json.Value, arena.allocator(), command.body, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("23", parsed.value.object.get("receipt_epoch").?.string);
    try std.testing.expectEqualStrings("37", parsed.value.object.get("expected_head").?.string);
    const args = parsed.value.object.get("arguments").?.object;
    try std.testing.expectEqualStrings("document/t/a", args.get("from").?.string);
    try std.testing.expect(args.get("properties").?.object.get("nested").?.object.get("x").?.array.items[1].bool);
    p.fresh = false;
    try std.testing.expectError(error.StaleRelations, p.prepare(a, arena.allocator(), .{3} ** 16, "edge"));
}
test "frozen source, exact panel head, nested properties and stale gate" {
    try lifecycle(std.testing.allocator);
}
test "panel allocation rollback" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, lifecycle, .{});
}

test "relation labels distinguish control identities and never split UTF8" {
    const ui = rural.visual_relations;
    var buffer: [1024]u8 = undefined;
    try std.testing.expectEqualStrings("\"a\\u0000b\\n\\t\\r\\u001b\\\"\\\\\"", try ui.display(&buffer, "a\x00b\n\t\r\x1b\"\\"));
    try std.testing.expectEqualStrings("\"a\"", try ui.display(&buffer, "a"));
    try std.testing.expectEqualStrings("Č", ui.preview("Čž", 3));
    try std.testing.expect(std.unicode.utf8ValidateSlice(ui.preview("Čž", 3)));
}
