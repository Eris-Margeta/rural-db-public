const std = @import("std");
const rural = @import("rural");
const policy = rural.receipt_feed_policy;
const a = std.testing.allocator;
fn is(id: []const u8, other: []const u8) bool { return std.mem.eql(u8, id, other); }
fn string(value: std.json.Value, name: []const u8) ![]const u8 {
    const found = value.object.get(name) orelse return error.MissingFixtureField;
    if (found != .string) return error.InvalidFixtureField;
    return found.string;
}
fn capacityCase(id: []const u8, expected: []const u8) !void {
    var limits: rural.state_engine.Limits = .{ .max_receipts = 4 };
    var used: usize = 4;
    var lookup: policy.Lookup = .absent;
    if (is(id, "capacity_empty")) used = 0
    else if (is(id, "capacity_last_room")) used = 3
    else if (is(id, "capacity_full_replay")) lookup = .matching
    else if (is(id, "capacity_full_conflict")) lookup = .conflict
    else if (is(id, "capacity_invalid_used")) used = 5
    else if (is(id, "capacity_zero_limit")) { used = 0; limits.max_receipts = 0; }
    else if (is(id, "capacity_room_conflict")) { used = 2; lookup = .conflict; }
    else if (!is(id, "capacity_full_new")) return error.UnknownFixtureCase;
    if (policy.capacity(used, limits, lookup)) |decision| try std.testing.expectEqualStrings(expected, @tagName(decision))
    else |err| try std.testing.expectEqualStrings(expected, @errorName(err));
    // Inputs are copies; no receipt owner or state is constructed by this leaf.
}
fn rangeCase(case: std.json.Value, id: []const u8, expected: []const u8) !void {
    var cursor: policy.Cursor = .{ .store_id = .{1} ** 16, .branch_id = 1, .selector_hash = .{2} ** 32,
        .context = .{ .authorization_epoch = 3, .catalog_version = 4 }, .snapshot_sequence = 2, .applied_sequence = 4, .expires_at_ms = 10 };
    var coverage: policy.Coverage = .{ .store_id = cursor.store_id, .branch_id = 1, .selector_hash = cursor.selector_hash,
        .context = cursor.context, .floor = 2, .committed_sequence = 8, .now_ms = 5 };
    if (is(id, "range_empty")) cursor.applied_sequence = 8
    else if (is(id, "range_floor_equal")) coverage.floor = 4
    else if (is(id, "range_below_floor")) coverage.floor = 5
    else if (is(id, "range_cursor_ahead")) cursor.applied_sequence = 9
    else if (is(id, "range_floor_ahead")) coverage.floor = 9
    else if (is(id, "range_snapshot_after_cursor")) cursor.snapshot_sequence = 5
    else if (is(id, "range_branch_mismatch")) cursor.branch_id = 3
    else if (is(id, "range_store_mismatch")) cursor.store_id = .{7} ** 16
    else if (is(id, "range_selector_mismatch")) cursor.selector_hash = .{7} ** 32
    else if (is(id, "range_authority_changed")) coverage.context.authorization_epoch = 5
    else if (is(id, "range_catalog_changed")) coverage.context.catalog_version = 5
    else if (is(id, "range_expired")) coverage.now_ms = 11
    else if (is(id, "range_expiry_equal")) coverage.now_ms = 10
    else if (is(id, "range_zero_store")) cursor.store_id = .{0} ** 16
    else if (is(id, "range_invalid_branch")) coverage.branch_id = 2
    else if (is(id, "range_max_empty") or is(id, "range_max_tail")) {
        coverage.committed_sequence = 18446744073709551615;
        cursor.applied_sequence = if (is(id, "range_max_empty")) 18446744073709551615 else 18446744073709551614;
    } else if (is(id, "range_unknown_version")) cursor.version = 2
    else if (!is(id, "range_normal")) return error.UnknownFixtureCase;
    if (policy.range(cursor, coverage)) |bounds| {
        try std.testing.expectEqualStrings("range", expected);
        try std.testing.expectEqual(try rural.product_wire.parseDecimal(try string(case, "from_exclusive")), bounds.from_exclusive);
        try std.testing.expectEqual(try rural.product_wire.parseDecimal(try string(case, "through_inclusive")), bounds.through_inclusive);
        try std.testing.expectEqual(bounds.from_exclusive == bounds.through_inclusive, bounds.empty());
    } else |err| try std.testing.expectEqualStrings(expected, @errorName(err));
}
test "F04 literal tiny policy corpus preserves retries and refuses unavailable lifecycle or delivery" {
    const fixture = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "tests/fixtures/prototype/v1/receipt-feed-policy.json", a, .limited(64 * 1024));
    defer a.free(fixture);
    try std.testing.expect(fixture.len <= 64 * 1024);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, fixture, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("fixture_version").?.integer);
    const cases = parsed.value.object.get("cases").?.array.items;
    try std.testing.expectEqual(@as(usize, 32), cases.len);
    for (cases) |case| {
        const id = try string(case, "id"); const expected = try string(case, "expected");
        if (std.mem.startsWith(u8, id, "capacity_")) try capacityCase(id, expected)
        else if (std.mem.startsWith(u8, id, "range_")) try rangeCase(case, id, expected)
        else if (is(id, "feed_delivery")) {
            if (policy.requireFeedDelivery()) |_| return error.UnexpectedFeedDelivery
            else |err| try std.testing.expectEqualStrings(expected, @errorName(err));
        } else {
            const operation: policy.Lifecycle = if (is(id, "lifecycle_seal")) .seal else if (is(id, "lifecycle_successor")) .publish_successor
                else if (is(id, "lifecycle_retire")) .retire else if (is(id, "lifecycle_prune")) .prune else return error.UnknownFixtureCase;
            if (policy.requireLifecycle(operation)) |_| return error.UnexpectedLifecycle
            else |err| try std.testing.expectEqualStrings(expected, @errorName(err));
        }
    }
}
