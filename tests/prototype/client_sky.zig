const std = @import("std");
const rural = @import("rural");
const sky = rural.client_sky;
const a = std.testing.allocator;
const store = [_]u8{1} ** 16;
const request = "02020202020202020202020202020202";
const q: sky.Query = .{ .metric_id = "revenue", .metric_version = 2, .island_id = "north", .required_sources = &.{ "one", "two" }, .as_of_ms = 900, .start_ms = -10, .end_ms = 900 };
const analytics =
    \\{"protocol":"rural.prototype/2","request_id":"02020202020202020202020202020202","ok":true,"result":{"value":"9007199254740993","metric":{"id":"revenue","version":"2","source_metric":"sale","aggregation":"sum","unit":{"asset":"EUR","scale":"2"}},"island_id":"north","as_of_ms":"900","start_ms":"-10","end_ms":"900","main_snapshot":"9","control_snapshot":"7","observed_sequence":"9","processed_position":"9","coverage":{"expected_sources":"2","covered_sources":"1","external_completeness":"unknown"}},"delivery_authority_epoch":"8","view":{"store_id":"01010101010101010101010101010101","branch_id":"1","snapshot":"9","schema_version":"1","metric_version":"2","authority_epoch":"8","coverage_position":"9"}}
;
fn decoded(allocator: std.mem.Allocator, raw: []const u8) !rural.client.Response {
    return rural.client.decode(allocator, raw, request);
}
fn page(allocator: std.mem.Allocator, source_json: []const u8, metric_json: []const u8, total: []const u8, next: []const u8) !rural.client.Response {
    const raw = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"ok\":true,\"result\":{{\"sources\":{s},\"metrics\":{s},\"control_snapshot\":\"7\",\"next_offset\":{s},\"total\":\"{s}\"}},\"delivery_authority_epoch\":\"8\",\"view\":{{\"store_id\":\"01010101010101010101010101010101\",\"branch_id\":\"2\",\"snapshot\":\"7\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"8\",\"coverage_position\":\"9\"}}}}", .{ request, source_json, metric_json, next, total });
    defer allocator.free(raw);
    return decoded(allocator, raw);
}
const sources = "[{\"format\":\"1\",\"source_id\":\"one\",\"island_id\":\"north\"},{\"format\":\"1\",\"source_id\":\"two\",\"island_id\":\"north\"}]";
const metrics = "[{\"format\":\"1\",\"id\":\"revenue\",\"version\":\"2\",\"source_metric\":\"sale\",\"aggregation\":\"sum\",\"unit\":{\"asset\":\"EUR\",\"scale\":\"2\"}}]";
test "Sky captured analytics owns query labels and exact value independently of reply" {
    var response = try decoded(a, analytics);
    var metric = [_]u8{ 'r', 'e', 'v', 'e', 'n', 'u', 'e' };
    var query = q;
    query.metric_id = &metric;
    var snapshot = try sky.decodeAnalytics(a, &response, store, query);
    defer snapshot.deinit();
    response.deinit();
    metric[0] = 'x';
    try std.testing.expectEqual(@as(i64, 9007199254740993), snapshot.summary.value);
    try std.testing.expectEqualStrings("revenue", snapshot.query.metric_id);
    try std.testing.expectEqualStrings("EUR", snapshot.summary.definition.unit.?.asset);
    try std.testing.expectEqual(@as(u16, 1), snapshot.summary.coverage.covered_sources);
    try std.testing.expectEqual(@as(u64, 7), snapshot.summary.control_head);
    try std.testing.expectEqual(@as(u64, 8), snapshot.stamp.authority_epoch);
    try std.testing.expectEqualStrings("two", snapshot.query.required_sources[1]);
}
test "Sky catalog owns validated immutable domain definitions" {
    var response = try page(a, sources, metrics, "3", "null");
    var snapshot = try sky.decodeCatalog(a, &.{response}, store);
    defer snapshot.deinit();
    response.deinit();
    try std.testing.expectEqual(@as(usize, 2), snapshot.config.sources.count);
    try std.testing.expectEqualStrings("north", snapshot.config.sources.islandFor("one").?);
    try std.testing.expectEqual(@as(u32, 2), snapshot.config.metrics.entries[0].version);
    try std.testing.expectEqualStrings("EUR", snapshot.config.metrics.entries[0].unit.?.asset);
}
test "Sky analytics rejects every mismatched scalar provenance and unknown shape" {
    for ([_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "\"island_id\":\"north\"", .new = "\"island_id\":\"south\"" },
        .{ .old = "\"as_of_ms\":\"900\"", .new = "\"as_of_ms\":\"901\"" },
        .{ .old = "\"start_ms\":\"-10\"", .new = "\"start_ms\":\"-9\"" },
        .{ .old = "\"end_ms\":\"900\"", .new = "\"end_ms\":\"901\"" },
        .{ .old = "\"main_snapshot\":\"9\"", .new = "\"main_snapshot\":\"8\"" },
        .{ .old = "\"control_snapshot\":\"7\"", .new = "\"control_snapshot\":\"10\"" },
        .{ .old = "\"observed_sequence\":\"9\"", .new = "\"observed_sequence\":\"8\"" },
        .{ .old = "\"processed_position\":\"9\"", .new = "\"processed_position\":\"8\"" },
        .{ .old = "\"metric_version\":\"2\"", .new = "\"metric_version\":\"1\"" },
        .{ .old = "\"version\":\"2\"", .new = "\"version\":\"1\"" },
        .{ .old = "\"expected_sources\":\"2\"", .new = "\"expected_sources\":\"3\"" },
        .{ .old = "\"covered_sources\":\"1\"", .new = "\"covered_sources\":\"3\"" },
        .{ .old = "\"external_completeness\":\"unknown\"", .new = "\"external_completeness\":\"complete\"" },
        .{ .old = "\"value\":\"9007199254740993\"", .new = "\"value\":\"01\"" },
        .{ .old = "\"asset\":\"EUR\"", .new = "\"asset\":\"\"" },
        .{ .old = "\"scale\":\"2\"", .new = "\"scale\":\"256\"" },
        .{ .old = "\"value\":", .new = "\"unexpected\":true,\"value\":" },
    }) |change| {
        const raw = try std.mem.replaceOwned(u8, a, analytics, change.old, change.new);
        defer a.free(raw);
        var response = try decoded(a, raw);
        defer response.deinit();
        if (sky.decodeAnalytics(a, &response, store, q)) |result| {
            var unexpected = result;
            unexpected.deinit();
            return error.AcceptedCorruptResponse;
        } else |_| {}
    }
    var response = try decoded(a, analytics);
    defer response.deinit();
    try std.testing.expectError(error.StoreIdentityMismatch, sky.decodeAnalytics(a, &response, @splat(3), q));
    var bad = q;
    bad.required_sources = &.{ "one", "one" };
    try std.testing.expectError(error.InvalidSkyQuery, sky.decodeAnalytics(a, &response, store, bad));
}
fn allocationExercise(allocator: std.mem.Allocator) !void {
    var response = try decoded(allocator, analytics);
    defer response.deinit();
    var result = try sky.decodeAnalytics(allocator, &response, store, q);
    defer result.deinit();
    var catalog_response = try page(allocator, sources, metrics, "3", "null");
    defer catalog_response.deinit();
    var config = try sky.decodeCatalog(allocator, &.{catalog_response}, store);
    defer config.deinit();
}
test "Sky arena owners roll back every allocation failure" {
    try std.testing.checkAllAllocationFailures(a, allocationExercise, .{});
}
fn numberedPage(allocator: std.mem.Allocator, offset: usize, total: usize, source_count: usize) !rural.client.Response {
    var source_bytes = std.array_list.Managed(u8).init(allocator);
    defer source_bytes.deinit();
    var metric_bytes = std.array_list.Managed(u8).init(allocator);
    defer metric_bytes.deinit();
    try source_bytes.append('[');
    try metric_bytes.append('[');
    const end = @min(offset + 8, total);
    for (offset..end) |index| {
        const is_source = index < source_count;
        const dest = if (is_source) &source_bytes else &metric_bytes;
        if (dest.items.len > 1) try dest.append(',');
        const item = if (is_source)
            try std.fmt.allocPrint(allocator, "{{\"format\":\"1\",\"source_id\":\"s{d}\",\"island_id\":\"north\"}}", .{index})
        else
            try std.fmt.allocPrint(allocator, "{{\"format\":\"1\",\"id\":\"m{d}\",\"version\":\"1\",\"source_metric\":\"raw\",\"aggregation\":\"count\",\"unit\":null}}", .{index - source_count});
        defer allocator.free(item);
        try dest.appendSlice(item);
    }
    try source_bytes.append(']');
    try metric_bytes.append(']');
    var total_buffer: [20]u8 = undefined;
    var next_buffer: [24]u8 = undefined;
    return page(allocator, source_bytes.items, metric_bytes.items, try std.fmt.bufPrint(&total_buffer, "{d}", .{total}), if (end == total) "null" else try std.fmt.bufPrint(&next_buffer, "\"{d}\"", .{end}));
}
test "Sky full catalog consumes exactly sixteen ordered pages and all 128 entries" {
    var pages: [16]rural.client.Response = undefined;
    var count: usize = 0;
    defer for (pages[0..count]) |*response| response.deinit();
    for (&pages, 0..) |*response, index| {
        response.* = try numberedPage(a, index * 8, 128, 64);
        count += 1;
    }
    var result = try sky.decodeCatalog(a, &pages, store);
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 64), result.config.sources.count);
    try std.testing.expectEqual(@as(usize, 64), result.config.metrics.count);
    try std.testing.expectEqualStrings("s63", result.config.sources.entries[63].source_id);
    try std.testing.expectEqualStrings("m63", result.config.metrics.entries[63].id);
    try std.testing.expectError(error.IncompleteSkyCatalog, sky.decodeCatalog(a, pages[0..15], store));
    var extra: [17]rural.client.Response = undefined;
    @memcpy(extra[0..16], &pages);
    extra[16] = pages[0];
    try std.testing.expectError(error.InvalidSkyPagination, sky.decodeCatalog(a, &extra, store));
}
test "Sky catalog rejects skipped offsets premature ends changing head and totals" {
    var first = try numberedPage(a, 0, 9, 9);
    defer first.deinit();
    var second = try numberedPage(a, 8, 9, 9);
    defer second.deinit();
    const raw_first = try std.json.Stringify.valueAlloc(a, first.parsed.value, .{});
    defer a.free(raw_first);
    for ([_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "\"next_offset\":\"8\"", .new = "\"next_offset\":\"7\"" },
        .{ .old = "\"next_offset\":\"8\"", .new = "\"next_offset\":null" },
        .{ .old = "\"total\":\"9\"", .new = "\"total\":\"129\"" },
        .{ .old = "\"snapshot\":\"7\"", .new = "\"snapshot\":\"6\"" },
        .{ .old = "\"metric_version\":\"0\"", .new = "\"metric_version\":\"1\"" },
        .{ .old = "\"sources\":", .new = "\"extra\":null,\"sources\":" },
    }) |change| {
        const raw = try std.mem.replaceOwned(u8, a, raw_first, change.old, change.new);
        defer a.free(raw);
        var invalid = try decoded(a, raw);
        defer invalid.deinit();
        if (sky.decodeCatalog(a, &.{ invalid, second }, store)) |value| {
            var unexpected = value;
            unexpected.deinit();
            return error.AcceptedCorruptResponse;
        } else |_| {}
    }
    const raw_second = try std.json.Stringify.valueAlloc(a, second.parsed.value, .{});
    defer a.free(raw_second);
    const changed = try std.mem.replaceOwned(u8, a, raw_second, "\"7\"", "\"6\"");
    defer a.free(changed);
    var different = try decoded(a, changed);
    defer different.deinit();
    try std.testing.expectError(error.SkyIdentityMismatch, sky.decodeCatalog(a, &.{ first, different }, store));
    var changed_total = try numberedPage(a, 8, 10, 10);
    defer changed_total.deinit();
    try std.testing.expectError(error.SkyIdentityMismatch, sky.decodeCatalog(a, &.{ first, changed_total }, store));
}
test "Sky catalog rejects duplicate identities across pages and sources after metrics" {
    var first = try numberedPage(a, 0, 9, 9);
    defer first.deinit();
    var duplicate = try page(a, "[{\"format\":\"1\",\"source_id\":\"s0\",\"island_id\":\"north\"}]", "[]", "9", "null");
    defer duplicate.deinit();
    try std.testing.expectError(error.SourceAlreadyBound, sky.decodeCatalog(a, &.{ first, duplicate }, store));
    var metric_first = try numberedPage(a, 0, 9, 0);
    defer metric_first.deinit();
    try std.testing.expectError(error.InvalidSkyPagination, sky.decodeCatalog(a, &.{ metric_first, duplicate }, store));
    var empty = try page(a, "[]", "[]", "0", "null");
    defer empty.deinit();
    var snapshot = try sky.decodeCatalog(a, &.{empty}, store);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 0), snapshot.config.sources.count);
    var no_progress = try page(a, "[]", "[]", "9", "\"0\"");
    defer no_progress.deinit();
    try std.testing.expectError(error.InvalidSkyPagination, sky.decodeCatalog(a, &.{no_progress}, store));
}
test "Sky reply bound rejects oversized data before retaining catalog" {
    const large = try a.alloc(u8, 64 * 1024);
    defer a.free(large);
    @memset(large, 'x');
    const raw = try std.fmt.allocPrint(a, "[{{\"format\":\"1\",\"source_id\":\"{s}\",\"island_id\":\"north\"}}]", .{large});
    defer a.free(raw);
    var response = try page(a, raw, "[]", "1", "null");
    defer response.deinit();
    try std.testing.expectError(error.SkyTooLarge, sky.decodeCatalog(a, &.{response}, store));
}
test "Sky captured heads cannot exceed observed sequence" {
    var response = try decoded(a, analytics);
    defer response.deinit();
    const result = &response.parsed.value.object.getPtr("result").?.object;
    const stamp = &response.parsed.value.object.getPtr("view").?.object;
    result.getPtr("main_snapshot").?.* = .{ .string = "10" };
    stamp.getPtr("snapshot").?.* = .{ .string = "10" };
    try std.testing.expectError(error.SkyIdentityMismatch, sky.decodeAnalytics(a, &response, store, q));
    result.getPtr("main_snapshot").?.* = .{ .string = "9" };
    stamp.getPtr("snapshot").?.* = .{ .string = "9" };
    result.getPtr("control_snapshot").?.* = .{ .string = "10" };
    stamp.getPtr("authority_epoch").?.* = .{ .string = "11" };
    response.parsed.value.object.getPtr("delivery_authority_epoch").?.* = .{ .string = "11" };
    try std.testing.expectError(error.SkyIdentityMismatch, sky.decodeAnalytics(a, &response, store, q));
    var catalog_response = try page(a, "[]", "[]", "0", "null");
    defer catalog_response.deinit();
    catalog_response.parsed.value.object.getPtr("view").?.object.getPtr("coverage_position").?.* = .{ .string = "6" };
    try std.testing.expectError(error.InvalidSkyPagination, sky.decodeCatalog(a, &.{catalog_response}, store));
}
