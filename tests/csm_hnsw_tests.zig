const std = @import("std");
const h = @import("rural").hnsw;
const v = @import("rural").vector_search;
const binding: v.Binding = .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .root_digest = .{3} ** 32, .branch_id = 1, .snapshot = 10, .policy_epoch = 7, .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2 };
const filter = [_]u8{4} ** 32;
const candidates = [_]v.Candidate{ .{ .id = "c", .revision = 3, .coordinates = &.{ 2, 0 } }, .{ .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } }, .{ .id = "b", .revision = 2, .coordinates = &.{ 1, 0 } } };
fn rehash(bytes: []u8) void { std.crypto.hash.sha2.Sha256.hash(bytes[0..bytes.len - 32], bytes[bytes.len - 32..][0..32], .{}); }
fn roundtrip(allocator: std.mem.Allocator) !void {
    var work: h.Work = .{};
    var graph = try h.build(allocator, binding, binding, filter, &candidates, 1, .{}, &work); defer graph.deinit();
    var bytes: [h.max_encoded_bytes]u8 = undefined;
    const encoded = try h.encode(&graph, &bytes);
    var decoded = try h.decode(allocator, encoded, binding, filter, &candidates, .{}, &work); defer decoded.deinit();
    var copy: [h.max_encoded_bytes]u8 = undefined;
    try std.testing.expectEqualSlices(u8, encoded, try h.encode(&decoded, &copy));
}
test "C05 literal levels, sorted insertion and deterministic codec across input permutations" {
    try std.testing.expectEqual(@as(u8, 0), h.levelFor(1, "a"));
    try std.testing.expectEqual(@as(u8, 1), h.levelFor(1, "b"));
    try std.testing.expectEqual(@as(u8, 3), h.levelFor(1, "lvl-000263"));
    try std.testing.expectEqual(@as(u8, 3), h.levelFor(1, "lvl-000921"));
    var work: h.Work = .{};
    var first = try h.build(std.testing.allocator, binding, binding, filter, &candidates, 1, .{}, &work); defer first.deinit();
    try std.testing.expectEqual(@as(u64, 3), work.distance_evaluations);
    try std.testing.expectEqual(@as(u32, 3), work.level_hashes);
    try std.testing.expectEqualStrings("a", first.nodes[0].id);
    try std.testing.expectEqual(@as(u8, 1), first.entry);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2 }, first.nodes[0].layer0[0..first.nodes[0].degree[0]]);
    const permuted = [_]v.Candidate{ candidates[1], candidates[2], candidates[0] };
    var second = try h.build(std.testing.allocator, binding, binding, filter, &permuted, 1, .{}, &work); defer second.deinit();
    var a: [h.max_encoded_bytes]u8 = undefined; var b: [h.max_encoded_bytes]u8 = undefined;
    try std.testing.expectEqualSlices(u8, try h.encode(&first, &a), try h.encode(&second, &b));
    // R05 remains the ground-truth owner; graph construction does not promote query results.
    const exact = try v.search(binding, binding, &.{ 0, 0 }, &candidates, 3);
    try std.testing.expectEqualStrings("a", exact.hits[0].id);
    try std.testing.expectEqual(@as(f64, 1), exact.hits[1].score);
}
test "C05 build and decode own caller bytes and roundtrip frees all allocations" {
    var id = [_]u8{'a'}; var coordinates = [_]f32{ 0, 0 };
    const c = [_]v.Candidate{.{ .id = &id, .revision = 1, .coordinates = &coordinates }};
    var work: h.Work = .{};
    var graph = try h.build(std.testing.allocator, binding, binding, filter, &c, 1, .{}, &work); defer graph.deinit();
    id[0] = 'z'; coordinates[0] = 99;
    try std.testing.expectEqualStrings("a", graph.nodes[0].id);
    try std.testing.expectEqual(@as(f32, 0), graph.nodes[0].coordinates[0]);
    var bytes: [h.max_encoded_bytes]u8 = undefined; const encoded = try h.encode(&graph, &bytes);
    try std.testing.expectEqual(@as(usize, 220), encoded.len);
    var golden_digest: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(encoded, &golden_digest, .{});
    try std.testing.expectEqualSlices(u8, &[_]u8{213,68,178,239,2,41,241,248,202,242,140,179,155,63,204,238,104,135,134,143,200,39,251,78,176,220,223,173,25,54,143,36}, &golden_digest);
    const original = [_]v.Candidate{.{ .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } }};
    var decoded = try h.decode(std.testing.allocator, encoded, binding, filter, &original, .{}, &work); defer decoded.deinit();
    @memset(encoded, 0);
    try std.testing.expectEqualStrings("a", decoded.nodes[0].id);
    try h.validate(&decoded);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, roundtrip, .{});
}
test "C05 wrong binding and lower-only budgets refuse without partial owned result" {
    var work: h.Work = .{ .level_hashes = 42 };
    var wrong = binding; wrong.policy_epoch += 1;
    try std.testing.expectError(error.PolicyMismatch, h.build(std.testing.allocator, binding, wrong, filter, &candidates, 1, .{}, &work));
    try std.testing.expectEqual(@as(u32, 0), work.level_hashes);
    try std.testing.expectError(error.BudgetExceeded, h.build(std.testing.allocator, binding, binding, filter, &candidates, 1, .{ .memory_bytes = 1 }, &work));
    try std.testing.expect(work.counted_bytes > 1); try std.testing.expectEqual(@as(u32, 0), work.level_hashes);
    try std.testing.expectError(error.BudgetExceeded, h.build(std.testing.allocator, binding, binding, filter, &candidates, 1, .{ .construction_distance_evaluations_max = 0 }, &work));
    try std.testing.expectEqual(@as(u64, 0), work.distance_evaluations); try std.testing.expectEqual(@as(u32, 3), work.level_hashes);
    try std.testing.expectError(error.BudgetExceeded, h.build(std.testing.allocator, binding, binding, filter, &candidates, 1, .{ .construction_edge_inspections_max = 0 }, &work));
    try std.testing.expectEqual(@as(u64, 0), work.edge_inspections);
    try std.testing.expectError(error.BudgetExceeded, h.build(std.testing.allocator, binding, binding, filter, &candidates, 1, .{ .memory_bytes = h.memory_cap_default + 1 }, &work));
    try std.testing.expectEqual(@as(usize, 0), work.counted_bytes);
    const repeated = [_]v.Candidate{ candidates[0], candidates[0] };
    try std.testing.expectError(error.InvalidCandidate, h.build(std.testing.allocator, binding, binding, filter, &repeated, 1, .{}, &work));
    var cosine = binding; cosine.metric = .cosine;
    try std.testing.expectError(error.ZeroNorm, h.build(std.testing.allocator, cosine, cosine, filter, &candidates, 1, .{}, &work));
}
test "C05 malformed integrity-checked bytes and truncations refuse, no score or allocation before admission" {
    var work: h.Work = .{};
    var graph = try h.build(std.testing.allocator, binding, binding, filter, &candidates, 1, .{}, &work); defer graph.deinit();
    var storage: [h.max_encoded_bytes]u8 = undefined; const encoded = try h.encode(&graph, &storage);
    for (0..encoded.len) |length| try std.testing.expectError(error.InvalidGraph, h.decode(std.testing.allocator, encoded[0..length], binding, filter, &candidates, .{}, &work));
    var changed: [h.max_encoded_bytes]u8 = undefined; @memcpy(changed[0..encoded.len], encoded); const bytes = changed[0..encoded.len];
    bytes[139] = 1; rehash(bytes);
    try std.testing.expectError(error.InvalidGraph, h.decode(std.testing.allocator, bytes, binding, filter, &candidates, .{}, &work));
    @memcpy(bytes, encoded); bytes[h.header_bytes] = 3; rehash(bytes);
    try std.testing.expectError(error.InvalidGraph, h.decode(std.testing.allocator, bytes, binding, filter, &candidates, .{}, &work));
    @memcpy(bytes, encoded); bytes[210] = 0; rehash(bytes);
    try std.testing.expectError(error.InvalidGraph, h.decode(std.testing.allocator, bytes, binding, filter, &candidates, .{}, &work));
    @memcpy(bytes, encoded); var wrong = binding; wrong.root_digest[0] = 9;
    try std.testing.expectError(error.RootMismatch, h.decode(std.testing.allocator, bytes, wrong, filter, &candidates, .{}, &work));
    try std.testing.expectEqual(@as(u64, 0), work.distance_evaluations);
    var wrong_filter = filter; wrong_filter[0] = 8;
    try std.testing.expectError(error.PolicyMismatch, h.decode(std.testing.allocator, bytes, binding, wrong_filter, &candidates, .{}, &work));
    graph.nodes[0].degree[0] = 17;
    try std.testing.expectError(error.InvalidGraph, h.encodedLen(&graph));
    try std.testing.expectError(error.InvalidGraph, h.encode(&graph, &storage));
}
test "C05 maximum admitted node set bounded pair scores and owned memory" {
    var ids: [64][3]u8 = undefined; var coordinates: [64][2]f32 = undefined; var cs: [64]v.Candidate = undefined;
    for (0..64) |i| { ids[i] = .{ 'd', @as(u8, '0') + @as(u8, @intCast(i / 10)), @as(u8, '0') + @as(u8, @intCast(i % 10)) }; coordinates[i] = .{ @floatFromInt(i), 1 }; cs[i] = .{ .id = &ids[i], .revision = i + 1, .coordinates = &coordinates[i] }; }
    var work: h.Work = .{}; var graph = try h.build(std.testing.allocator, binding, binding, filter, &cs, 0x5eed, .{}, &work); defer graph.deinit();
    try std.testing.expect(work.distance_evaluations <= 2016); try std.testing.expect(work.edge_inspections <= h.construction_edge_inspections_max); try std.testing.expect(work.counted_bytes <= h.memory_cap_default);
    try h.validate(&graph); var bytes: [h.max_encoded_bytes]u8 = undefined; const encoded = try h.encode(&graph, &bytes);
    var decoded = try h.decode(std.testing.allocator, encoded, binding, filter, &cs, .{}, &work); defer decoded.deinit();
    try std.testing.expectEqual(@as(u64, 0), work.distance_evaluations);
}
