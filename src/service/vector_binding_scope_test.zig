//! V-SCOPE-INVALIDATION tests (Bot02). Additive; the P5-r2 tests in
//! vector_binding.zig are unchanged. Spec: VECTOR-DECISIONS D4.5, D7.4, phase 1.
const std = @import("std");
const t = std.testing;
const b = @import("vector_binding.zig");
const v = @import("../query/vector_search.zig");

const base_def: b.Definition = .{ .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2 };
const scoped_def: b.Definition = .{ .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2, .invalidation = .scoped };

fn observe(branch_id: u64, head: u64, observed_sequence: u64) b.RamObservation {
    return .{ .store_id = .{1} ** 16, .session_id = .{2} ** 16, .open_id = 1, .branch_id = branch_id, .head = head, .observed_sequence = observed_sequence, .authority_head = 0 };
}

test "S1 default invalidation is engine_global and the binding is the unchanged P5-r2 formula" {
    try t.expectEqual(b.Invalidation.engine_global, base_def.invalidation);
    const explicit: b.Definition = .{ .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2, .invalidation = .engine_global };
    const o = observe(1, 3, 9);
    const implicit_binding = try b.ramBinding(o, base_def);
    try t.expect(std.meta.eql(implicit_binding, try b.ramBinding(o, explicit)));
    const incarnation = try b.ramIncarnation(o);
    try t.expectEqualSlices(u8, &(try b.ramRootDigest(incarnation, o)), &implicit_binding.root_digest);
    try t.expectEqual(@as(u64, 3), implicit_binding.snapshot);
}

test "S2 default mode still unbinds on an unrelated-branch commit (engine-global rule kept)" {
    const before = try b.ramBinding(observe(1, 3, 9), base_def);
    const after = try b.ramBinding(observe(1, 3, 10), base_def);
    try t.expect(!std.mem.eql(u8, &before.root_digest, &after.root_digest));
}

test "S3 scoped mode keeps the binding across a commit on another branch" {
    const before = try b.ramBinding(observe(1, 3, 9), scoped_def);
    const after = try b.ramBinding(observe(1, 3, 10), scoped_def);
    try t.expect(std.meta.eql(before, after));
}

test "S4 scoped mode unbinds on a commit to the indexed branch" {
    const before = try b.ramBinding(observe(1, 3, 9), scoped_def);
    const after = try b.ramBinding(observe(1, 4, 10), scoped_def);
    try t.expect(!std.mem.eql(u8, &before.root_digest, &after.root_digest));
    try t.expect(before.snapshot != after.snapshot);
}

test "S5 scoped and engine-global roots never alias, so switching modes unbinds" {
    const o = observe(1, 3, 9);
    const global = try b.ramBinding(o, base_def);
    const scoped = try b.ramBinding(o, scoped_def);
    try t.expect(!std.mem.eql(u8, &global.root_digest, &scoped.root_digest));
    try t.expect(!std.meta.eql(global, scoped));
    const incarnation = try b.ramIncarnation(o);
    try t.expectEqualSlices(u8, &(try b.ramRootDigestScoped(incarnation, o)), &scoped.root_digest);
}

test "S6 cross-branch isolation: branch 3 commits leave branch 1 bound; the branches never alias" {
    const one_before = try b.ramBinding(observe(1, 3, 9), scoped_def);
    const three_before = try b.ramBinding(observe(3, 5, 9), scoped_def);
    try t.expect(!std.mem.eql(u8, &one_before.root_digest, &three_before.root_digest));
    // A commit on branch 3 moves branch 3's head and the global sequence only.
    const one_after = try b.ramBinding(observe(1, 3, 10), scoped_def);
    const three_after = try b.ramBinding(observe(3, 10, 10), scoped_def);
    try t.expect(std.meta.eql(one_before, one_after));
    try t.expect(!std.meta.eql(three_before, three_after));
    // Same head value on different branches still differs (branch_id is hashed).
    const three_same_head = try b.ramBinding(observe(3, 3, 9), scoped_def);
    try t.expect(!std.mem.eql(u8, &one_before.root_digest, &three_same_head.root_digest));
}

test "S7 cross-collection isolation: collections never share a (binding, filter) pair" {
    const bound = try b.ramBinding(observe(1, 3, 9), scoped_def);
    const vis: b.Visibility = .{ .profile = .ram, .collection = "docs", .field = "embedding", .principal_id = "owner", .policy_epoch = bound.policy_epoch, .authorization_epoch = 1, .catalog_version = 1, .can_write = false };
    var other = vis;
    other.collection = "notes";
    try t.expect(!std.mem.eql(u8, &(try b.visibilityDigest(vis)), &(try b.visibilityDigest(other))));
    // The filter is identical across a cross-branch commit, so the pair stays bound.
    const later = try b.ramBinding(observe(1, 3, 10), scoped_def);
    var later_vis = vis;
    later_vis.policy_epoch = later.policy_epoch;
    try t.expectEqualSlices(u8, &(try b.visibilityDigest(vis)), &(try b.visibilityDigest(later_vis)));
}

test "S8 exact results are identical in both modes; mixed-mode bindings refuse" {
    const o = observe(1, 3, 9);
    const global = try b.ramBinding(o, base_def);
    const scoped = try b.ramBinding(o, scoped_def);
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &.{ 0.5, 1.0 } },
        .{ .id = "b", .revision = 2, .coordinates = &.{ -1.0, 0.25 } },
        .{ .id = "c", .revision = 1, .coordinates = &.{ 0.5, 1.0 } },
        .{ .id = "d", .revision = 7, .coordinates = &.{ 3.0, -2.0 } },
    };
    const query = [_]f32{ 0.5, 0.75 };
    const g = try v.search(global, global, &query, &rows, 3);
    const s = try v.search(scoped, scoped, &query, &rows, 3);
    try t.expectEqual(g.count, s.count);
    try t.expectEqual(g.evaluated, s.evaluated);
    for (g.hits[0..g.count], s.hits[0..s.count]) |x, y| {
        try t.expectEqualStrings(x.id, y.id);
        try t.expectEqual(x.revision, y.revision);
        try t.expectEqual(@as(u64, @bitCast(x.score)), @as(u64, @bitCast(y.score)));
    }
    try t.expectError(error.RootMismatch, v.search(global, scoped, &query, &rows, 3));
}

test "S9 scoped mode keeps every refusal of the default mode" {
    var o = observe(1, 3, 9);
    o.open_id = 0;
    try t.expectError(error.MissingLifetime, b.ramBinding(o, scoped_def));
    o = observe(2, 3, 9);
    try t.expectError(error.InvalidBinding, b.ramBinding(o, scoped_def));
    o = observe(1, 3, 9);
    o.authority_head = std.math.maxInt(u64);
    try t.expectError(error.PolicyEpochOverflow, b.ramBinding(o, scoped_def));
    var d = scoped_def;
    d.space = 0;
    try t.expectError(error.InvalidDefinition, b.ramBinding(observe(1, 3, 9), d));
}

test "S10 the native binding ignores the RAM-only scope field" {
    const n: b.NativeObservation = .{ .store_id = .{1} ** 16, .incarnation = .{3} ** 16, .root_digest = .{4} ** 32, .sequence = 77, .branch_id = 1, .authority_head = 4 };
    try t.expect(std.meta.eql(try b.nativeBinding(n, base_def), try b.nativeBinding(n, scoped_def)));
}
