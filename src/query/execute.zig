//! Shared query decisions over caller-owned immutable RAM or fallible native views.
const std = @import("std");
const state = @import("../engine/state.zig");
const read = @import("../engine/read_view.zig");
const document = @import("../model/document.zig");
const schema = @import("../model/schema.zig");
const plan = @import("plan.zig");
const secondary = @import("../model/secondary_index.zig");
const performance = @import("../performance/contract.zig");

pub const Result = struct { id: []u8, encoded: []u8 };
/// Borrowed for this synchronous call. The caller owns clock/deadline/cancellation policy.
pub const Budget = struct {
    context: ?*anyopaque = null,
    checkpoint: *const fn (?*anyopaque) anyerror!void,
};
pub const Limits = struct {
    budget: ?Budget = null,
    /// Borrowed exact-root proof; qualification costs are separate from query work.
    qualified_generation: ?*const secondary.VerifiedGeneration = null,
    qualified_native_generation: ?*const secondary.NativeVerifiedGeneration = null,
    read_work: ?*read.Work = null,
    read_reservation: ?read.BufferReservation = null,
    max_groups: usize = 8,
    max_index_key_bytes: usize = 64 * 1024,
    counters: ?*performance.QueryCounters = null,
    lookup_work: ?*secondary.LookupWork = null,
    max_visited: usize = 100_000,
    max_rows: usize = 200,
    max_bytes: usize = 64 * 1024,
    max_candidates: usize = 10_000,
    max_candidate_bytes: usize = 16 * 1024 * 1024,
};
pub const Error = error{ InvalidBranch, LimitExceeded, ResponseTooLarge, UnsupportedNumber, UnsupportedSortValue, DocumentPathTypeMismatch };
const Key = union(enum) { missing, null_value, boolean: bool, integer: i64, string: []const u8 };
const Candidate = struct {
    // Snapshot bytes stay pinned for the entire call. Only comparison fields
    // occupy request memory until a winner is materialized.
    encoded: []const u8 = &.{},
    encoded_storage: []u8 = &.{},
    id: []const u8 = &.{},
    id_storage: []u8 = &.{},
    key_storage: []u8 = &.{},
    key: Key = .missing,
    fn deinit(self: Candidate, allocator: std.mem.Allocator) void {
        if (self.encoded_storage.len != 0) allocator.free(self.encoded_storage);
        if (self.id_storage.len != 0) allocator.free(self.id_storage);
        if (self.key_storage.len != 0) allocator.free(self.key_storage);
    }
};

pub fn run(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, query: plan.Plan, limits: Limits) !std.array_list.Managed(Result) {
    if (query.aggregate != null) return error.InvalidPlan;
    return evaluate(.rows, allocator, snapshot, query, limits);
}

/// Exact filtered row count. No rows are materialized or truncated by max_rows.
pub fn count(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, query: plan.Plan, limits: Limits) !u64 {
    if (query.aggregate != .count) return error.InvalidPlan;
    return evaluate(.count, allocator, snapshot, query, limits);
}

pub fn sum(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, query: plan.Plan, limits: Limits) !?i64 {
    if (query.aggregate != .sum) return error.InvalidPlan;
    return evaluate(.sum, allocator, snapshot, query, limits);
}

pub const GroupKey = union(enum) { boolean: bool, integer: i64, string: []u8 };
pub const Group = struct { key: GroupKey, count: u64 };
pub const GroupResult = struct {
    groups: std.array_list.Managed(Group),
    pub fn deinit(self: *GroupResult) void {
        for (self.groups.items) |group| if (group.key == .string) self.groups.allocator.free(group.key.string);
        self.groups.deinit();
    }
};
pub fn groupCount(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, query: plan.Plan, limits: Limits) !GroupResult {
    if (query.aggregate != .group_count) return error.InvalidPlan;
    return evaluate(.group_count, allocator, snapshot, query, limits);
}
/// Fallible native/RAM boundary with exactly the same query decisions.
/// Native callers supply the shared working owner and counted allocator.
pub fn runSource(allocator: std.mem.Allocator, source: read.Source, query: plan.Plan, limits: Limits) !std.array_list.Managed(Result) {
    if (query.aggregate != null) return error.InvalidPlan;
    return evaluateSource(.rows, allocator, source, query, limits);
}
pub fn countSource(allocator: std.mem.Allocator, source: read.Source, query: plan.Plan, limits: Limits) !u64 {
    if (query.aggregate != .count) return error.InvalidPlan;
    return evaluateSource(.count, allocator, source, query, limits);
}
pub fn sumSource(allocator: std.mem.Allocator, source: read.Source, query: plan.Plan, limits: Limits) !?i64 {
    if (query.aggregate != .sum) return error.InvalidPlan;
    return evaluateSource(.sum, allocator, source, query, limits);
}
pub fn groupCountSource(allocator: std.mem.Allocator, source: read.Source, query: plan.Plan, limits: Limits) !GroupResult {
    if (query.aggregate != .group_count) return error.InvalidPlan;
    return evaluateSource(.group_count, allocator, source, query, limits);
}
const Mode = enum { rows, count, sum, group_count };
fn evaluate(comptime mode: Mode, allocator: std.mem.Allocator, snapshot: *const state.Snapshot, query: plan.Plan, limits: Limits) !switch (mode) {
    .count => u64,
    .sum => ?i64,
    .group_count => GroupResult,
    .rows => std.array_list.Managed(Result),
} {
    return evaluateSource(mode, allocator, .{ .ram = snapshot }, query, limits);
}
fn evaluateSource(comptime mode: Mode, allocator: std.mem.Allocator, source: read.Source, query: plan.Plan, limits: Limits) !switch (mode) {
    .count => u64,
    .sum => ?i64,
    .group_count => GroupResult,
    .rows => std.array_list.Managed(Result),
} {
    if (source.isNative() and plan.hasArrayMembership(query.predicates)) return error.UnsupportedNativeOperation;
    try source.validateBuffers();
    if (source.isNative() and limits.read_reservation == null) return error.WorkingBudgetRequired;
    const counting = mode != .rows;
    const summing = mode == .sum;
    const grouping = mode == .group_count;
    var group_result: GroupResult = .{ .groups = std.array_list.Managed(Group).init(allocator) };
    var groups_transferred = false;
    defer if (!groups_transferred) group_result.deinit();
    var group_bytes: usize = 0;
    var group_output_bytes: usize = 64;
    if (limits.counters) |counters| counters.* = .{};
    try checkpoint(limits.budget);
    try plan.validate(query, .{ .max_limit = limits.max_rows });
    const path_mode = plan.hasPaths(query);
    const membership_mode = plan.hasMembership(query);
    var array_rules: ArrayRules = @splat(null);
    if (plan.hasArrayMembership(query.predicates) and limits.qualified_generation == null) return error.UnsupportedArraySemantics;
    if (source.branchId() != query.branch_id) return error.InvalidBranch;
    const point_bytes: usize = if (source.isNative()) read.value_capacity else 0;
    if (point_bytes != 0) try limits.read_reservation.?.reserve(limits.read_reservation.?.context, point_bytes);
    defer if (point_bytes != 0) limits.read_reservation.?.release(limits.read_reservation.?.context, point_bytes);
    var point_buffer: [read.value_capacity]u8 = undefined;
    var indexed = false;
    var equality_cursor: ?secondary.EqualityCursor = null;
    defer if (equality_cursor) |*owned| owned.deinit();
    var hit: ?secondary.VerifiedGeneration.Hit = null;
    defer if (hit) |owned| owned.deinit(allocator);
    if (limits.qualified_native_generation != null and limits.qualified_generation != null) return error.InvalidGeneration;
    if (limits.qualified_generation) |qualified| {
        const snapshot = switch (source) {
            .ram => |view| view,
            .disk, .overlay => return error.StaleSnapshot,
        };
        try qualified.validateSnapshot(snapshot);
        if (!std.mem.eql(u8, qualified.collection, query.collection)) return error.IndexCollectionMismatch;
        array_rules = try admitArrays(query.predicates, &qualified.definition);
        if (path_mode) try plan.validatePaths(query, &qualified.definition);
        if (summing) try plan.validateSum(query, &qualified.definition);
        if (grouping) try plan.validateGroupCount(query, &qualified.definition);
        if (qualified.equality_fields.len != 0 or qualified.compound_fields.len != 0) {
            switch (try configuredSelection(query.predicates, qualified)) {
                .compound => |selected| if (!selected.empty) {
                    equality_cursor = try qualified.compoundCursor(allocator, selected.values, limits.max_index_key_bytes, limits.max_visited, limits.lookup_work);
                },
                .single => |selected| {
                    equality_cursor = try qualified.equalityCursor(allocator, selected.field, selected.value, limits.max_index_key_bytes, limits.max_visited, limits.lookup_work);
                },
                .range => |selected| {
                    equality_cursor = try qualified.integerRangeCursor(allocator, selected.field, selected.bounds, limits.max_index_key_bytes, limits.max_visited, limits.lookup_work);
                },
            }
            indexed = true;
        } else for (query.predicates) |predicate| {
            if (predicate != .compare or predicate.compare.operator != .eq) continue;
            const comparison = predicate.compare;
            var eligible = false;
            for (qualified.definition.fields) |field| {
                if (limits.lookup_work) |w| w.definition_fields_visited +|= 1;
                if (field.unique and std.mem.eql(u8, field.name, comparison.field)) {
                    eligible = true;
                    break;
                }
            }
            if (!eligible) continue;
            // The index scalar codec already owns exact i64 token parsing;
            // preserve the predicate union rather than rewriting its tag.
            hit = try qualified.lookupObserved(allocator, comparison.field, comparison.value, limits.max_index_key_bytes, limits.lookup_work);
            indexed = true;
            break;
        }
    }
    if (limits.qualified_native_generation) |qualified| {
        const view = switch (source) {
            .disk => |value| value,
            .ram, .overlay => return error.StaleSnapshot,
        };
        try qualified.validateRoot(view);
        if (!std.mem.eql(u8, qualified.collection, query.collection)) return error.IndexCollectionMismatch;
        if (path_mode) try plan.validatePaths(query, &qualified.definition);
        if (summing) try plan.validateSum(query, &qualified.definition);
        if (grouping) try plan.validateGroupCount(query, &qualified.definition);
        if (try compoundSelection(query.predicates, qualified.compound_fields, qualified.definition)) |selected| {
            if (!selected.empty) equality_cursor = try qualified.compoundCursorInto(allocator, selected.values, limits.max_index_key_bytes, limits.max_visited, limits.lookup_work, limits.read_work, limits.read_reservation.?);
            indexed = true;
        }
        for (query.predicates) |predicate| {
            if (indexed) break;
            if (predicate != .compare or predicate.compare.operator != .eq) continue;
            const comparison = predicate.compare;
            if (qualified.equality_fields.len != 0 or qualified.compound_fields.len != 0) {
                var configured = false;
                for (qualified.equality_fields) |field| if (std.mem.eql(u8, field, comparison.field)) {
                    configured = true;
                    break;
                };
                if (!configured) continue;
                equality_cursor = try qualified.equalityCursorInto(allocator, comparison.field, comparison.value, limits.max_index_key_bytes, limits.max_visited, limits.lookup_work, limits.read_work, limits.read_reservation.?);
                indexed = true;
                break;
            }
            var eligible = false;
            for (qualified.definition.fields) |field| {
                if (limits.lookup_work) |w| w.definition_fields_visited +|= 1;
                if (field.unique and std.mem.eql(u8, field.name, comparison.field)) {
                    eligible = true;
                    break;
                }
            }
            if (!eligible) continue;
            hit = try qualified.lookupIntoObserved(allocator, comparison.field, comparison.value, limits.max_index_key_bytes, &point_buffer, limits.lookup_work, limits.read_work, limits.read_reservation.?);
            indexed = true;
            break;
        }
    }
    if (!indexed) {
        if (limits.qualified_native_generation) |proof| if (proof.equality_fields.len != 0) {
            const selected = try integerSelection(query.predicates, proof.equality_fields);
            equality_cursor = try proof.integerRangeCursorInto(allocator, selected.field, selected.bounds, limits.max_index_key_bytes, limits.max_visited, limits.lookup_work, limits.read_work, limits.read_reservation.?);
            indexed = true;
        };
    }
    if (limits.qualified_generation) |qualified| if ((qualified.equality_fields.len != 0 or qualified.compound_fields.len != 0) and !indexed) return error.UnsupportedEqualityQuery;
    if (limits.qualified_native_generation) |qualified| if ((qualified.equality_fields.len != 0 or qualified.compound_fields.len != 0) and !indexed) return error.UnsupportedEqualityQuery;
    var candidates = std.array_list.Managed(Candidate).init(allocator);
    defer {
        for (candidates.items) |candidate| candidate.deinit(allocator);
        candidates.deinit();
    }
    var candidate_bytes: usize = 0;
    // Charge every allocation, including prior geometric buffers that a
    // monotonic FixedBufferAllocator cannot reclaim. This bound is conservative
    // for allocators that do reclaim them.
    var allocated_candidate_bytes: usize = 0;
    var matched_count: usize = 0;
    var total_count: u64 = 0;
    var total_sum: i128 = 0;
    const collection_key = try document.key(allocator, query.collection, "x");
    defer allocator.free(collection_key);
    const collection_prefix = collection_key[0 .. collection_key.len - 1];
    // A separate reusable parser budget avoids retaining temporary JSON
    // allocations behind result buffers in the request's fixed arena.
    const scratch_storage = try allocator.alloc(u8, 256 * 1024);
    defer allocator.free(scratch_storage);
    var scratch_fixed = std.heap.FixedBufferAllocator.init(scratch_storage);
    var body_field_storage: [64][]const u8 = undefined;
    var body_field_count: usize = 0;
    for (query.predicates) |predicate| {
        const field = switch (predicate) {
            .exists => |name| name,
            .compare => |comparison| comparison.field,
            .in, .exists_path, .compare_path, .array_contains => continue,
        };
        try appendUniqueField(&body_field_storage, &body_field_count, field);
    }
    if (query.sort) |sort| try appendUniqueField(&body_field_storage, &body_field_count, sort.field);
    const body_fields = body_field_storage[0..body_field_count];
    const scalar_scan = !summing and !grouping and body_fields.len <= 16 and predicatesAreScalar(query.predicates);
    // Collection-prefix seek: non-document keys outside the range are not visited.
    // An indexed hit/miss creates no collection cursor or hidden scan.
    var iterator: ?read.Cursor = if (indexed) null else try source.range(collection_prefix, null, limits.read_work, limits.read_reservation);
    defer if (iterator) |*owned| owned.deinit();
    // Lookup seeks/entries/point-get are counted separately. This counter
    // advances once when the residual evaluator consumes each candidate.
    var visited: usize = 0;
    var indexed_consumed = false;
    const descending = if (query.sort) |sort| sort.descending else false;
    while (true) {
        try checkpoint(limits.budget);
        var equality_hit: ?secondary.VerifiedGeneration.Hit = null;
        defer if (equality_hit) |owned| owned.deinit(allocator);
        const entry: read.Entry = if (equality_cursor) |*cursor| selected: {
            equality_hit = try cursor.nextInto(&point_buffer);
            const selected_hit = equality_hit orelse break;
            break :selected .{ .key = selected_hit.key, .value = selected_hit.value, .ephemeral = source == .disk };
        } else if (indexed) selected: {
            if (indexed_consumed) break;
            indexed_consumed = true;
            const selected_hit = hit orelse break;
            break :selected .{ .key = selected_hit.key, .value = selected_hit.value, .ephemeral = source == .disk };
        } else try iterator.?.next() orelse break;
        if (!std.mem.startsWith(u8, entry.key, collection_prefix)) break;
        visited += 1;
        if (limits.counters) |counters| counters.visited_keys = visited;
        if (visited > limits.max_visited) return error.LimitExceeded;
        scratch_fixed.reset();
        const scratch = scratch_fixed.allocator();
        try source.checkJson(scratch, entry.value);
        if (limits.counters) |counters| counters.decoded_records += 1;
        var doc_id: []const u8 = undefined;
        var sort_key: Key = .missing;
        var used_probe = false;
        var contribution: ?i64 = null;
        var group_key: Key = .missing;
        if (scalar_scan) {
            var stack_buf: [1024]u8 = undefined;
            var stack_fixed = std.heap.FixedBufferAllocator.init(&stack_buf);
            if (probeScalars(stack_fixed.allocator(), entry.value, body_fields, query.predicates)) |probed| {
                if (counting) try validateCountAddress(scratch, entry.key, query.collection, probed.collection, probed.id);
                if (probed.deleted or !std.mem.eql(u8, probed.collection, query.collection)) continue;
                if (!try matchesProbe(probed, body_fields, query.predicates)) continue;
                used_probe = true;
                doc_id = probed.id;
                if (limits.counters) |counters| counters.matched_records += 1;
                if (matched_count == limits.max_candidates) return error.LimitExceeded;
                matched_count += 1;
                if (query.sort) |sort| {
                    const index = fieldIndex(body_fields, sort.field) orelse return error.LimitExceeded;
                    sort_key = try sortKeyFromProbe(probed.fields[index]);
                }
            } else |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            }
        }
        if (!used_probe) {
            const decoded = document.decodeBorrowed(scratch, entry.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => if (counting or path_mode or membership_mode) return err else continue,
            };
            if (counting or path_mode or membership_mode) try validateCountAddress(scratch, entry.key, query.collection, decoded.header.collection, decoded.header.id);
            if (decoded.header.deleted or !std.mem.eql(u8, decoded.header.collection, query.collection)) continue;
            const selected = if (summing) (if (query.aggregate_path) |path| try resolvePath(decoded.body, path) else decoded.body.object.get(query.aggregate_field.?)) else null;
            if (!try matches(decoded.body, query.predicates, limits.budget, &array_rules, limits.counters)) continue;
            if (summing) if (selected) |value| {
                contribution = switch (value) {
                    .null => null,
                    .integer, .number_string => try plan.integerValue(value),
                    else => return error.TypeMismatch,
                };
            };
            if (grouping) {
                group_key = try groupingKey(decoded.body.object.get(query.group_field.?));
                if (limits.qualified_generation) |qualified| for (qualified.definition.fields) |field| {
                    if (!std.mem.eql(u8, field.name, query.group_field.?)) continue;
                    const valid = switch (field.primitive) {
                        .integer => group_key == .integer,
                        .boolean => group_key == .boolean,
                        .string => group_key == .string,
                        else => false,
                    };
                    if (!valid) return error.TypeMismatch;
                    break;
                };
            }
            doc_id = decoded.header.id;
            if (limits.counters) |counters| counters.matched_records += 1;
            if (matched_count == limits.max_candidates) return error.LimitExceeded;
            matched_count += 1;
            sort_key = if (query.sort) |sort| try sortKey(decoded.body.object.get(sort.field)) else .missing;
        }
        if (counting) {
            if (grouping) {
                try addGroup(&group_result, group_key, limits, &group_bytes, &group_output_bytes);
            } else if (summing) {
                if (contribution) |value| {
                    total_count = try std.math.add(u64, total_count, 1);
                    total_sum = try std.math.add(i128, total_sum, value);
                }
            } else total_count = try std.math.add(u64, total_count, 1);
            continue;
        }
        // Even a non-winning value must be validated above. Plan validation
        // has already rejected zero-row requests.
        const incoming: Candidate = .{ .id = doc_id, .key = sort_key };
        if (candidates.items.len == query.limit) {
            if (!lessThan(descending, incoming, candidates.items[0])) continue;
            setCandidate(allocator, &candidates.items[0], doc_id, sort_key, entry.value, entry.ephemeral, &candidate_bytes, &allocated_candidate_bytes, limits.max_candidate_bytes) catch |err| {
                recordPeak(limits.counters, candidates.items.len, candidate_bytes);
                return err;
            };
            recordPeak(limits.counters, candidates.items.len, candidate_bytes);
            try siftDown(candidates.items, 0, descending, limits.budget);
        } else {
            if (candidates.items.len == candidates.capacity) {
                const doubled = try checkedAdd(candidates.capacity, candidates.capacity);
                const capacity = @min(query.limit, @max(@as(usize, 8), doubled));
                const live_extra = std.math.mul(usize, capacity - candidates.capacity, @sizeOf(Candidate)) catch return error.LimitExceeded;
                const allocated_extra = std.math.mul(usize, capacity, @sizeOf(Candidate)) catch return error.LimitExceeded;
                if (live_extra > limits.max_candidate_bytes -| candidate_bytes or allocated_extra > limits.max_candidate_bytes -| allocated_candidate_bytes) return error.LimitExceeded;
                try candidates.ensureTotalCapacityPrecise(capacity);
                candidate_bytes += live_extra;
                allocated_candidate_bytes += allocated_extra;
            }
            var candidate: Candidate = .{};
            var transferred = false;
            errdefer if (!transferred) candidate.deinit(allocator);
            setCandidate(allocator, &candidate, doc_id, sort_key, entry.value, entry.ephemeral, &candidate_bytes, &allocated_candidate_bytes, limits.max_candidate_bytes) catch |err| {
                recordPeak(limits.counters, candidates.items.len + 1, candidate_bytes);
                return err;
            };
            try candidates.append(candidate);
            transferred = true;
            recordPeak(limits.counters, candidates.items.len, candidate_bytes);
            // A newly appended leaf can outrank its parent in a worst-first heap.
            var child = candidates.items.len - 1;
            while (child > 0) {
                try checkpoint(limits.budget);
                const parent = (child - 1) / 2;
                if (!lessThan(descending, candidates.items[parent], candidates.items[child])) break;
                std.mem.swap(Candidate, &candidates.items[parent], &candidates.items[child]);
                child = parent;
            }
        }
    }
    if (counting) {
        try checkpoint(limits.budget);
        if (grouping) {
            if (group_output_bytes > @min(limits.max_bytes, 65536)) return error.ResponseTooLarge;
            // At most eight groups: insertion sort reuses the canonical scalar order.
            var index: usize = 1;
            while (index < group_result.groups.items.len) : (index += 1) {
                var child = index;
                while (child > 0) : (child -= 1) {
                    try checkpoint(limits.budget);
                    const items = group_result.groups.items;
                    if (orderKeys(borrowGroup(items[child].key), borrowGroup(items[child - 1].key)) != .lt) break;
                    std.mem.swap(Group, &items[child], &items[child - 1]);
                }
            }
            try checkpoint(limits.budget);
            if (limits.counters) |counters| counters.result_bytes = group_output_bytes;
            groups_transferred = true;
            return group_result;
        } else if (summing) return if (total_count == 0) null else std.math.cast(i64, total_sum) orelse error.Overflow;
        return total_count;
    } else {
        try heapSort(candidates.items, descending, limits.budget);
        const count_value = candidates.items.len;
        var size: usize = 0;
        var rows = std.array_list.Managed(Result).init(allocator);
        errdefer deinitResults(allocator, &rows);
        try rows.ensureTotalCapacity(count_value);
        for (candidates.items[0..count_value]) |candidate| {
            try checkpoint(limits.budget);
            scratch_fixed.reset();
            const encoded = if (query.projection.len == 0) candidate.encoded else blk: {
                const scratch = scratch_fixed.allocator();
                try source.checkJson(scratch, candidate.encoded);
                var decoded = try document.decodeBorrowed(scratch, candidate.encoded);
                var body = std.json.ObjectMap{};
                for (query.projection) |field| {
                    try checkpoint(limits.budget);
                    if (decoded.body.object.get(field)) |value| try body.put(scratch, field, value);
                }
                // The envelope, including unknown fields, survives projection.
                try decoded.value.object.put(scratch, "body", .{ .object = body });
                break :blk try std.json.Stringify.valueAlloc(scratch, decoded.value, .{});
            };
            if (encoded.len > limits.max_bytes -| size) return error.ResponseTooLarge;
            size += encoded.len;
            const id = try allocator.dupe(u8, candidate.id);
            errdefer allocator.free(id);
            const owned = try allocator.dupe(u8, encoded);
            rows.appendAssumeCapacity(.{ .id = id, .encoded = owned });
            if (limits.counters) |counters| counters.result_bytes = size;
        }
        try checkpoint(limits.budget);
        return rows;
    }
}

fn groupingKey(value: ?std.json.Value) !Key {
    const selected = value orelse return error.TypeMismatch;
    return switch (selected) {
        .bool => |v| .{ .boolean = v },
        .integer, .number_string => .{ .integer = try plan.integerValue(selected) },
        .float => error.UnsupportedNumber,
        .string => |v| .{ .string = v },
        else => error.TypeMismatch,
    };
}
fn borrowGroup(key: GroupKey) Key {
    return switch (key) {
        .boolean => |v| .{ .boolean = v },
        .integer => |v| .{ .integer = v },
        .string => |v| .{ .string = v },
    };
}
fn addGroup(result: *GroupResult, key: Key, limits: Limits, bytes: *usize, output_bytes: *usize) !void {
    const items = result.groups.items;
    if (items.len != 0 and std.meta.activeTag(borrowGroup(items[0].key)) != std.meta.activeTag(key)) return error.TypeMismatch;
    for (items) |*group| {
        try checkpoint(limits.budget);
        if (orderKeys(borrowGroup(group.key), key) == .eq) {
            group.count = try std.math.add(u64, group.count, 1);
            return;
        }
    }
    const maximum = @min(limits.max_groups, 8);
    if (items.len >= maximum) return error.LimitExceeded;
    const ceiling = @min(limits.max_bytes, 65536);
    const string_bytes = if (key == .string) key.string.len else 0;
    const encoded_key_bytes = if (key == .string) std.math.mul(usize, string_bytes, 6) catch return error.ResponseTooLarge else 20;
    // Includes key tags, quotes, separators and a full twenty-digit count.
    const encoded_extra = std.math.add(usize, encoded_key_bytes, 100) catch return error.ResponseTooLarge;
    if (encoded_extra > ceiling -| output_bytes.*) return error.ResponseTooLarge;
    const capacity_bytes = if (result.groups.capacity == 0) std.math.mul(usize, maximum, @sizeOf(Group)) catch return error.ResponseTooLarge else 0;
    const extra = std.math.add(usize, capacity_bytes, string_bytes) catch return error.ResponseTooLarge;
    if (extra > ceiling -| bytes.*) return error.ResponseTooLarge;
    if (result.groups.capacity == 0) try result.groups.ensureTotalCapacityPrecise(maximum);
    const owned: GroupKey = switch (key) {
        .boolean => |v| .{ .boolean = v },
        .integer => |v| .{ .integer = v },
        .string => |v| .{ .string = try result.groups.allocator.dupe(u8, v) },
        else => unreachable,
    };
    result.groups.appendAssumeCapacity(.{ .key = owned, .count = 1 });
    bytes.* += extra;
    output_bytes.* += encoded_extra;
}

// Canonical address validation runs before COUNT skips a tombstone or predicate.
// Existing address validation bounds both identifiers before key allocation;
// storage comes from the bounded parser scratch reset for each candidate.
fn validateCountAddress(allocator: std.mem.Allocator, actual_key: []const u8, selected_collection: []const u8, collection: []const u8, id: []const u8) !void {
    if (!std.mem.eql(u8, collection, selected_collection)) return error.DocumentIdentityMismatch;
    const canonical = try document.key(allocator, collection, id);
    defer allocator.free(canonical);
    if (!std.mem.eql(u8, canonical, actual_key)) return error.DocumentIdentityMismatch;
}

fn recordPeak(counters: ?*performance.QueryCounters, count_value: usize, bytes: usize) void {
    if (counters) |value| {
        value.retained_candidates_peak = @max(value.retained_candidates_peak, count_value);
        value.retained_candidate_bytes_peak = @max(value.retained_candidate_bytes_peak, bytes);
    }
}

fn setCandidate(allocator: std.mem.Allocator, candidate: *Candidate, id: []const u8, key: Key, encoded: []const u8, ephemeral: bool, used: *usize, allocated: *usize, limit: usize) !void {
    try reserve(allocator, &candidate.id_storage, id.len, used, allocated, limit);
    const key_len = if (key == .string) key.string.len else @as(usize, 0);
    try reserve(allocator, &candidate.key_storage, key_len, used, allocated, limit);
    @memcpy(candidate.id_storage[0..id.len], id);
    candidate.id = candidate.id_storage[0..id.len];
    if (key == .string) {
        @memcpy(candidate.key_storage[0..key_len], key.string);
        candidate.key = .{ .string = candidate.key_storage[0..key_len] };
    } else candidate.key = key;
    if (ephemeral) {
        try reserve(allocator, &candidate.encoded_storage, encoded.len, used, allocated, limit);
        @memcpy(candidate.encoded_storage[0..encoded.len], encoded);
        candidate.encoded = candidate.encoded_storage[0..encoded.len];
    } else candidate.encoded = encoded;
}

fn reserve(allocator: std.mem.Allocator, storage: *[]u8, needed: usize, used: *usize, allocated: *usize, limit: usize) !void {
    if (needed <= storage.*.len) return;
    var capacity: usize = @max(storage.*.len, 16);
    while (capacity < needed) capacity = try checkedAdd(capacity, capacity);
    const extra = capacity - storage.*.len;
    if (extra > limit -| used.* or capacity > limit -| allocated.*) return error.LimitExceeded;
    const next = try allocator.alloc(u8, capacity);
    if (storage.*.len != 0) allocator.free(storage.*);
    storage.* = next;
    used.* += extra;
    allocated.* += capacity;
}

pub fn deinitResults(allocator: std.mem.Allocator, rows: *std.array_list.Managed(Result)) void {
    for (rows.items) |row| {
        allocator.free(row.id);
        allocator.free(row.encoded);
    }
    rows.deinit();
}
fn checkedAdd(a: usize, b: usize) Error!usize {
    return std.math.add(usize, a, b) catch error.LimitExceeded;
}
fn sortKey(value: ?std.json.Value) Error!Key {
    const v = value orelse return .missing;
    return switch (v) {
        .null => .null_value,
        .bool => |b| .{ .boolean = b },
        .integer, .number_string, .float => .{ .integer = try plan.integerValue(v) },
        .string => |s| .{ .string = s },
        .object, .array => error.UnsupportedSortValue,
    };
}
fn orderKeys(a: Key, b: Key) std.math.Order {
    const tag_a = @intFromEnum(std.meta.activeTag(a));
    const tag_b = @intFromEnum(std.meta.activeTag(b));
    if (tag_a != tag_b) return std.math.order(tag_a, tag_b);
    return switch (a) {
        .missing, .null_value => .eq,
        .boolean => |v| std.math.order(@intFromBool(v), @intFromBool(b.boolean)),
        .integer => |v| std.math.order(v, b.integer),
        .string => |v| std.mem.order(u8, v, b.string),
    };
}
fn lessThan(descending: bool, a: Candidate, b: Candidate) bool {
    const order = orderKeys(a.key, b.key);
    if (order == .eq) return std.mem.lessThan(u8, a.id, b.id);
    return order == if (descending) std.math.Order.gt else std.math.Order.lt;
}
fn appendUniqueField(storage: *[64][]const u8, count_value: *usize, field: []const u8) Error!void {
    for (storage.*[0..count_value.*]) |existing| {
        if (std.mem.eql(u8, existing, field)) return;
    }
    if (count_value.* == storage.len) return error.LimitExceeded;
    storage.*[count_value.*] = field;
    count_value.* += 1;
}

fn fieldIndex(fields: []const []const u8, name: []const u8) ?usize {
    for (fields, 0..) |field, index| {
        if (std.mem.eql(u8, field, name)) return index;
    }
    return null;
}

fn predicatesAreScalar(predicates: []const plan.Predicate) bool {
    for (predicates) |predicate| switch (predicate) {
        .exists => {},
        .compare => |comparison| if (!plan.scalar(comparison.value)) return false,
        .in, .exists_path, .compare_path, .array_contains => return false,
    };
    return true;
}

const ProbeField = union(enum) {
    missing,
    null_value,
    boolean: bool,
    number: []const u8,
    string: []const u8,
    unsupported,
};

const Probe = struct {
    id: []const u8,
    collection: []const u8,
    deleted: bool,
    fields: [16]ProbeField = .{.missing} ** 16,
};

fn probeScalars(stack_allocator: std.mem.Allocator, bytes: []const u8, body_fields: []const []const u8, predicates: []const plan.Predicate) !Probe {
    if (bytes.len > document.max_document_bytes) return error.InvalidDocument;
    var scanner = std.json.Scanner.initCompleteInput(stack_allocator, bytes);
    defer scanner.deinit();
    if ((try scanner.next()) != .object_begin) return error.InvalidDocument;
    var id: ?[]const u8 = null;
    var collection: ?[]const u8 = null;
    var deleted: ?bool = null;
    var fields: [16]ProbeField = .{.missing} ** 16;
    var seen_body = false;
    while (true) {
        switch (try scanner.next()) {
            .object_end => break,
            .string => |name| {
                if (std.mem.eql(u8, name, "id")) {
                    id = try expectProbeString(&scanner);
                } else if (std.mem.eql(u8, name, "collection")) {
                    collection = try expectProbeString(&scanner);
                } else if (std.mem.eql(u8, name, "deleted")) {
                    deleted = switch (try scanner.next()) {
                        .true => true,
                        .false => false,
                        else => return error.InvalidDocument,
                    };
                } else if (std.mem.eql(u8, name, "body")) {
                    if (seen_body) return error.DuplicateField;
                    seen_body = true;
                    if ((try scanner.next()) != .object_begin) return error.InvalidDocument;
                    var stop_body = false;
                    while (!stop_body) {
                        switch (try scanner.next()) {
                            .object_end => break,
                            .string => |field_name| {
                                const value = try readProbeValue(&scanner);
                                if (fieldIndex(body_fields, field_name)) |index| {
                                    if (fields[index] != .missing) return error.DuplicateField;
                                    fields[index] = value;
                                    if (equalityAlreadyRejected(fields, body_fields, predicates)) {
                                        try skipRestOfObject(&scanner);
                                        stop_body = true;
                                    }
                                }
                            },
                            else => return error.InvalidDocument,
                        }
                    }
                } else {
                    try skipProbeValue(&scanner);
                }
            },
            else => return error.InvalidDocument,
        }
    }
    if ((try scanner.next()) != .end_of_document) return error.UnexpectedToken;
    return .{
        .id = id orelse return error.InvalidDocument,
        .collection = collection orelse return error.InvalidDocument,
        .deleted = deleted orelse return error.InvalidDocument,
        .fields = fields,
    };
}

fn equalityAlreadyRejected(fields: [16]ProbeField, body_fields: []const []const u8, predicates: []const plan.Predicate) bool {
    for (predicates) |predicate| switch (predicate) {
        .exists => {},
        .in, .exists_path, .compare_path, .array_contains => {},
        .compare => |comparison| {
            if (comparison.operator != .eq) continue;
            const index = fieldIndex(body_fields, comparison.field) orelse continue;
            const actual = fields[index];
            if (actual == .missing) continue;
            if (actual == .unsupported) return true;
            const actual_numeric = actual == .number;
            const expected_numeric = switch (comparison.value) {
                .integer, .number_string, .float => true,
                else => false,
            };
            if (actual_numeric != expected_numeric) return true;
            const left = sortKeyFromProbe(actual) catch return true;
            const right = sortKey(comparison.value) catch return true;
            if (std.meta.activeTag(left) != std.meta.activeTag(right)) return true;
            if (orderKeys(left, right) != .eq) return true;
        },
    };
    return false;
}

fn skipRestOfObject(scanner: *std.json.Scanner) !void {
    while (true) {
        switch (try scanner.next()) {
            .object_end => return,
            .string => try skipProbeValue(scanner),
            else => return error.InvalidDocument,
        }
    }
}

fn expectProbeString(scanner: *std.json.Scanner) ![]const u8 {
    return switch (try scanner.next()) {
        .string => |value| value,
        else => error.InvalidDocument,
    };
}

fn readProbeValue(scanner: *std.json.Scanner) !ProbeField {
    return switch (try scanner.next()) {
        .null => .null_value,
        .true => .{ .boolean = true },
        .false => .{ .boolean = false },
        .number => |text| .{ .number = text },
        .string => |text| .{ .string = text },
        .object_begin, .array_begin => {
            try skipContainer(scanner);
            return .unsupported;
        },
        else => error.InvalidDocument,
    };
}

fn skipProbeValue(scanner: *std.json.Scanner) !void {
    switch (try scanner.next()) {
        .object_begin, .array_begin => try skipContainer(scanner),
        .object_end, .array_end, .end_of_document => return error.UnexpectedToken,
        else => {},
    }
}

fn skipContainer(scanner: *std.json.Scanner) !void {
    var depth: usize = 1;
    while (depth > 0) {
        switch (try scanner.next()) {
            .object_begin, .array_begin => depth += 1,
            .object_end, .array_end => depth -= 1,
            .end_of_document => return error.UnexpectedToken,
            else => {},
        }
    }
}

fn sortKeyFromProbe(field: ProbeField) Error!Key {
    return switch (field) {
        .missing => .missing,
        .null_value => .null_value,
        .boolean => |b| .{ .boolean = b },
        .number => |text| .{ .integer = try plan.integerValue(.{ .number_string = text }) },
        .string => |text| .{ .string = text },
        .unsupported => error.UnsupportedSortValue,
    };
}

fn matchesProbe(probed: Probe, body_fields: []const []const u8, predicates: []const plan.Predicate) Error!bool {
    for (predicates) |predicate| switch (predicate) {
        .in, .exists_path, .compare_path, .array_contains => return error.DocumentPathTypeMismatch, // Path mode never selects this probe.
        .exists => |field| {
            const index = fieldIndex(body_fields, field) orelse return false;
            if (probed.fields[index] == .missing) return false;
        },
        .compare => |comparison| {
            const index = fieldIndex(body_fields, comparison.field) orelse return false;
            const actual_field = probed.fields[index];
            if (actual_field == .missing) return false;
            if (actual_field == .unsupported) {
                if (comparison.operator != .ne) return false;
                continue;
            }
            const actual_numeric = actual_field == .number;
            const expected_numeric = switch (comparison.value) {
                .integer, .number_string, .float => true,
                else => false,
            };
            if (actual_numeric != expected_numeric) {
                if (comparison.operator != .ne) return false;
                continue;
            }
            const left = try sortKeyFromProbe(actual_field);
            const right = try sortKey(comparison.value);
            if (std.meta.activeTag(left) != std.meta.activeTag(right)) {
                if (comparison.operator != .ne) return false;
                continue;
            }
            const order = orderKeys(left, right);
            const accepted = switch (comparison.operator) {
                .eq => order == .eq,
                .ne => order != .eq,
                .lt => order == .lt,
                .lte => order != .gt,
                .gt => order == .gt,
                .gte => order != .lt,
            };
            if (!accepted) return false;
        },
    };
    return true;
}

/// Borrowed terminal values live only as long as the decoded document.
fn resolvePath(body: std.json.Value, path: []const []const u8) Error!?std.json.Value {
    var current = body;
    for (path) |segment| {
        if (current == .null) return null;
        if (current != .object) return error.DocumentPathTypeMismatch;
        current = current.object.get(segment) orelse return null;
    }
    return current;
}

const ArrayRules = [32]?*const schema.Field;
fn admitArrays(predicates: []const plan.Predicate, definition: ?*const schema.Definition) !ArrayRules {
    var rules: ArrayRules = @splat(null);
    if (predicates.len > rules.len) return error.LimitExceeded;
    for (predicates, 0..) |predicate, index| {
        if (predicate == .array_contains)
            rules[index] = try plan.arrayField(predicate.array_contains, definition orelse return error.UnsupportedArraySemantics);
    }
    return rules;
}

fn matches(body: std.json.Value, predicates: []const plan.Predicate, budget: ?Budget, rules: *const ArrayRules, counters: ?*performance.QueryCounters) !bool {
    // Validate every declared array before ordinary AND short-circuiting. A
    // matching earlier element or scalar predicate cannot hide malformed data.
    var array_matches: [32]bool = @splat(false);
    for (predicates, 0..) |predicate, index| if (predicate == .array_contains) {
        const member = predicate.array_contains;
        const actual = body.object.get(member.field) orelse continue;
        if (actual == .null) continue;
        if (actual != .array) return error.TypeMismatch;
        const field = rules[index] orelse return error.UnsupportedArraySemantics;
        if (actual.array.items.len > 16 or actual.array.items.len > field.max_len.?) return error.LengthOutOfRange;
        for (actual.array.items) |element| {
            try checkpoint(budget);
            if (counters) |value| value.array_elements_visited += 1;
            try schema.validateValue(field.array_element.?.*, element);
            if (try compareScalar(element, .eq, member.value)) array_matches[index] = true;
        }
    };

    // Check path traversal integrity before any predicate can hide a malformed ancestor.
    for (predicates) |predicate| switch (predicate) {
        .exists_path => |path| {
            _ = try resolvePath(body, path);
        },
        .compare_path => |comparison| {
            _ = try resolvePath(body, comparison.path);
        },
        else => {},
    };
    for (predicates, 0..) |predicate, index| switch (predicate) {
        .array_contains => if (!array_matches[index]) return false,
        .in => |members| {
            const actual = body.object.get(members.field) orelse return false;
            if (!try matchesMembership(actual, members.values, budget)) return false;
        },
        .exists => |field| if (body.object.get(field) == null) return false,
        .exists_path => |path| if (try resolvePath(body, path) == null) return false,
        .compare => |comparison| {
            const actual = body.object.get(comparison.field) orelse return false;
            if (!try compareScalar(actual, comparison.operator, comparison.value)) return false;
        },
        .compare_path => |comparison| {
            const actual = try resolvePath(body, comparison.path) orelse return false;
            if (!try compareScalar(actual, comparison.operator, comparison.value)) return false;
        },
    };
    return true;
}

fn matchesMembership(actual: std.json.Value, values: []const std.json.Value, budget: ?Budget) !bool {
    for (values) |member| {
        try checkpoint(budget);
        if (try compareScalar(actual, .eq, member)) return true;
    }
    return false;
}

/// Shared current scalar semantics, including incompatible kinds and terminal NULL.
fn compareScalar(actual: std.json.Value, operator: plan.Comparison, expected: std.json.Value) !bool {
    if (actual == .array or actual == .object) return operator == .ne;
    const actual_numeric = switch (actual) {
        .integer, .number_string, .float => true,
        else => false,
    };
    const expected_numeric = switch (expected) {
        .integer, .number_string, .float => true,
        else => false,
    };
    if (actual_numeric != expected_numeric) return operator == .ne;
    const left = try sortKey(actual);
    const right = try sortKey(expected);
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return operator == .ne;
    const order = orderKeys(left, right);
    return switch (operator) {
        .eq => order == .eq,
        .ne => order != .eq,
        .lt => order == .lt,
        .lte => order != .gt,
        .gt => order == .gt,
        .gte => order != .lt,
    };
}

fn checkpoint(budget: ?Budget) !void {
    if (budget) |value| try value.checkpoint(value.context);
}

// In-place heap sorting allows cancellation between bounded sift operations.
fn heapSort(items: []Candidate, descending: bool, budget: ?Budget) !void {
    try checkpoint(budget);
    var parent = items.len / 2;
    while (parent > 0) {
        parent -= 1;
        try siftDown(items, parent, descending, budget);
    }
    var end = items.len;
    while (end > 1) {
        try checkpoint(budget);
        end -= 1;
        std.mem.swap(Candidate, &items[0], &items[end]);
        try siftDown(items[0..end], 0, descending, budget);
    }
}
fn siftDown(items: []Candidate, start: usize, descending: bool, budget: ?Budget) !void {
    var root = start;
    while (root < items.len / 2) {
        try checkpoint(budget);
        var child = root * 2 + 1;
        if (child + 1 < items.len and lessThan(descending, items[child], items[child + 1])) child += 1;
        if (!lessThan(descending, items[root], items[child])) return;
        std.mem.swap(Candidate, &items[root], &items[child]);
        root = child;
    }
}

/// Internal caller-retained snapshot paging. Buffers belong to the page.
pub const DocumentPageLimits = struct {
    max_rows: usize = 200,
    max_bytes: usize = 64 * 1024,
    max_visited: usize = 100_000,
    budget: ?Budget = null,
};
pub const DocumentPageRow = struct { key: []u8, encoded: []u8 };
pub const DocumentPage = struct {
    rows: std.array_list.Managed(DocumentPageRow),
    continuation: ?[]u8 = null,
    complete: bool = false,
    visited: usize = 0,
    pub fn deinit(self: *DocumentPage) void {
        const allocator = self.rows.allocator;
        for (self.rows.items) |row| {
            allocator.free(row.key);
            allocator.free(row.encoded);
        }
        if (self.continuation) |key| allocator.free(key);
        self.rows.deinit();
        self.* = undefined;
    }
};
pub fn documentPage(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, request: plan.DocumentPage, limits: DocumentPageLimits) !DocumentPage {
    try checkpoint(limits.budget);
    if (request.branch_id == 0 or request.branch_id == 2 or snapshot.branch_id != request.branch_id) return error.InvalidBranch;
    if (limits.max_rows == 0 or limits.max_rows > 200 or limits.max_bytes > 64 * 1024 or limits.max_visited == 0 or limits.max_visited > 100_000) return error.LimitExceeded;
    const address = try document.key(allocator, request.collection, "x");
    defer allocator.free(address);
    const prefix = address[0 .. address.len - 1];
    if (request.after_key) |after| {
        try document.validateKey(allocator, after);
        if (!std.mem.startsWith(u8, after, prefix)) return error.InvalidDocument;
    }
    var page: DocumentPage = .{ .rows = .init(allocator) };
    errdefer page.deinit();
    const scratch_bytes = try allocator.alloc(u8, 256 * 1024);
    defer allocator.free(scratch_bytes);
    var scratch = std.heap.FixedBufferAllocator.init(scratch_bytes);
    var iterator = snapshot.data.iteratorFrom(request.after_key orelse prefix);
    defer iterator.deinit();
    var used: usize = 0;
    while (true) {
        try checkpoint(limits.budget);
        const entry = iterator.next() orelse {
            page.complete = true;
            break;
        };
        if (!std.mem.startsWith(u8, entry.key, prefix)) {
            page.complete = true;
            break;
        }
        if (page.visited == limits.max_visited) return error.LimitExceeded;
        page.visited += 1;
        if (request.after_key) |after| if (std.mem.eql(u8, entry.key, after)) continue;
        scratch.reset();
        const temporary = scratch.allocator();
        try document.validateKey(temporary, entry.key);
        const decoded = try document.decodeBorrowed(temporary, entry.value);
        const canonical = try document.key(temporary, decoded.header.collection, decoded.header.id);
        if (!std.mem.eql(u8, canonical, entry.key)) return error.DocumentIdentityMismatch;
        // Reserve a continuation for every admitted row. Once true exhaustion
        // is observed it is omitted; no accepted boundary can skip a row.
        const row_bytes = std.math.add(usize, entry.key.len, entry.value.len) catch return error.ResponseTooLarge;
        const with_position = std.math.add(usize, row_bytes, entry.key.len) catch return error.ResponseTooLarge;
        var terminal = false;
        if (page.rows.items.len < limits.max_rows and row_bytes <= limits.max_bytes -| used and with_position > limits.max_bytes -| used) {
            // The terminal row needs no continuation. Inspect only one next
            // entry to avoid refusing an exact terminal byte boundary.
            try checkpoint(limits.budget);
            const next = iterator.next();
            if (next) |lookahead| {
                if (std.mem.startsWith(u8, lookahead.key, prefix)) {
                    if (page.visited == limits.max_visited) return error.LimitExceeded;
                    page.visited += 1;
                } else terminal = true;
            } else terminal = true;
        }
        if (page.rows.items.len == limits.max_rows or (!terminal and with_position > limits.max_bytes -| used)) {
            if (page.rows.items.len == 0) return error.ResponseTooLarge;
            page.continuation = try allocator.dupe(u8, page.rows.items[page.rows.items.len - 1].key);
            break;
        }
        const key = try allocator.dupe(u8, entry.key);
        errdefer allocator.free(key);
        const encoded = try allocator.dupe(u8, entry.value);
        errdefer allocator.free(encoded);
        try page.rows.append(.{ .key = key, .encoded = encoded });
        used += row_bytes;
        if (terminal) {
            page.complete = true;
            break;
        }
    }
    try checkpoint(limits.budget);
    return page;
}

pub const JoinPair = struct { left_id: []u8, right_id: []u8, left_encoded: []u8, right_encoded: []u8 };
pub const JoinResult = struct {
    pairs: std.array_list.Managed(JoinPair),
    pub fn deinit(self: *JoinResult) void {
        const allocator = self.pairs.allocator;
        for (self.pairs.items) |pair| {
            allocator.free(pair.left_id);
            allocator.free(pair.right_id);
            allocator.free(pair.left_encoded);
            allocator.free(pair.right_encoded);
        }
        self.pairs.deinit();
    }
};
pub const JoinCounters = struct { left: performance.QueryCounters = .{}, right: performance.QueryCounters = .{}, compared_pairs: usize = 0, result_bytes: usize = 0 };
pub const JoinLimits = struct {
    budget: ?Budget = null,
    counters: ?*JoinCounters = null,
    left_qualified: ?*const secondary.VerifiedGeneration = null,
    right_qualified: ?*const secondary.VerifiedGeneration = null,
    left_lookup_work: ?*secondary.LookupWork = null,
    right_lookup_work: ?*secondary.LookupWork = null,
    max_visited_per_side: usize = 16,
    max_left: usize = 8,
    max_right: usize = 8,
    max_pairs: usize = 64,
    max_outputs: usize = 16,
    max_input_bytes: usize = 65536,
    max_result_bytes: usize = 65536,
};
const JoinInput = struct {
    id: []u8,
    encoded: []u8,
    key: Key,
    fn deinit(self: JoinInput, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.encoded);
        if (self.key == .string) allocator.free(self.key.string);
    }
};
fn deinitJoinInputs(inputs: *std.array_list.Managed(JoinInput)) void {
    for (inputs.items) |item| item.deinit(inputs.allocator);
    inputs.deinit();
}
pub fn innerEqualJoin(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, query: plan.JoinPlan, limits: JoinLimits) !JoinResult {
    if (limits.counters) |counters| counters.* = .{};
    const left_configured = if (limits.left_qualified) |proof| proof.equality_fields.len != 0 or proof.compound_fields.len != 0 else false;
    const right_configured = if (limits.right_qualified) |proof| proof.equality_fields.len != 0 or proof.compound_fields.len != 0 else false;
    if (left_configured != right_configured) return error.UnsupportedEqualityQuery;
    try checkpoint(limits.budget);
    try query.validateStructure();
    if (snapshot.branch_id != query.branch_id) return error.InvalidBranch;
    if ((limits.left_qualified == null) != (limits.right_qualified == null)) return error.InvalidPlan;
    if (limits.left_qualified) |left| {
        const right = limits.right_qualified.?;
        try left.validateSnapshot(snapshot);
        try right.validateSnapshot(snapshot);
        if (!std.mem.eql(u8, left.collection, query.left.collection) or !std.mem.eql(u8, right.collection, query.right.collection)) return error.IndexCollectionMismatch;
        try plan.validateJoin(query, &left.definition, &right.definition);
    }
    const left_arrays = try admitArrays(query.left.predicates, if (limits.left_qualified) |proof| &proof.definition else null);
    const right_arrays = try admitArrays(query.right.predicates, if (limits.right_qualified) |proof| &proof.definition else null);
    // Resolve both buckets before creating either cursor. Configured profiles
    // never silently substitute collection scans for an unsupported predicate.
    const left_equality = if (left_configured) try joinEquality(query.left, limits.left_qualified.?) else null;
    const right_equality = if (right_configured) try joinEquality(query.right, limits.right_qualified.?) else null;
    var left_inputs = std.array_list.Managed(JoinInput).init(allocator);
    defer deinitJoinInputs(&left_inputs);
    var right_inputs = std.array_list.Managed(JoinInput).init(allocator);
    defer deinitJoinInputs(&right_inputs);
    var input_bytes: usize = 0;
    var kind: ?std.meta.Tag(Key) = null;
    const scratch_storage = try allocator.alloc(u8, 256 * 1024);
    defer allocator.free(scratch_storage);
    var scratch = std.heap.FixedBufferAllocator.init(scratch_storage);
    // Both full admissions run before pairing, even when the first side is empty.
    try collectJoinSide(snapshot, query.left, &left_arrays, limits.left_qualified, left_equality, limits.left_lookup_work, &left_inputs, @min(limits.max_left, 8), limits, if (limits.counters) |c| &c.left else null, &input_bytes, &kind, &scratch);
    try collectJoinSide(snapshot, query.right, &right_arrays, limits.right_qualified, right_equality, limits.right_lookup_work, &right_inputs, @min(limits.max_right, 8), limits, if (limits.counters) |c| &c.right else null, &input_bytes, &kind, &scratch);
    try sortJoinInputs(left_inputs.items, limits.budget);
    try sortJoinInputs(right_inputs.items, limits.budget);
    var result: JoinResult = .{ .pairs = std.array_list.Managed(JoinPair).init(allocator) };
    errdefer result.deinit();
    var compared: usize = 0;
    var result_bytes: usize = 0;
    var encoded_bytes: usize = 64;
    const ceiling = @min(limits.max_result_bytes, 65536);
    for (left_inputs.items) |left| for (right_inputs.items) |right| {
        try checkpoint(limits.budget);
        if (compared == @min(limits.max_pairs, 64)) return error.LimitExceeded;
        compared += 1;
        if (limits.counters) |counters| counters.compared_pairs = compared;
        if (orderKeys(left.key, right.key) != .eq) continue;
        if (result.pairs.items.len == @min(limits.max_outputs, 16)) return error.LimitExceeded;
        const envelopes = try joinBytes(left.encoded.len, right.encoded.len);
        const ids = try joinBytes(left.id.len, right.id.len);
        const capacity = if (result.pairs.capacity == 0) try joinMultiply(@min(limits.max_outputs, 16), @sizeOf(JoinPair)) else 0;
        const owned_extra = try joinBytes(try joinBytes(envelopes, ids), capacity);
        const encoded_extra = try joinBytes(try joinMultiply(envelopes, 6), 128);
        if (owned_extra > ceiling -| result_bytes or encoded_extra > ceiling -| encoded_bytes) return error.ResponseTooLarge;
        if (result.pairs.capacity == 0) try result.pairs.ensureTotalCapacityPrecise(@min(limits.max_outputs, 16));
        const left_id = try allocator.dupe(u8, left.id);
        errdefer allocator.free(left_id);
        const right_id = try allocator.dupe(u8, right.id);
        errdefer allocator.free(right_id);
        const left_encoded = try allocator.dupe(u8, left.encoded);
        errdefer allocator.free(left_encoded);
        const right_encoded = try allocator.dupe(u8, right.encoded);
        result.pairs.appendAssumeCapacity(.{ .left_id = left_id, .right_id = right_id, .left_encoded = left_encoded, .right_encoded = right_encoded });
        result_bytes += owned_extra;
        encoded_bytes += encoded_extra;
    };
    if (encoded_bytes > ceiling) return error.ResponseTooLarge;
    if (limits.counters) |counters| counters.result_bytes = encoded_bytes;
    try checkpoint(limits.budget);
    return result;
}
fn joinBytes(left: usize, right: usize) !usize {
    return std.math.add(usize, left, right) catch error.ResponseTooLarge;
}
fn joinMultiply(left: usize, right: usize) !usize {
    return std.math.mul(usize, left, right) catch error.ResponseTooLarge;
}
/// Copied semantic access selection for one retained RAM proof. This is not
/// resource admission, measured work, a reusable proof or current authority.
pub const ConfiguredPlanObservation = struct {
    pub const Access = enum { compound_equality, scalar_equality, integer_range };
    access: Access,
    field_count: u8,
    field_ordinals: [2]u16 = .{ 0, 0 },
    bounds: secondary.IntegerBounds = .{},
    short_circuit_empty: bool = false,
    definition_binding: state.Hash,
    root_nonce: u64,
    branch_id: u64,
    head: u64,
    observed_sequence: u64,
    catalog_version: u64,
    authorization_epoch: u64,
    predicate_count: u8,
    aggregate: ?plan.Aggregate,
};
/// No allocator or storage access. Key/memory/work admission remains execution's
/// job; callers retain the same snapshot and proof only for this synchronous call.
pub fn explainConfigured(snapshot: *const state.Snapshot, query: plan.Plan, proof: *const secondary.VerifiedGeneration, max_rows: usize) !ConfiguredPlanObservation {
    try plan.validate(query, .{ .max_limit = max_rows });
    if (snapshot.branch_id != query.branch_id) return error.InvalidBranch;
    try proof.validateSnapshot(snapshot);
    if (!std.mem.eql(u8, proof.collection, query.collection)) return error.IndexCollectionMismatch;
    _ = try admitArrays(query.predicates, &proof.definition);
    if (plan.hasPaths(query)) try plan.validatePaths(query, &proof.definition);
    if (query.aggregate == .sum) try plan.validateSum(query, &proof.definition);
    if (query.aggregate == .group_count) try plan.validateGroupCount(query, &proof.definition);
    const selected = try configuredSelection(query.predicates, proof);
    var result: ConfiguredPlanObservation = .{ .access = undefined, .field_count = 1, .definition_binding = proof.definition_binding, .root_nonce = snapshot.root_nonce, .branch_id = snapshot.branch_id, .head = snapshot.head, .observed_sequence = snapshot.observed_sequence, .catalog_version = snapshot.catalog_version, .authorization_epoch = snapshot.authorization_epoch, .predicate_count = @intCast(query.predicates.len), .aggregate = query.aggregate };
    switch (selected) {
        .compound => |pair| {
            result.access = .compound_equality;
            result.field_count = 2;
            result.short_circuit_empty = pair.empty;
            for (proof.compound_fields, 0..) |field, ordinal| result.field_ordinals[ordinal] = try schemaOrdinal(proof.definition, field);
        },
        .single => |single| {
            result.access = .scalar_equality;
            result.field_ordinals[0] = try schemaOrdinal(proof.definition, single.field);
        },
        .range => |range| {
            try secondary.validateIntegerField(proof.definition, proof.equality_fields, range.field);
            result.access = .integer_range;
            result.field_ordinals[0] = try schemaOrdinal(proof.definition, range.field);
            result.bounds = range.bounds;
            result.short_circuit_empty = range.bounds.empty();
        },
    }
    return result;
}
fn schemaOrdinal(definition: schema.Definition, name: []const u8) !u16 {
    for (definition.fields, 0..) |field, ordinal| if (std.mem.eql(u8, field.name, name)) return @intCast(ordinal);
    return error.InvalidGeneration;
}
const ConfiguredSelection = union(enum) { compound: CompoundSelection, single: JoinEquality, range: IntegerSelection };
fn configuredSelection(predicates: []const plan.Predicate, proof: *const secondary.VerifiedGeneration) !ConfiguredSelection {
    if (proof.equality_fields.len == 0 and proof.compound_fields.len == 0) return error.UnsupportedEqualityQuery;
    if (try compoundSelection(predicates, proof.compound_fields, proof.definition)) |selected| return .{ .compound = selected };
    for (predicates) |predicate| {
        if (predicate != .compare or predicate.compare.operator != .eq) continue;
        const comparison = predicate.compare;
        for (proof.equality_fields) |field| if (std.mem.eql(u8, field, comparison.field))
            return .{ .single = .{ .field = comparison.field, .value = comparison.value } };
    }
    if (proof.equality_fields.len != 0) return .{ .range = try integerSelection(predicates, proof.equality_fields) };
    return error.UnsupportedEqualityQuery;
}
const IntegerSelection = struct { field: []const u8, bounds: secondary.IntegerBounds };
const CompoundSelection = struct { values: [2]std.json.Value, empty: bool };
fn compoundSelection(predicates: []const plan.Predicate, fields: []const []const u8, definition: schema.Definition) !?CompoundSelection {
    if (fields.len == 0) return null;
    try secondary.validateCompoundShape(fields);
    var values: [2]?std.json.Value = .{ null, null };
    // Incomplete pair predicates retain the independent selector's own admission.
    for (fields, 0..) |field, ordinal| {
        for (predicates) |predicate| if (predicate == .compare and predicate.compare.operator == .eq and
            std.mem.eql(u8, field, predicate.compare.field))
        {
            values[ordinal] = predicate.compare.value;
            break;
        };
        if (values[ordinal] == null) return null;
    }
    const selected = try secondary.compoundValues(definition, fields, .{ values[0].?, values[1].? });
    var empty = false;
    for (fields, 0..) |field, ordinal| for (predicates) |predicate| {
        if (predicate != .compare or predicate.compare.operator != .eq or
            !std.mem.eql(u8, field, predicate.compare.field)) continue;
        var candidate = selected;
        candidate[ordinal] = predicate.compare.value;
        const normalized = try secondary.compoundValues(definition, fields, candidate);
        if (!try compareScalar(selected[ordinal], .eq, normalized[ordinal])) empty = true;
    };
    return .{ .values = selected, .empty = empty };
}

fn integerSelection(predicates: []const plan.Predicate, fields: []const []const u8) !IntegerSelection {
    var selected: ?[]const u8 = null;
    for (predicates) |predicate| {
        if (predicate != .compare) continue;
        const comparison = predicate.compare;
        if (comparison.operator != .lt and comparison.operator != .lte and comparison.operator != .gt and comparison.operator != .gte) continue;
        for (fields) |field| if (std.mem.eql(u8, field, comparison.field)) {
            selected = field;
            break;
        };
        if (selected != null) break;
    }
    const field = selected orelse return error.UnsupportedEqualityQuery;
    var bounds: secondary.IntegerBounds = .{};
    for (predicates) |predicate| {
        if (predicate != .compare or !std.mem.eql(u8, predicate.compare.field, field)) continue;
        const comparison = predicate.compare;
        if (comparison.operator == .ne or comparison.operator == .eq) continue;
        if (comparison.value != .integer and comparison.value != .number_string) return error.UnsupportedEqualityQuery;
        const value = try @import("../model/schema.zig").integerValue(comparison.value);
        const inclusive = comparison.operator == .lte or comparison.operator == .gte;
        if (comparison.operator == .gt or comparison.operator == .gte) {
            if (bounds.lower) |prior| {
                if (value > prior.value or (value == prior.value and !inclusive)) bounds.lower = .{ .value = value, .inclusive = inclusive };
            } else bounds.lower = .{ .value = value, .inclusive = inclusive };
        } else {
            if (bounds.upper) |prior| {
                if (value < prior.value or (value == prior.value and !inclusive)) bounds.upper = .{ .value = value, .inclusive = inclusive };
            } else bounds.upper = .{ .value = value, .inclusive = inclusive };
        }
    }
    return .{ .field = field, .bounds = bounds };
}

const JoinEquality = struct { field: []const u8, value: std.json.Value };
const JoinSelection = union(enum) { single: JoinEquality, compound: CompoundSelection };
fn joinEquality(side: plan.JoinSide, proof: *const secondary.VerifiedGeneration) !JoinSelection {
    if (try compoundSelection(side.predicates, proof.compound_fields, proof.definition)) |selected| return .{ .compound = selected };
    for (side.predicates) |predicate| {
        if (predicate != .compare or predicate.compare.operator != .eq) continue;
        for (proof.equality_fields) |field| if (std.mem.eql(u8, field, predicate.compare.field))
            return .{ .single = .{ .field = field, .value = predicate.compare.value } };
    }
    return error.UnsupportedEqualityQuery;
}
fn collectJoinSide(snapshot: *const state.Snapshot, side: plan.JoinSide, array_rules: *const ArrayRules, qualified: ?*const secondary.VerifiedGeneration, equality: ?JoinSelection, lookup_work: ?*secondary.LookupWork, inputs: *std.array_list.Managed(JoinInput), maximum: usize, limits: JoinLimits, counters: ?*performance.QueryCounters, bytes: *usize, kind: *?std.meta.Tag(Key), scratch: *std.heap.FixedBufferAllocator) !void {
    if (equality) |selected| if (selected == .compound and selected.compound.empty) return;
    const allocator = inputs.allocator;
    const prefix_key = try document.key(allocator, side.collection, "x");
    defer allocator.free(prefix_key);
    const prefix = prefix_key[0 .. prefix_key.len - 1];
    var iterator: ?@TypeOf(snapshot.data.iteratorFrom(prefix)) = if (equality == null) snapshot.data.iteratorFrom(prefix) else null;
    defer if (iterator) |*owned| owned.deinit();
    var equality_cursor: ?secondary.EqualityCursor = if (equality) |selected| switch (selected) {
        .single => |value| try qualified.?.equalityCursor(allocator, value.field, value.value, 65536, @min(limits.max_visited_per_side, 16), lookup_work),
        .compound => |value| try qualified.?.compoundCursor(allocator, value.values, 65536, @min(limits.max_visited_per_side, 16), lookup_work),
    } else null;
    defer if (equality_cursor) |*owned| owned.deinit();
    var visited: usize = 0;
    while (true) {
        try checkpoint(limits.budget);
        var hit: ?secondary.VerifiedGeneration.Hit = null;
        defer if (hit) |owned| owned.deinit(allocator);
        const entry = if (equality_cursor) |*cursor| selected: {
            var unused: [0]u8 = .{};
            hit = try cursor.nextInto(&unused);
            const found = hit orelse break;
            break :selected read.Entry{ .key = found.key, .value = found.value, .ephemeral = false };
        } else selected: {
            const found = iterator.?.next() orelse break;
            break :selected read.Entry{ .key = found.key, .value = found.value, .ephemeral = false };
        };
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        if (visited == @min(limits.max_visited_per_side, 16)) return error.LimitExceeded;
        visited += 1;
        if (counters) |c| {
            c.visited_keys = visited;
            c.decoded_records += 1;
        }
        scratch.reset();
        const decoded = try document.decodeBorrowed(scratch.allocator(), entry.value);
        try validateCountAddress(scratch.allocator(), entry.key, side.collection, decoded.header.collection, decoded.header.id);
        if (decoded.header.deleted) continue;
        if (!try matches(decoded.body, side.predicates, limits.budget, array_rules, counters)) continue;
        const key = try groupingKey(decoded.body.object.get(side.key));
        const tag = std.meta.activeTag(key);
        if (kind.*) |prior| {
            if (prior != tag) return error.TypeMismatch;
        } else kind.* = tag;
        if (qualified) |proof| for (proof.definition.fields) |field| {
            if (!std.mem.eql(u8, side.key, field.name)) continue;
            const valid = switch (field.primitive) {
                .integer => key == .integer,
                .string => key == .string,
                .boolean => key == .boolean,
                else => false,
            };
            if (!valid) return error.TypeMismatch;
            break;
        };
        if (counters) |c| c.matched_records += 1;
        if (inputs.items.len == maximum) return error.LimitExceeded;
        const key_bytes = if (key == .string) key.string.len else 0;
        const capacity = if (inputs.capacity == 0) try joinMultiply(maximum, @sizeOf(JoinInput)) else 0;
        const extra = try joinBytes(try joinBytes(try joinBytes(decoded.header.id.len, entry.value.len), key_bytes), capacity);
        if (extra > @min(limits.max_input_bytes, 65536) -| bytes.*) return error.ResponseTooLarge;
        if (inputs.capacity == 0) try inputs.ensureTotalCapacityPrecise(maximum);
        const id = try allocator.dupe(u8, decoded.header.id);
        errdefer allocator.free(id);
        const encoded = try allocator.dupe(u8, entry.value);
        errdefer allocator.free(encoded);
        const owned_key: Key = if (key == .string) .{ .string = try allocator.dupe(u8, key.string) } else key;
        inputs.appendAssumeCapacity(.{ .id = id, .encoded = encoded, .key = owned_key });
        bytes.* += extra;
    }
}
fn sortJoinInputs(inputs: []JoinInput, budget: ?Budget) !void {
    var index: usize = 1;
    while (index < inputs.len) : (index += 1) {
        var child = index;
        while (child > 0) : (child -= 1) {
            try checkpoint(budget);
            if (std.mem.order(u8, inputs[child].id, inputs[child - 1].id) != .lt) break;
            std.mem.swap(JoinInput, &inputs[child], &inputs[child - 1]);
        }
    }
}
