//! Bounded, immutable three-way record decisions. The caller
//! must supply retained snapshots and commit one validated engine batch.
const std = @import("std");

pub const Record = struct { id: []const u8, value: []const u8 };
pub const Snapshot = struct { branch_id: u64, head: u64, records: []const Record };
pub const Limits = struct { max_records: usize = 128, max_id_bytes: usize = 160, max_value_bytes: usize = 64 * 1024 };
pub const Choice = enum { base, source, target, delete };
pub const Resolution = struct { id: []const u8, choice: Choice };
pub const Conflict = struct { id: []u8, field: []const u8 = "$record" };
pub const Change = union(enum) { create: []u8, update: []u8, delete: []u8, conflict: Conflict };

pub const Error = std.mem.Allocator.Error || error{ InvalidSnapshot, DuplicateRecord, LimitExceeded, StaleHead, InvalidResolution, UnresolvedConflict };

pub const Diff = struct {
    allocator: std.mem.Allocator,
    base: Snapshot,
    source: Snapshot,
    target: Snapshot,
    changes: []Change,
    pub fn deinit(self: *Diff) void {
        for (self.changes) |change| switch (change) {
            .create, .update, .delete => |id| self.allocator.free(id),
            .conflict => |conflict| self.allocator.free(conflict.id),
        };
        self.allocator.free(self.changes);
        self.* = undefined;
    }
};

pub const Result = struct {
    allocator: std.mem.Allocator,
    records: []Record,
    pub fn deinit(self: *Result) void {
        for (self.records) |record| {
            self.allocator.free(record.id);
            self.allocator.free(record.value);
        }
        self.allocator.free(self.records);
        self.* = undefined;
    }
};

/// Inputs are sorted by bytewise ID and identify immutable heads. This makes
/// comparison deterministic and prevents a caller from merging moving roots.
pub fn diff(allocator: std.mem.Allocator, limits: Limits, base: Snapshot, source: Snapshot, target: Snapshot) Error!Diff {
    try validate(limits, base);
    try validate(limits, source);
    try validate(limits, target);
    if (base.branch_id == 0 or source.branch_id == 0 or target.branch_id == 0 or source.branch_id == target.branch_id) return error.InvalidSnapshot;
    var changes = std.ArrayList(Change).empty;
    errdefer {
        for (changes.items) |change| switch (change) {
            .create, .update, .delete => |id| allocator.free(id),
            .conflict => |conflict| allocator.free(conflict.id),
        };
        changes.deinit(allocator);
    }
    var bi: usize = 0;
    var si: usize = 0;
    var ti: usize = 0;
    while (bi < base.records.len or si < source.records.len or ti < target.records.len) {
        const id = minimumId(base.records, bi, source.records, si, target.records, ti);
        const b = take(base.records, &bi, id);
        const s = take(source.records, &si, id);
        const t = take(target.records, &ti, id);
        if (equal(s, b) or equal(s, t)) continue;
        const kind: Change = if (equal(t, b)) if (s == null) .{ .delete = try allocator.dupe(u8, id) } else if (b == null) .{ .create = try allocator.dupe(u8, id) } else .{ .update = try allocator.dupe(u8, id) } else .{ .conflict = .{ .id = try allocator.dupe(u8, id) } };
        errdefer switch (kind) {
            .create, .update, .delete => |id_value| allocator.free(id_value),
            .conflict => |conflict| allocator.free(conflict.id),
        };
        try changes.append(allocator, kind);
    }
    return .{ .allocator = allocator, .base = base, .source = source, .target = target, .changes = try changes.toOwnedSlice(allocator) };
}

/// Resolves every source-vs-target conflict explicitly. The caller must check
/// live heads against `Diff` before committing these records atomically.
pub fn resolve(allocator: std.mem.Allocator, limits: Limits, plan: *const Diff, live_source_head: u64, live_target_head: u64, resolutions: []const Resolution) Error!Result {
    if (live_source_head != plan.source.head or live_target_head != plan.target.head) return error.StaleHead;
    if (resolutions.len > limits.max_records) return error.LimitExceeded;
    for (resolutions, 0..) |resolution, index| {
        for (resolutions[0..index]) |previous| {
            if (std.mem.eql(u8, previous.id, resolution.id)) return error.InvalidResolution;
        }
        var conflict = false;
        for (plan.changes) |change| {
            if (change == .conflict and std.mem.eql(u8, change.conflict.id, resolution.id)) {
                conflict = true;
                break;
            }
        }
        if (!conflict) return error.InvalidResolution;
    }
    var output = std.ArrayList(Record).empty;
    errdefer {
        for (output.items) |record| {
            allocator.free(record.id);
            allocator.free(record.value);
        }
        output.deinit(allocator);
    }
    var bi: usize = 0;
    var si: usize = 0;
    var ti: usize = 0;
    while (bi < plan.base.records.len or si < plan.source.records.len or ti < plan.target.records.len) {
        const id = minimumId(plan.base.records, bi, plan.source.records, si, plan.target.records, ti);
        const b = take(plan.base.records, &bi, id);
        const s = take(plan.source.records, &si, id);
        const t = take(plan.target.records, &ti, id);
        const picked: ?Record = if (equal(s, b)) t else if (equal(t, b) or equal(s, t)) s else blk: {
            const resolution = findResolution(resolutions, id) orelse return error.UnresolvedConflict;
            break :blk switch (resolution.choice) {
                .base => b,
                .source => s,
                .target => t,
                .delete => null,
            };
        };
        if (picked) |record| {
            if (output.items.len >= limits.max_records) return error.LimitExceeded;
            const owned_id = try allocator.dupe(u8, record.id);
            errdefer allocator.free(owned_id);
            const owned_value = try allocator.dupe(u8, record.value);
            errdefer allocator.free(owned_value);
            try output.append(allocator, .{ .id = owned_id, .value = owned_value });
        }
    }
    return .{ .allocator = allocator, .records = try output.toOwnedSlice(allocator) };
}

fn validate(limits: Limits, snapshot: Snapshot) Error!void {
    if (snapshot.records.len > limits.max_records) return error.LimitExceeded;
    for (snapshot.records, 0..) |record, index| {
        if (record.id.len == 0 or record.id.len > limits.max_id_bytes or record.value.len > limits.max_value_bytes) return error.LimitExceeded;
        if (index != 0 and std.mem.order(u8, snapshot.records[index - 1].id, record.id) != .lt) return error.DuplicateRecord;
    }
}
fn minimumId(a: []const Record, ai: usize, b: []const Record, bi: usize, c: []const Record, ci: usize) []const u8 {
    var best: ?[]const u8 = null;
    const candidates = .{ if (ai < a.len) a[ai].id else null, if (bi < b.len) b[bi].id else null, if (ci < c.len) c[ci].id else null };
    inline for (candidates) |candidate| {
        if (candidate) |id| {
            if (best == null or std.mem.order(u8, id, best.?) == .lt) best = id;
        }
    }
    return best.?;
}
fn take(records: []const Record, index: *usize, id: []const u8) ?Record {
    if (index.* < records.len and std.mem.eql(u8, records[index.*].id, id)) {
        const value = records[index.*];
        index.* += 1;
        return value;
    }
    return null;
}
fn equal(left: ?Record, right: ?Record) bool {
    if (left == null or right == null) return left == null and right == null;
    return std.mem.eql(u8, left.?.value, right.?.value);
}
fn findResolution(resolutions: []const Resolution, id: []const u8) ?Resolution {
    var found: ?Resolution = null;
    for (resolutions) |resolution| {
        if (!std.mem.eql(u8, resolution.id, id)) continue;
        if (found != null) return null;
        found = resolution;
    }
    return found;
}

test "validate rejects empty id and accepts the minimum one-byte id" {
    const limits = Limits{ .max_id_bytes = 4 };
    const empty = [_]Record{.{ .id = "", .value = "v" }};
    try std.testing.expectError(error.LimitExceeded, validate(limits, .{ .branch_id = 1, .head = 1, .records = &empty }));
    const min = [_]Record{.{ .id = "a", .value = "v" }};
    try validate(limits, .{ .branch_id = 1, .head = 1, .records = &min });
}

test "validate accepts id at max length and rejects id over max" {
    const limits = Limits{ .max_id_bytes = 4 };
    const at_max = [_]Record{.{ .id = "abcd", .value = "v" }};
    try validate(limits, .{ .branch_id = 1, .head = 1, .records = &at_max });
    const over_max = [_]Record{.{ .id = "abcde", .value = "v" }};
    try std.testing.expectError(error.LimitExceeded, validate(limits, .{ .branch_id = 1, .head = 1, .records = &over_max }));
}

test "validate accepts value at max length and rejects value over max" {
    const limits = Limits{ .max_value_bytes = 4 };
    const at_max = [_]Record{.{ .id = "a", .value = "abcd" }};
    try validate(limits, .{ .branch_id = 1, .head = 1, .records = &at_max });
    const over_max = [_]Record{.{ .id = "a", .value = "abcde" }};
    try std.testing.expectError(error.LimitExceeded, validate(limits, .{ .branch_id = 1, .head = 1, .records = &over_max }));
}
