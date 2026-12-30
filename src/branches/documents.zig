//! Pure replacement-only merge decisions over caller-retained roots.
//! Allocated results belong to the caller arena; no commits or authorization.
const std = @import("std");
const state = @import("../engine/state.zig");
const doc = @import("../model/document.zig");
const catalog = @import("../model/catalog.zig");
const schema = @import("../model/schema.zig");
const commands = @import("../commands/documents.zig");
const relations = @import("../graph/relations.zig");
const framing = @import("../mcp/framing.zig");
const execute = @import("../query/execute.zig");
const contracts = @import("../product/contracts.zig");
const A = std.mem.Allocator;
const V = std.json.Value;
pub const Change = struct { id: []const u8, kind: enum { update, conflict }, base_body: V, source_body: V, target_body: V };
pub const Resolution = struct { id: []const u8, choice: enum { base, source, target } };
const Record = struct { decoded: doc.Decoded, body: []const u8, metadata: []const u8 };
pub const Plan = struct { collection: []const u8, source_branch_id: u64, target_branch_id: u64, base_head: u64, source_head: u64, target_head: u64, plan_hash: [32]u8, changes: []Change, targets: []Record, definition: schema.Definition };
fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn check(b: ?execute.Budget) !void {
    if (b) |budget| try budget.checkpoint(budget.context);
}
pub fn baseHead(infos: []const state.BranchInfo, source: u64, target: u64) !u64 {
    if (source == target or !contracts.isDataBranch(source) or !contracts.isDataBranch(target) or infos.len > 1024) return error.UnsupportedMerge;
    var cursor = source;
    for (0..infos.len) |_| {
        if (!contracts.isDataBranch(cursor)) return error.UnsupportedMerge;
        const info = blk: {
            for (infos) |entry| if (entry.id == cursor) break :blk entry;
            return error.UnsupportedMerge;
        };
        const parent = info.parent_id orelse return error.UnsupportedMerge;
        if (parent == target) return info.base_head;
        cursor = parent;
    }
    return error.UnsupportedMerge;
}
fn canonicalValue(a: A, v: V, budget: ?execute.Budget) !V {
    try check(budget);
    return switch (v) {
        .object => |object| blk: {
            const keys = try a.dupe([]const u8, object.keys());
            defer a.free(keys);
            std.mem.sort([]const u8, keys, {}, struct {
                fn less(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.order(u8, x, y) == .lt;
                }
            }.less);
            var result: std.json.ObjectMap = .{};
            for (keys) |key| try result.put(a, key, try canonicalValue(a, object.get(key).?, budget));
            break :blk .{ .object = result };
        },
        .array => |array| blk: {
            var result: std.array_list.Managed(V) = .init(a);
            for (array.items) |item| try result.append(try canonicalValue(a, item, budget));
            break :blk .{ .array = result };
        },
        else => v,
    };
}
fn canonical(a: A, v: V, budget: ?execute.Budget) ![]const u8 {
    return std.json.Stringify.valueAlloc(a, try canonicalValue(a, v, budget), .{});
}
fn preflight(a: A, bytes: []const u8) !void {
    framing.preflight(a, bytes, .{ .max_message_bytes = 64 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 }) catch |err| switch (err) {
        error.ParseBudgetExceeded => return error.OutOfMemory,
        error.MessageTooLong, error.TooDeep, error.TooManyFields, error.TooManyValues, error.ValueTooLong => return error.MergeLimit,
        else => return err,
    };
}
fn edge(key: []const u8) bool {
    return std.mem.startsWith(u8, key, relations.namespace) or std.mem.startsWith(u8, key, relations.forward_namespace) or std.mem.startsWith(u8, key, relations.reverse_namespace);
}
fn collect(a: A, snapshot: *const state.Snapshot, collection: []const u8, other1: *const state.Snapshot, other2: *const state.Snapshot, budget: ?execute.Budget) ![]Record {
    if (snapshot.count() > 10000) return error.MergeLimit;
    const example = try doc.key(a, collection, "_");
    const prefix = example[0 .. example.len - 1];
    var records: std.array_list.Managed(Record) = .init(a);
    var bytes: usize = 0;
    var it = snapshot.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        try check(budget);
        if (entry.value.len > 8 * 1024 * 1024 - bytes) return error.MergeLimit;
        bytes += entry.value.len;
        if (edge(entry.key)) {
            if (!same(entry.value, other1.get(entry.key) orelse return error.UnsupportedMerge) or !same(entry.value, other2.get(entry.key) orelse return error.UnsupportedMerge)) return error.UnsupportedMerge;
        }
        if (!std.mem.startsWith(u8, entry.key, prefix)) continue;
        if (records.items.len == 128) return error.MergeLimit;
        try preflight(a, entry.value);
        const decoded = try doc.decode(a, entry.value);
        if (!same(collection, decoded.header.collection) or !same(entry.key, try doc.key(a, collection, decoded.header.id))) return error.DocumentIdentityMismatch;
        var metadata = decoded.value;
        metadata.object = try decoded.value.object.clone(a);
        _ = metadata.object.swapRemove("body");
        _ = metadata.object.swapRemove("revision");
        try records.append(.{ .decoded = decoded, .body = try canonical(a, decoded.body, budget), .metadata = try canonical(a, metadata, budget) });
    }
    std.mem.sort(Record, records.items, {}, struct {
        fn less(_: void, x: Record, y: Record) bool {
            return std.mem.order(u8, x.decoded.header.id, y.decoded.header.id) == .lt;
        }
    }.less);
    return records.toOwnedSlice();
}
fn hashBytes(hash: anytype, bytes: []const u8) void {
    var length: [8]u8 = undefined;
    std.mem.writeInt(u64, &length, bytes.len, .big);
    hash.update(&length);
    hash.update(bytes);
}
fn hashInt(hash: anytype, n: u64) void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, n, .big);
    hash.update(&bytes);
}
pub fn compare(a: A, store: [16]u8, collection: []const u8, base: *const state.Snapshot, source: *const state.Snapshot, target: *const state.Snapshot, budget: ?execute.Budget) !Plan {
    try check(budget);
    try doc.validateAddress(collection, "_");
    if (base.branch_id != target.branch_id or source.branch_id == target.branch_id or !contracts.isDataBranch(source.branch_id) or !contracts.isDataBranch(target.branch_id)) return error.UnsupportedMerge;
    const b = try collect(a, base, collection, source, target, budget);
    const s = try collect(a, source, collection, base, target, budget);
    const t = try collect(a, target, collection, base, source, budget);
    const schema_key = try catalog.key(a, collection);
    const schema_bytes = base.get(schema_key) orelse return error.UnsupportedMerge;
    const source_schema = source.get(schema_key) orelse return error.UnsupportedMerge;
    const target_schema = target.get(schema_key) orelse return error.UnsupportedMerge;
    try preflight(a, schema_bytes);
    try preflight(a, source_schema);
    try preflight(a, target_schema);
    const definition = try catalog.decode(a, schema_bytes);
    const schema_canon = try canonical(a, try doc.parseBody(a, schema_bytes), budget);
    if (!same(schema_canon, try canonical(a, try doc.parseBody(a, source_schema), budget)) or !same(schema_canon, try canonical(a, try doc.parseBody(a, target_schema), budget))) return error.UnsupportedMerge;
    if (b.len != s.len or b.len != t.len) return error.UnsupportedMerge;
    var changes: std.array_list.Managed(Change) = .init(a);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("rural/document-merge/1");
    hashBytes(&hash, &store);
    hashBytes(&hash, collection);
    hashInt(&hash, source.branch_id);
    hashInt(&hash, target.branch_id);
    hashInt(&hash, base.head);
    hashInt(&hash, source.head);
    hashInt(&hash, target.head);
    hashBytes(&hash, schema_canon);
    for (b, s, t) |br, sr, tr| {
        try check(budget);
        if (!same(br.decoded.header.id, sr.decoded.header.id) or !same(br.decoded.header.id, tr.decoded.header.id) or !same(br.metadata, sr.metadata) or !same(br.metadata, tr.metadata)) return error.UnsupportedMerge;
        if (!same(br.decoded.header.schema_id, definition.id) or br.decoded.header.schema_version == 0 or br.decoded.header.schema_version > definition.version) return error.UnsupportedMerge;
        hashBytes(&hash, br.decoded.header.id);
        hashBytes(&hash, br.metadata);
        hashBytes(&hash, br.body);
        hashBytes(&hash, sr.body);
        hashBytes(&hash, tr.body);
        if (br.decoded.header.deleted) {
            if (!same(br.body, sr.body) or !same(br.body, tr.body)) return error.UnsupportedMerge;
            continue;
        }
        for (definition.fields) |field| if (field.unique) {
            const bv = br.decoded.body.object.get(field.name);
            const sv = sr.decoded.body.object.get(field.name);
            const tv = tr.decoded.body.object.get(field.name);
            if ((bv == null) != (sv == null) or (bv == null) != (tv == null)) return error.UnsupportedMerge;
            if (bv) |v| {
                const text = try canonical(a, v, budget);
                if (!same(text, try canonical(a, sv.?, budget)) or !same(text, try canonical(a, tv.?, budget))) return error.UnsupportedMerge;
            }
        };
        if (same(sr.body, br.body) or same(sr.body, tr.body)) continue;
        try changes.append(.{ .id = br.decoded.header.id, .kind = if (same(tr.body, br.body)) .update else .conflict, .base_body = br.decoded.body, .source_body = sr.decoded.body, .target_body = tr.decoded.body });
    }
    try check(budget);
    return .{ .collection = collection, .source_branch_id = source.branch_id, .target_branch_id = target.branch_id, .base_head = base.head, .source_head = source.head, .target_head = target.head, .plan_hash = hash.finalResult(), .changes = try changes.toOwnedSlice(), .targets = t, .definition = definition };
}
pub fn resolve(a: A, plan: *const Plan, request_id: state.RequestId, resolutions: []const Resolution) ![]commands.BatchItem {
    return resolveChecked(a, plan, request_id, resolutions, null);
}
pub fn resolveChecked(a: A, plan: *const Plan, request_id: state.RequestId, resolutions: []const Resolution, budget: ?execute.Budget) ![]commands.BatchItem {
    try check(budget);
    if (resolutions.len > 128) return error.InvalidResolution;
    for (resolutions, 0..) |resolution, i| {
        for (resolutions[0..i]) |prior| if (same(prior.id, resolution.id)) return error.InvalidResolution;
        var found = false;
        for (plan.changes) |change| if (same(change.id, resolution.id) and change.kind == .conflict) {
            found = true;
            break;
        };
        if (!found) return error.InvalidResolution;
    }
    var items: std.array_list.Managed(commands.BatchItem) = .init(a);
    for (plan.changes) |change| {
        try check(budget);
        const body = if (change.kind == .update) change.source_body else blk: {
            for (resolutions) |resolution| if (same(resolution.id, change.id)) break :blk switch (resolution.choice) {
                .base => change.base_body,
                .source => change.source_body,
                .target => change.target_body,
            };
            return error.UnresolvedConflict;
        };
        const encoded = try canonical(a, body, budget);
        const target = blk: {
            for (plan.targets) |record| if (same(record.decoded.header.id, change.id)) break :blk record;
            return error.InvalidResolution;
        };
        if (same(encoded, target.body)) continue;
        try items.append(.{ .mode = .replace, .write = .{ .request_id = request_id, .branch_id = plan.target_branch_id, .expected_head = plan.target_head, .expected_revision = target.decoded.header.revision, .collection = plan.collection, .id = change.id, .schema = plan.definition, .owner_id = target.decoded.header.owner_id, .scope_id = target.decoded.header.scope_id, .body_json = encoded } });
    }
    if (items.items.len == 0) return error.NoChanges;
    return items.toOwnedSlice();
}
