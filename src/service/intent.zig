//! Pure Compass admission/planning. Caller owns arena, gate, authenticated actor,
//! activation, branch/head validation and durable receipt lookup/publication.
const std = @import("std");
const state = @import("../engine/state.zig");
const records = @import("../intent/records.zig");
const compass = @import("../intent/compass.zig");
const wire = @import("../product/wire.zig");
const control = @import("control_catalog.zig");
const Budget = @import("../query/execute.zig").Budget;
const A = std.mem.Allocator;
const J = std.json.Value;
const Args = std.json.ObjectMap;
pub const max_records = 64;
const eq = std.mem.eql;
pub fn isCommand(op: []const u8) bool {
    for ([_][]const u8{ "compass_create", "priority_replace", "priority_retire", "compass_set_state", "compass_set_disclosure" }) |name| if (eq(u8, op, name)) return true;
    return false;
}
pub fn isQuery(op: []const u8) bool {
    return eq(u8, op, "compass_get") or eq(u8, op, "compass_list");
}
const fixture = control.isFixture;
fn keys(args: Args, names: []const []const u8) !void {
    if (args.count() != names.len) return error.InvalidRequest;
    for (names) |name| if (!args.contains(name)) return error.InvalidRequest;
}
fn string(args: Args, name: []const u8) ![]const u8 {
    const v = args.get(name) orelse return error.InvalidRequest;
    if (v != .string) return error.InvalidRequest;
    return v.string;
}
fn json(a: A, v: anytype) !J {
    return std.json.parseFromSliceLeaky(J, a, try std.json.Stringify.valueAlloc(a, v, .{}), .{ .allocate = .alloc_always, .parse_numbers = false });
}
fn recordArg(a: A, args: Args) !records.CompassRecord {
    return records.decodeCompass(a, try std.json.Stringify.valueAlloc(a, args.get("record") orelse return error.InvalidRequest, .{}));
}
fn load(a: A, snapshot: *const state.Snapshot, id: [16]u8) !records.CompassRecord {
    const key = try records.compassKey(a, id);
    return decode(a, key, snapshot.get(key) orelse return error.NotFound);
}
fn decode(a: A, key: []const u8, bytes: []const u8) !records.CompassRecord {
    const record = try records.decodeCompass(a, bytes);
    if (!eq(u8, key, try records.compassKey(a, record.id))) return error.InvalidIntentRecord;
    return record;
}
fn view(args: Args) !bool {
    const v = try string(args, "view");
    if (eq(u8, v, "personal")) return false;
    if (eq(u8, v, "shared")) return true;
    return error.InvalidRequest;
}
fn visible(c: compass.Compass, principal: []const u8, shared: bool) bool {
    return if (shared) fixture(principal) and fixture(c.owner_id) and eq(u8, c.context, control.shared_scope) and c.disclosure == .shared_fragment else eq(u8, c.owner_id, principal);
}
fn disclosure(c: compass.Compass, principal: []const u8) !void {
    if (c.disclosure == .shared_fragment and (!fixture(principal) or !eq(u8, c.context, control.shared_scope))) return error.Forbidden;
}
pub fn authorize(a: A, snapshot: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args) !void {
    if (!fixture(principal) and !eq(u8, principal, "owner")) return error.Forbidden;
    if (eq(u8, op, "compass_create")) {
        try keys(args, &.{"record"});
        const proposed = try recordArg(a, args);
        if (!eq(u8, proposed.value.owner_id, principal)) return error.Forbidden;
        try disclosure(proposed.value, principal);
        const key = try records.compassKey(a, proposed.id);
        if (snapshot.get(key)) |bytes| if (!eq(u8, (try decode(a, key, bytes)).value.owner_id, principal)) return error.Forbidden;
        return;
    }
    if (eq(u8, op, "compass_list")) {
        try keys(args, &.{"view"});
        if (try view(args) and !fixture(principal)) return error.Forbidden;
        return;
    }
    if (eq(u8, op, "compass_get")) try keys(args, &.{ "id", "view" }) else if (eq(u8, op, "priority_replace")) try keys(args, &.{ "id", "name", "expected_revision", "priority" }) else if (eq(u8, op, "priority_retire")) try keys(args, &.{ "id", "name", "expected_revision" }) else if (eq(u8, op, "compass_set_state")) try keys(args, &.{ "id", "state", "expected_revision" }) else if (eq(u8, op, "compass_set_disclosure")) try keys(args, &.{ "id", "disclosure", "expected_revision" }) else return error.UnsupportedOperation;
    const shared = if (isQuery(op)) try view(args) else false;
    const current = load(a, snapshot, try wire.parseRequestId(try string(args, "id"))) catch |err| switch (err) {
        error.NotFound => return error.Forbidden,
        else => return err,
    };
    if (isQuery(op)) {
        if (!visible(current.value, principal, shared)) return error.Forbidden;
    } else if (!eq(u8, current.value.owner_id, principal)) return error.Forbidden;
}
fn checkpoint(budget: ?Budget) !void {
    if (budget) |b| try b.checkpoint(b.context);
}
fn scan(a: A, snapshot: *const state.Snapshot, budget: ?Budget) ![]records.CompassRecord {
    var result: std.ArrayList(records.CompassRecord) = .empty;
    var it = snapshot.iterator();
    defer it.deinit();
    var visits: usize = 0;
    while (true) {
        try checkpoint(budget);
        const entry = it.next() orelse break;
        if (visits == 100_000) return error.LimitExceeded;
        visits += 1;
        if (!std.mem.startsWith(u8, entry.key, "compass/")) continue;
        if (result.items.len == max_records) return error.LimitExceeded;
        try result.append(a, try decode(a, entry.key, entry.value));
    }
    return result.items;
}
pub fn plan(a: A, snapshot: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args) !state.Mutation {
    try authorize(a, snapshot, principal, op, args);
    if (!isCommand(op)) return error.UnsupportedOperation;
    if (eq(u8, op, "compass_create")) {
        const r = try recordArg(a, args);
        if (r.value.revision != 1) return error.RevisionConflict;
        const key = try records.compassKey(a, r.id);
        if (snapshot.get(key) != null) return error.RecordExists;
        if ((try scan(a, snapshot, null)).len >= max_records) return error.LimitExceeded;
        return .{ .create = .{ .key = key, .value = try records.encodeCompass(a, r) } };
    }
    var r = try load(a, snapshot, try wire.parseRequestId(try string(args, "id")));
    const prior = r.value.revision;
    if (try wire.parseDecimal(try string(args, "expected_revision")) != prior) return error.RevisionConflict;
    if (eq(u8, op, "compass_set_state")) {
        try r.value.setState(std.meta.stringToEnum(compass.State, try string(args, "state")) orelse return error.InvalidRequest);
    } else if (eq(u8, op, "compass_set_disclosure")) {
        const next = std.meta.stringToEnum(compass.Disclosure, try string(args, "disclosure")) orelse return error.InvalidRequest;
        if (r.value.disclosure == next) return error.NoChanges;
        if (r.value.state == .retired) return error.CompassRetired;
        r.value.disclosure = next;
        try disclosure(r.value, principal);
        r.value.revision = std.math.add(u64, prior, 1) catch return error.RevisionOverflow;
    } else {
        const name = try string(args, "name");
        var index: ?usize = null;
        for (r.value.priorities[0..r.value.priority_count], 0..) |p, i| if (eq(u8, p.name, name)) {
            index = i;
            break;
        };
        const i = index orelse return error.UnknownPriority;
        if (eq(u8, op, "priority_retire")) try r.value.retirePriority(i) else {
            const p = try records.decodePriority(a, try std.json.Stringify.valueAlloc(a, args.get("priority").?, .{}));
            try r.value.replacePriority(i, p);
        }
    }
    if (r.value.revision == prior) return error.NoChanges;
    return .{ .put = .{ .key = try records.compassKey(a, r.id), .value = try records.encodeCompass(a, r) } };
}
pub fn query(a: A, snapshot: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args, budget: ?Budget) !J {
    try checkpoint(budget);
    try authorize(a, snapshot, principal, op, args);
    if (eq(u8, op, "compass_get")) {
        const r = try load(a, snapshot, try wire.parseRequestId(try string(args, "id")));
        const result = try std.json.parseFromSliceLeaky(J, a, try records.encodeCompass(a, r), .{ .allocate = .alloc_always, .parse_numbers = false });
        try checkpoint(budget);
        return result;
    }
    if (!eq(u8, op, "compass_list")) return error.UnsupportedOperation;
    var list = std.array_list.Managed(J).init(a);
    const shared = try view(args);
    for (try scan(a, snapshot, budget)) |r| {
        try checkpoint(budget);
        if (!visible(r.value, principal, shared)) continue;
        try list.append(try json(a, .{ .id = std.fmt.bytesToHex(r.id, .lower)[0..], .owner = r.value.owner_id, .context = r.value.context, .revision = try std.fmt.allocPrint(a, "{d}", .{r.value.revision}), .state = @tagName(r.value.state), .disclosure = @tagName(r.value.disclosure) }));
    }
    return .{ .array = list };
}
