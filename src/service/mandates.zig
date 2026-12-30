//! Pure mandate admission and planning; caller owns arena, gate and publication.
const std = @import("std");
const state = @import("../engine/state.zig");
const records = @import("../intent/records.zig");
const consent = @import("../intent/consent.zig");
const compass = @import("../intent/compass.zig");
const wire = @import("../product/wire.zig");
const Budget = @import("../query/execute.zig").Budget;
const A = std.mem.Allocator;
const Args = std.json.ObjectMap;
const J = std.json.Value;
const eq = std.mem.eql;
/// Most mandate records one control store may hold; create refuses past it
/// with LimitExceeded and list refuses a store that somehow holds more.
pub const max_mandates: usize = 64;
/// Longest lifetime a new mandate may request, measured from creation.
pub const max_lifetime_ms: u64 = 30 * 24 * 60 * 60 * 1000;
pub fn isCommand(op: []const u8) bool {
    for ([_][]const u8{ "mandate_create", "mandate_consent", "mandate_revoke", "mandate_retire" }) |name| if (eq(u8, op, name)) return true;
    return false;
}
pub fn isQuery(op: []const u8) bool {
    return eq(u8, op, "mandate_get") or eq(u8, op, "mandate_list");
}
fn keys(args: Args, names: []const []const u8) !void {
    if (args.count() != names.len) return error.InvalidRequest;
    for (names) |name| if (!args.contains(name)) return error.InvalidRequest;
}
fn string(args: Args, name: []const u8) ![]const u8 {
    const v = args.get(name) orelse return error.InvalidRequest;
    if (v != .string) return error.InvalidRequest;
    return v.string;
}
fn sharedView(args: Args) !bool {
    const v = try string(args, "view");
    if (eq(u8, v, "personal")) return false;
    if (eq(u8, v, "shared")) return true;
    return error.InvalidRequest;
}
fn json(a: A, v: anytype) !J {
    return std.json.parseFromSliceLeaky(J, a, try std.json.Stringify.valueAlloc(a, v, .{}), .{ .allocate = .alloc_always, .parse_numbers = false });
}
fn proposed(a: A, args: Args) !consent.Record {
    return consent.decode(a, try std.json.Stringify.valueAlloc(a, args.get("record") orelse return error.InvalidRequest, .{}));
}
fn decode(a: A, key: []const u8, bytes: []const u8) !consent.Record {
    const r = try consent.decode(a, bytes);
    if (!eq(u8, key, try records.mandateKey(a, r.mandate.id))) return error.InvalidIntentRecord;
    return r;
}
fn load(a: A, control: *const state.Snapshot, id: [16]u8) !consent.Record {
    const key = try records.mandateKey(a, id);
    const bytes = control.get(key) orelse return error.Forbidden;
    return decode(a, key, bytes);
}
fn current(a: A, main: *const state.Snapshot, r: consent.Record) !compass.Compass {
    const key = try records.compassKey(a, r.mandate.compass_id);
    const c = try records.decodeCompass(a, main.get(key) orelse return error.MandateUnavailable);
    if (!eq(u8, key, try records.compassKey(a, c.id))) return error.InvalidIntentRecord;
    return c.value;
}
fn visible(a: A, main: *const state.Snapshot, r: consent.Record, principal: []const u8, shared: bool) !bool {
    if (!shared) return eq(u8, r.mandate.value.owner_id, principal);
    if (r.kind != .shared or !consent.rosterAllows(r, principal)) return false;
    const c = current(a, main, r) catch |err| switch (err) {
        error.MandateUnavailable => return false,
        else => return err,
    };
    return c.disclosure == .shared_fragment and eq(u8, c.owner_id, r.mandate.value.owner_id) and eq(u8, c.context, r.mandate.value.scope_id);
}
pub fn authorize(a: A, control: *const state.Snapshot, main: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args) !void {
    if (!consent.isFixture(principal) and !eq(u8, principal, "owner")) return error.Forbidden;
    if (eq(u8, op, "mandate_create")) {
        try keys(args, &.{"record"});
        const r = try proposed(a, args);
        if (!eq(u8, r.mandate.value.owner_id, principal)) return error.Forbidden;
        const key = try records.mandateKey(a, r.mandate.id);
        if (control.get(key) != null) if (!eq(u8, (try load(a, control, r.mandate.id)).mandate.value.owner_id, principal)) return error.Forbidden;
        return;
    }
    if (eq(u8, op, "mandate_list")) {
        try keys(args, &.{"view"});
        if (try sharedView(args) and !consent.isFixture(principal)) return error.Forbidden;
        return;
    }
    if (eq(u8, op, "mandate_get")) try keys(args, &.{ "id", "view" }) else if (isCommand(op)) try keys(args, &.{ "id", "expected_revision" }) else return error.UnsupportedOperation;
    if (isCommand(op)) _ = try wire.parseDecimal(try string(args, "expected_revision"));
    const shared = if (isQuery(op)) try sharedView(args) else false;
    const r = try load(a, control, try wire.parseRequestId(try string(args, "id")));
    if (isQuery(op)) {
        if (!try visible(a, main, r, principal, shared)) return error.Forbidden;
    } else if (eq(u8, op, "mandate_retire")) {
        if (!eq(u8, r.mandate.value.owner_id, principal)) return error.Forbidden;
    } else if (!consent.rosterAllows(r, principal)) return error.Forbidden;
}
fn usable(a: A, main: *const state.Snapshot, r: consent.Record, now: u64) !void {
    const c = try current(a, main, r);
    if (!consent.usable(r, &c, now, r.mandate.value.permitted_actions)) return error.MandateUnavailable;
}
pub fn plan(a: A, control: *const state.Snapshot, main: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args, now_ms: u64) !state.Mutation {
    try authorize(a, control, main, principal, op, args);
    if (!isCommand(op)) return error.UnsupportedOperation;
    if (eq(u8, op, "mandate_create")) {
        const r = try proposed(a, args);
        const m = r.mandate.value;
        if (eq(u8, m.permitted_actions, "local_task_create") and !(try @import("control_catalog.zig").load(a, control, null)).proposals_enabled) return error.Forbidden;
        const key = try records.mandateKey(a, r.mandate.id);
        if (control.get(key) != null) return error.RecordExists;
        if (control.count() >= @import("control_catalog.zig").maxEntries(control)) return error.LimitExceeded;
        var count: usize = 0;
        var it = control.iterator();
        defer it.deinit();
        while (it.next()) |entry| if (std.mem.startsWith(u8, entry.key, "control/mandate/")) {
            count += 1;
        };
        if (count >= max_mandates) return error.LimitExceeded;
        if (m.revision != 1 or m.status != .active or m.adoption != .exact_revision or m.participant_count != 1 or !eq(u8, m.participants[0], principal)) return error.InvalidIntentRecord;
        if (m.expires_at_ms <= now_ms or m.expires_at_ms - now_ms > max_lifetime_ms) return error.MandateUnavailable;
        try usable(a, main, r, now_ms);
        return .{ .create = .{ .key = key, .value = try consent.encode(a, r) } };
    }
    var r = try load(a, control, try wire.parseRequestId(try string(args, "id")));
    if (try wire.parseDecimal(try string(args, "expected_revision")) != r.mandate.value.revision) return error.RevisionConflict;
    if (eq(u8, op, "mandate_consent")) {
        try usable(a, main, r, now_ms);
        if (consent.hasConsent(r, principal)) return error.NoChanges;
        try r.mandate.value.addParticipant(principal);
    } else if (eq(u8, op, "mandate_revoke")) {
        if (!consent.hasConsent(r, principal)) return error.NoChanges;
        try r.mandate.value.exit(principal);
    } else {
        if (r.mandate.value.status == .retired) return error.NoChanges;
        try r.mandate.value.retire();
    }
    return .{ .put = .{ .key = try records.mandateKey(a, r.mandate.id), .value = try consent.encode(a, r) } };
}
fn checkpoint(budget: ?Budget) !void {
    if (budget) |b| try b.checkpoint(b.context);
}
fn eligible(a: A, main: *const state.Snapshot, r: consent.Record, now: u64) !bool {
    const c = current(a, main, r) catch |err| switch (err) {
        error.MandateUnavailable => return false,
        else => return err,
    };
    return consent.eligibleAction(r, &c, now, r.mandate.value.permitted_actions);
}
pub fn query(a: A, control: *const state.Snapshot, main: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args, now_ms: u64, budget: ?Budget) !J {
    try checkpoint(budget);
    try authorize(a, control, main, principal, op, args);
    if (eq(u8, op, "mandate_get")) {
        const r = try load(a, control, try wire.parseRequestId(try string(args, "id")));
        const raw = try std.json.parseFromSliceLeaky(J, a, try consent.encode(a, r), .{ .allocate = .alloc_always, .parse_numbers = false });
        const result = try json(a, .{ .record = raw, .complete = consent.complete(r), .eligible = try eligible(a, main, r, now_ms) });
        try checkpoint(budget);
        return result;
    }
    if (!eq(u8, op, "mandate_list")) return error.UnsupportedOperation;
    if (control.count() > @import("control_catalog.zig").maxEntries(control)) return error.LimitExceeded;
    var list = std.array_list.Managed(J).init(a);
    var count: usize = 0;
    var it = control.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        try checkpoint(budget);
        if (!std.mem.startsWith(u8, entry.key, "control/mandate/")) continue;
        count += 1;
        if (count > max_mandates) return error.LimitExceeded;
        const r = try decode(a, entry.key, entry.value);
        if (!try visible(a, main, r, principal, try sharedView(args))) continue;
        try list.append(try json(a, .{ .id = std.fmt.bytesToHex(r.mandate.id, .lower)[0..], .owner = r.mandate.value.owner_id, .kind = @tagName(r.kind), .revision = try std.fmt.allocPrint(a, "{d}", .{r.mandate.value.revision}), .status = @tagName(r.mandate.value.status), .complete = consent.complete(r), .eligible = try eligible(a, main, r, now_ms) }));
    }
    try checkpoint(budget);
    return .{ .array = list };
}
