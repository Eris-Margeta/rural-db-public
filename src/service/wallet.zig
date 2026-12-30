//! Pure wallet planning. Caller owns arena, canonical snapshots and publication gate.
const std = @import("std");
const state = @import("../engine/state.zig");
const records = @import("../economy/records.zig");
const intent_records = @import("../intent/records.zig");
const consent = @import("../intent/consent.zig");
const wire = @import("../product/wire.zig");
const Budget = @import("../query/execute.zig").Budget;
const A = std.mem.Allocator;
const Args = std.json.ObjectMap;
const J = std.json.Value;
const eq = std.mem.eql;
pub fn isCommand(op: []const u8) bool {
    for ([_][]const u8{ "wallet_reserve", "wallet_capture", "wallet_release", "wallet_unknown", "wallet_reconcile" }) |v| if (eq(u8, op, v)) return true;
    return false;
}
pub fn isQuery(op: []const u8) bool {
    return eq(u8, op, "wallet_get");
}
fn string(args: Args, name: []const u8) ![]const u8 {
    const v = args.get(name) orelse return error.InvalidRequest;
    if (v != .string) return error.InvalidRequest;
    return v.string;
}
fn keys(args: Args, names: []const []const u8) !void {
    if (args.count() != names.len) return error.InvalidRequest;
    for (names) |name| if (!args.contains(name)) return error.InvalidRequest;
}
fn positive(args: Args, name: []const u8) !u64 {
    const n = try wire.parseDecimal(try string(args, name));
    if (n == 0) return error.InvalidRequest;
    return n;
}
fn amount(args: Args) !i64 {
    const n = try positive(args, "amount");
    if (n > 1_000_000_000) return error.InvalidAmount;
    return @intCast(n);
}
fn load(a: A, control: *const state.Snapshot) !records.Record {
    return records.decode(a, control.get(records.key) orelse return error.InvalidWalletRecord);
}
fn mandate(a: A, control: *const state.Snapshot, id: [16]u8) !consent.Record {
    const key = try intent_records.mandateKey(a, id);
    const bytes = control.get(key) orelse return error.Forbidden;
    const r = try consent.decode(a, bytes);
    if (!eq(u8, key, try intent_records.mandateKey(a, r.mandate.id))) return error.InvalidIntentRecord;
    return r;
}
pub fn authorize(a: A, control: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args) !void {
    if (!consent.isFixture(principal)) return error.Forbidden;
    if (isQuery(op)) {
        try keys(args, &.{});
        return;
    }
    if (eq(u8, op, "wallet_reserve")) try keys(args, &.{ "id", "mandate_id", "expected_mandate_revision", "expected_revision", "amount" }) else if (eq(u8, op, "wallet_capture") or eq(u8, op, "wallet_release")) try keys(args, &.{ "id", "expected_revision", "amount" }) else if (eq(u8, op, "wallet_unknown")) try keys(args, &.{ "id", "expected_revision" }) else if (eq(u8, op, "wallet_reconcile")) try keys(args, &.{ "id", "expected_revision", "resolution" }) else return error.UnsupportedOperation;
    const id = try string(args, "id");
    _ = try wire.parseRequestId(id);
    _ = try positive(args, "expected_revision");
    if (args.contains("amount")) _ = try amount(args);
    if (eq(u8, op, "wallet_reconcile") and !eq(u8, try string(args, "resolution"), "no_additional_effect")) return error.InvalidRequest;
    if (eq(u8, op, "wallet_reserve")) {
        _ = try positive(args, "expected_mandate_revision");
        const mid = try wire.parseRequestId(try string(args, "mandate_id"));
        const m = try mandate(a, control, mid);
        if (!eq(u8, m.mandate.value.owner_id, principal)) return error.Forbidden;
        var r = try load(a, control);
        if (r.intents.find(id)) |i| if (!eq(u8, i.payer_id, principal)) return error.Forbidden;
    } else {
        var r = try load(a, control);
        const i = r.intents.find(id) orelse return error.Forbidden;
        if (!eq(u8, i.payer_id, principal)) return error.Forbidden;
    }
}
fn eligible(a: A, main: *const state.Snapshot, m: consent.Record, now: u64) !void {
    const key = try intent_records.compassKey(a, m.mandate.compass_id);
    const c = try intent_records.decodeCompass(a, main.get(key) orelse return error.MandateUnavailable);
    if (!eq(u8, key, try intent_records.compassKey(a, c.id))) return error.InvalidIntentRecord;
    if (!consent.eligible(m, &c.value, now)) return error.MandateUnavailable;
}
pub fn plan(a: A, control: *const state.Snapshot, main: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args, now_ms: u64, session_id: [16]u8, request_id: [16]u8) !state.Mutation {
    try authorize(a, control, principal, op, args);
    if (!isCommand(op)) return error.UnsupportedOperation;
    var r = try load(a, control);
    if (try positive(args, "expected_revision") != r.revision) return error.RevisionConflict;
    const next = std.math.add(u64, r.revision, 1) catch return error.RevisionOverflow;
    const id = try string(args, "id");
    const operation_id = try a.dupe(u8, &std.fmt.bytesToHex(request_id, .lower));
    if (eq(u8, op, "wallet_reserve")) {
        if (r.intents.find(id) != null) return error.IdempotencyConflict;
        const m = try mandate(a, control, try wire.parseRequestId(try string(args, "mandate_id")));
        if (m.mandate.value.revision != try positive(args, "expected_mandate_revision")) return error.RevisionConflict;
        try eligible(a, main, m, now_ms);
        const n = try amount(args);
        var total: u64 = @intCast(n);
        for (r.bindings[0..r.binding_count]) |b| if (eq(u8, &b.mandate_id, &m.mandate.id)) {
            const i = r.intents.find(b.intent_id) orelse return error.InvalidWalletRecord;
            total = std.math.add(u64, total, @intCast(i.reserved - i.released)) catch return error.LimitExceeded;
        };
        if (total > m.mandate.value.resource_ceiling) return error.LimitExceeded;
        if (r.binding_count == r.bindings.len) return error.IntentLimit;
        _ = try r.intents.reserve(&r.book, 2, id, principal, "fixture-issuer", n);
        r.bindings[r.binding_count] = .{ .intent_id = id, .principal = principal, .mandate_id = m.mandate.id, .mandate_revision = m.mandate.value.revision, .compass_id = m.mandate.compass_id, .compass_revision = m.mandate.value.compass_revision, .session_id = session_id };
        r.binding_count += 1;
    } else {
        const i = r.intents.find(id) orelse return error.Forbidden;
        const b = records.binding(&r, id) orelse return error.InvalidWalletRecord;
        const remaining = i.reserved - i.captured - i.released;
        const quarantine = remaining > 0 and !eq(u8, &b.session_id, &session_id);
        if (eq(u8, op, "wallet_reconcile")) {
            if (remaining <= 0 or (i.status != .pending and i.status != .unknown) or (!quarantine and i.status != .unknown)) return error.NoChanges;
            i.status = .pending;
            b.session_id = session_id;
        } else {
            if (quarantine) return error.WalletQuarantined;
            if (i.status != .pending) return error.IntentUnavailable;
            if (eq(u8, op, "wallet_capture")) {
                const m = try mandate(a, control, b.mandate_id);
                if (m.mandate.value.revision != b.mandate_revision or !eq(u8, &m.mandate.compass_id, &b.compass_id) or m.mandate.value.compass_revision != b.compass_revision or !eq(u8, m.mandate.value.owner_id, principal)) return error.MandateUnavailable;
                try eligible(a, main, m, now_ms);
                _ = try r.intents.capture(&r.book, 2, operation_id, id, try amount(args));
            } else if (eq(u8, op, "wallet_release")) {
                _ = try r.intents.release(&r.book, 2, operation_id, id, try amount(args));
            } else try r.intents.markUnknown(id);
        }
    }
    r.revision = next;
    return .{ .put = .{ .key = records.key, .value = try records.encode(a, r) } };
}
fn checkpoint(budget: ?Budget) !void {
    if (budget) |b| try b.checkpoint(b.context);
}
fn decimal(a: A, n: anytype) ![]u8 {
    return std.fmt.allocPrint(a, "{d}", .{n});
}
fn json(a: A, v: anytype) !J {
    return std.json.parseFromSliceLeaky(J, a, try std.json.Stringify.valueAlloc(a, v, .{}), .{ .allocate = .alloc_always, .parse_numbers = false });
}
pub fn query(a: A, control: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args, session_id: [16]u8, budget: ?Budget) !J {
    try checkpoint(budget);
    try authorize(a, control, principal, op, args);
    if (!isQuery(op)) return error.UnsupportedOperation;
    var r = try load(a, control);
    const account = r.book.find(principal) orelse return error.InvalidWalletRecord;
    var rows = std.array_list.Managed(J).init(a);
    for (r.intents.intents[0..r.intents.intent_count]) |i| {
        try checkpoint(budget);
        if (!eq(u8, i.payer_id, principal)) continue;
        const b = records.binding(&r, i.id) orelse return error.InvalidWalletRecord;
        try rows.append(try json(a, .{ .id = i.id, .reserved = try decimal(a, i.reserved), .captured = try decimal(a, i.captured), .released = try decimal(a, i.released), .status = @tagName(i.status), .mandate_id = std.fmt.bytesToHex(b.mandate_id, .lower)[0..], .mandate_revision = try decimal(a, b.mandate_revision), .compass_id = std.fmt.bytesToHex(b.compass_id, .lower)[0..], .compass_revision = try decimal(a, b.compass_revision), .quarantined = i.reserved - i.captured - i.released > 0 and !eq(u8, &b.session_id, &session_id) }));
    }
    const result = try json(a, .{ .asset = "TEST_CREDIT", .scale = "2", .revision = try decimal(a, r.revision), .account = .{ .id = account.id, .balance = try decimal(a, account.balance), .held = try decimal(a, account.held), .available = try decimal(a, account.available()) }, .intents = J{ .array = rows } });
    try checkpoint(budget);
    return result;
}
