//! Pure local proposal decisions; application owns authority gate and atomic batch.
const std = @import("std");
const state = @import("../engine/state.zig");
const records = @import("../intent/proposals.zig");
const ir = @import("../intent/records.zig");
const consent = @import("../intent/consent.zig");
const templates = @import("../intent/templates.zig");
const wire = @import("../product/wire.zig");
const Budget = @import("../query/execute.zig").Budget;
const A = std.mem.Allocator;
const Args = std.json.ObjectMap;
const J = std.json.Value;
const eq = std.mem.eql;
pub fn isCommand(op: []const u8) bool {
    for ([_][]const u8{ "proposal_prepare", "proposal_apply", "proposal_cancel", "proposal_reconcile" }) |v| if (eq(u8, v, op)) return true;
    return false;
}
pub fn isQuery(op: []const u8) bool {
    for ([_][]const u8{ "proposal_list", "proposal_get", "task_list", "plan_compare" }) |v| if (eq(u8, v, op)) return true;
    return false;
}
fn keys(args: Args, names: []const []const u8) !void {
    if (args.count() != names.len) return error.InvalidRequest;
    for (names) |n| if (!args.contains(n)) return error.InvalidRequest;
}
fn string(args: Args, name: []const u8) ![]const u8 {
    const v = args.get(name) orelse return error.InvalidRequest;
    if (v != .string) return error.InvalidRequest;
    return v.string;
}
fn positive(args: Args, name: []const u8) !u64 {
    const n = try wire.parseDecimal(try string(args, name));
    if (n == 0) return error.InvalidRequest;
    return n;
}
fn text(s: []const u8, max: usize) !void {
    if (s.len == 0 or s.len > max or !std.unicode.utf8ValidateSlice(s)) return error.InvalidProposal;
}
fn json(a: A, v: anytype) !J {
    return std.json.parseFromSliceLeaky(J, a, try std.json.Stringify.valueAlloc(a, v, .{}), .{ .allocate = .alloc_always, .parse_numbers = false });
}
fn raw(a: A, bytes: []const u8) !J {
    return std.json.parseFromSliceLeaky(J, a, bytes, .{ .allocate = .alloc_always, .parse_numbers = false });
}
fn proposal(a: A, control: *const state.Snapshot, id: [16]u8) !records.Proposal {
    const key = try records.proposalKey(a, id);
    const p = try records.decodeProposal(a, control.get(key) orelse return error.Forbidden);
    if (!eq(u8, key, try records.proposalKey(a, p.id))) return error.InvalidProposal;
    return p;
}
fn mandate(a: A, control: *const state.Snapshot, id: [16]u8) !consent.Record {
    const key = try ir.mandateKey(a, id);
    const bytes = control.get(key) orelse return error.Forbidden;
    const m = try consent.decode(a, bytes);
    if (!eq(u8, key, try ir.mandateKey(a, m.mandate.id))) return error.InvalidIntentRecord;
    return m;
}
fn compass(a: A, main: *const state.Snapshot, id: [16]u8) !ir.CompassRecord {
    const key = try ir.compassKey(a, id);
    const c = try ir.decodeCompass(a, main.get(key) orelse return error.Forbidden);
    if (!eq(u8, key, try ir.compassKey(a, c.id))) return error.InvalidIntentRecord;
    return c;
}
fn plans(args: Args) ![2]templates.Plan {
    const v = args.get("plans") orelse return error.InvalidRequest;
    if (v != .array or v.array.items.len != 2) return error.InvalidRequest;
    var out: [2]templates.Plan = undefined;
    for (v.array.items, 0..) |p, i| {
        if (p != .object) return error.InvalidRequest;
        try keys(p.object, &.{ "name", "cost", "benefit", "unknown" });
        out[i] = .{ .name = try string(p.object, "name"), .cost = try string(p.object, "cost"), .benefit = try string(p.object, "benefit"), .unknown = try string(p.object, "unknown") };
    }
    return templates.compare(out[0], out[1]);
}
pub fn authorize(a: A, control: *const state.Snapshot, main: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args) !void {
    if (!consent.isFixture(principal)) return error.Forbidden;
    if (eq(u8, op, "proposal_list") or eq(u8, op, "task_list")) {
        try keys(args, &.{});
        return;
    }
    if (eq(u8, op, "plan_compare")) {
        try keys(args, &.{ "compass_id", "expected_compass_revision", "plans" });
        _ = try positive(args, "expected_compass_revision");
        _ = try plans(args);
        const c = try compass(a, main, try wire.parseRequestId(try string(args, "compass_id")));
        if (!eq(u8, c.value.owner_id, principal)) return error.Forbidden;
        return;
    }
    if (eq(u8, op, "proposal_prepare")) {
        try keys(args, &.{ "id", "mandate_id", "expected_mandate_revision", "title", "rationale" });
        const id = try wire.parseRequestId(try string(args, "id"));
        _ = try positive(args, "expected_mandate_revision");
        try text(try string(args, "title"), 160);
        try text(try string(args, "rationale"), 4096);
        const m = try mandate(a, control, try wire.parseRequestId(try string(args, "mandate_id")));
        if (!eq(u8, m.mandate.value.owner_id, principal)) return error.Forbidden;
        if (control.get(try records.proposalKey(a, id)) != null) {
            if (!eq(u8, (try proposal(a, control, id)).owner, principal)) return error.Forbidden;
        }
        return;
    }
    if (eq(u8, op, "proposal_get")) try keys(args, &.{"id"}) else if (isCommand(op)) {
        try keys(args, &.{ "id", "expected_revision" });
        _ = try positive(args, "expected_revision");
    } else return error.UnsupportedOperation;
    const p = try proposal(a, control, try wire.parseRequestId(try string(args, "id")));
    if (!eq(u8, p.owner, principal)) return error.Forbidden;
}
fn eligible(a: A, main: *const state.Snapshot, m: consent.Record, now: u64) !void {
    const c = try compass(a, main, m.mandate.compass_id);
    if (!consent.eligibleAction(m, &c.value, now, "local_task_create")) return error.ProposalUnauthorized;
}
fn mutations(a: A, items: []const state.Mutation) ![]state.Mutation {
    return a.dupe(state.Mutation, items);
}
pub fn plan(a: A, control: *const state.Snapshot, main: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args, now_ms: u64, session_id: [16]u8) ![]state.Mutation {
    try authorize(a, control, main, principal, op, args);
    if (!isCommand(op)) return error.UnsupportedOperation;
    const id = try wire.parseRequestId(try string(args, "id"));
    const key = try records.proposalKey(a, id);
    if (eq(u8, op, "proposal_prepare")) {
        if (control.get(key) != null) return error.RecordExists;
        const m = try mandate(a, control, try wire.parseRequestId(try string(args, "mandate_id")));
        if (m.mandate.value.revision != try positive(args, "expected_mandate_revision")) return error.RevisionConflict;
        try eligible(a, main, m, now_ms);
        var count: usize = 0;
        var used: u64 = 0;
        var it = control.iterator();
        defer it.deinit();
        if (control.count() > @import("control_catalog.zig").maxEntries(control)) return error.LimitExceeded;
        while (it.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key, "control/proposal/")) continue;
            count += 1;
            if (count >= records.max_records) return error.LimitExceeded;
            const p = try records.decodeProposal(a, entry.value);
            if (!eq(u8, entry.key, try records.proposalKey(a, p.id))) return error.InvalidProposal;
            if (p.status != .cancelled and eq(u8, &p.mandate_id, &m.mandate.id)) used += 1;
        }
        if (used >= m.mandate.value.resource_ceiling) return error.LimitExceeded;
        const p: records.Proposal = .{ .id = id, .owner = principal, .mandate_id = m.mandate.id, .mandate_revision = m.mandate.value.revision, .compass_id = m.mandate.compass_id, .compass_revision = m.mandate.value.compass_revision, .session_id = session_id, .title = try string(args, "title"), .rationale = try string(args, "rationale") };
        return mutations(a, &.{.{ .create = .{ .key = key, .value = try records.encodeProposal(a, p) } }});
    }
    var p = try proposal(a, control, id);
    if (p.revision != try positive(args, "expected_revision")) return error.RevisionConflict;
    if (p.status != .pending) return if (eq(u8, op, "proposal_apply")) error.IdempotencyConflict else error.NoChanges;
    p.revision = std.math.add(u64, p.revision, 1) catch return error.RevisionOverflow;
    if (eq(u8, op, "proposal_cancel")) p.status = .cancelled else if (eq(u8, op, "proposal_reconcile")) {
        if (eq(u8, &p.session_id, &session_id)) return error.NoChanges;
        p.session_id = session_id;
    } else {
        if (!eq(u8, &p.session_id, &session_id)) return error.ProposalQuarantined;
        const m = try mandate(a, control, p.mandate_id);
        if (!eq(u8, m.mandate.value.owner_id, principal) or m.mandate.value.revision != p.mandate_revision or !eq(u8, &m.mandate.compass_id, &p.compass_id) or m.mandate.value.compass_revision != p.compass_revision) return error.ProposalUnauthorized;
        try eligible(a, main, m, now_ms);
        p.status = .applied;
        const task: records.Task = .{ .id = p.id, .owner = p.owner, .proposal_id = p.id, .title = p.title, .rationale = p.rationale };
        return mutations(a, &.{ .{ .put = .{ .key = key, .value = try records.encodeProposal(a, p) } }, .{ .create = .{ .key = try records.taskKey(a, id), .value = try records.encodeTask(a, task) } } });
    }
    return mutations(a, &.{.{ .put = .{ .key = key, .value = try records.encodeProposal(a, p) } }});
}
fn checkpoint(budget: ?Budget) !void {
    if (budget) |b| try b.checkpoint(b.context);
}
fn wrapper(a: A, p: records.Proposal, session: [16]u8) !J {
    return json(a, .{ .record = try raw(a, try records.encodeProposal(a, p)), .quarantined = p.status == .pending and !eq(u8, &p.session_id, &session) });
}
pub fn query(a: A, control: *const state.Snapshot, main: *const state.Snapshot, principal: []const u8, op: []const u8, args: Args, session_id: [16]u8, budget: ?Budget) !J {
    try checkpoint(budget);
    try authorize(a, control, main, principal, op, args);
    if (eq(u8, op, "proposal_get")) {
        const result = try wrapper(a, try proposal(a, control, try wire.parseRequestId(try string(args, "id"))), session_id);
        try checkpoint(budget);
        return result;
    }
    if (eq(u8, op, "plan_compare")) {
        const c = try compass(a, main, try wire.parseRequestId(try string(args, "compass_id")));
        if (c.value.revision != try positive(args, "expected_compass_revision")) return error.RevisionConflict;
        const summary = templates.summarize(&c.value);
        const result = try json(a, .{
            .compass_id = std.fmt.bytesToHex(c.id, .lower)[0..],
            .compass_revision = try std.fmt.allocPrint(a, "{d}", .{c.value.revision}),
            .summary = .{
                .active_priorities = try std.fmt.allocPrint(a, "{d}", .{summary.active_priorities}),
                .signals = try std.fmt.allocPrint(a, "{d}", .{summary.signals}),
                .unknown_signals = try std.fmt.allocPrint(a, "{d}", .{summary.unknown_signals}),
                .observations = try std.fmt.allocPrint(a, "{d}", .{summary.observations}),
                .inferences = try std.fmt.allocPrint(a, "{d}", .{summary.inferences}),
            },
            .plans = try plans(args),
        });
        try checkpoint(budget);
        return result;
    }
    if (!eq(u8, op, "proposal_list") and !eq(u8, op, "task_list")) return error.UnsupportedOperation;
    if (control.count() > @import("control_catalog.zig").maxEntries(control)) return error.LimitExceeded;
    const tasks = eq(u8, op, "task_list");
    const prefix = if (tasks) "control/task/" else "control/proposal/";
    var rows = std.array_list.Managed(J).init(a);
    var count: usize = 0;
    var it = control.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        try checkpoint(budget);
        if (!std.mem.startsWith(u8, entry.key, prefix)) continue;
        count += 1;
        if (count > records.max_records) return error.LimitExceeded;
        if (tasks) {
            const t = try records.decodeTask(a, entry.value);
            if (!eq(u8, entry.key, try records.taskKey(a, t.id))) return error.InvalidProposal;
            if (eq(u8, t.owner, principal)) try rows.append(try raw(a, try records.encodeTask(a, t)));
        } else {
            const p = try records.decodeProposal(a, entry.value);
            if (!eq(u8, entry.key, try records.proposalKey(a, p.id))) return error.InvalidProposal;
            if (eq(u8, p.owner, principal)) try rows.append(try wrapper(a, p, session_id));
        }
    }
    try checkpoint(budget);
    return .{ .array = rows };
}
