//! Format1 durable records. Caller arena owns decoded strings and temporary data;
//! codecs do not authorize actors, mutate kernels, or validate catalog keys.
const std = @import("std");
const compass = @import("compass.zig");
const mandate = @import("mandate.zig");
const wire = @import("../product/wire.zig");
const A = std.mem.Allocator;
const J = std.json.Value;
pub const max_record_bytes = 64 * 1024;
pub const CompassRecord = struct { id: [16]u8, value: compass.Compass };
pub const MandateRecord = struct { id: [16]u8, compass_id: [16]u8, compass_branch: u64 = 1, value: mandate.Mandate };
const Priority = struct { name: []const u8, definition: []const u8, desired_outcome: []const u8, preferred_tradeoff: []const u8, hard_boundary: []const u8, value: J, retired: bool };
const Signal = struct { source: []const u8, observed_at_ms: []const u8, unit: ?[]const u8, coverage: []const u8, confidence_per_mille: []const u8, kind: compass.SignalKind, value: J };
const CompassWire = struct { format: []const u8, id: []const u8, owner_id: []const u8, context: []const u8, revision: []const u8, disclosure: compass.Disclosure, state: compass.State, priorities: []const Priority, signals: []const Signal };
const MandateWire = struct { format: []const u8, id: []const u8, compass_id: []const u8, compass_branch: []const u8, owner_id: []const u8, scope_id: []const u8, compass_revision: []const u8, adoption: mandate.Adoption, permitted_evidence: []const u8, permitted_actions: []const u8, resource_ceiling: []const u8, expires_at_ms: []const u8, revision: []const u8, status: mandate.Status, participants: []const []const u8 };

pub fn compassKey(a: A, id: [16]u8) ![]u8 {
    return std.fmt.allocPrint(a, "compass/{s}", .{std.fmt.bytesToHex(id, .lower)});
}
pub fn mandateKey(a: A, id: [16]u8) ![]u8 {
    return std.fmt.allocPrint(a, "control/mandate/{s}", .{std.fmt.bytesToHex(id, .lower)});
}
fn decimal(a: A, n: anytype) ![]const u8 {
    return std.fmt.allocPrint(a, "{d}", .{n});
}
fn idText(a: A, id: [16]u8) ![]const u8 {
    return a.dupe(u8, &std.fmt.bytesToHex(id, .lower));
}
fn text(value: []const u8, maximum: usize, nonempty: bool) !void {
    if (value.len > maximum or (nonempty and value.len == 0) or !std.unicode.utf8ValidateSlice(value)) return error.InvalidIntentRecord;
}
fn positive(value: []const u8) !u64 {
    const n = try wire.parseDecimal(value);
    if (n == 0) return error.InvalidIntentRecord;
    return n;
}
fn parse(comptime T: type, a: A, bytes: []const u8) !T {
    if (bytes.len > max_record_bytes) return error.IntentRecordLimit;
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidIntentRecord;
    return std.json.parseFromSliceLeaky(T, a, bytes, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error", .parse_numbers = false, .max_value_len = max_record_bytes });
}
fn encode(a: A, value: anytype) ![]u8 {
    const bytes = try std.json.Stringify.valueAlloc(a, value, .{});
    if (bytes.len > max_record_bytes) {
        a.free(bytes);
        return error.IntentRecordLimit;
    }
    return bytes;
}
fn valueFrom(value: J) !compass.Value {
    if (value != .object) return error.InvalidIntentRecord;
    const object = value.object;
    const tag = object.get("kind") orelse return error.InvalidIntentRecord;
    if (tag != .string) return error.InvalidIntentRecord;
    if (std.mem.eql(u8, tag.string, "unmeasured")) {
        if (object.count() != 1) return error.InvalidIntentRecord;
        return .unmeasured;
    }
    if (std.mem.eql(u8, tag.string, "qualitative")) {
        if (object.count() != 2) return error.InvalidIntentRecord;
        const v = object.get("text") orelse return error.InvalidIntentRecord;
        if (v != .string) return error.InvalidIntentRecord;
        try text(v.string, 4096, false);
        return .{ .qualitative = v.string };
    }
    if (!std.mem.eql(u8, tag.string, "quantitative") or object.count() != 3) return error.InvalidIntentRecord;
    const amount = object.get("amount") orelse return error.InvalidIntentRecord;
    const unit = object.get("unit") orelse return error.InvalidIntentRecord;
    if (amount != .string or unit != .string or std.mem.eql(u8, amount.string, "-0")) return error.InvalidIntentRecord;
    try text(unit.string, 160, true);
    return .{ .quantitative = .{ .amount = try wire.parseSignedInteger(amount.string), .unit = unit.string } };
}
fn valueTo(a: A, value: compass.Value) !J {
    var object: std.json.ObjectMap = .{};
    try object.put(a, "kind", .{ .string = @tagName(value) });
    switch (value) {
        .unmeasured => {},
        .qualitative => |v| try object.put(a, "text", .{ .string = v }),
        .quantitative => |v| {
            try object.put(a, "amount", .{ .string = try decimal(a, v.amount) });
            try object.put(a, "unit", .{ .string = v.unit });
        },
    }
    const result: J = .{ .object = object };
    _ = try valueFrom(result);
    return result;
}
pub fn decodePriority(a: A, bytes: []const u8) !compass.Priority {
    return priorityFrom(try parse(Priority, a, bytes));
}
fn priorityFrom(p: Priority) !compass.Priority {
    try text(p.name, 160, true);
    try text(p.definition, 4096, true);
    try text(p.desired_outcome, 4096, false);
    try text(p.preferred_tradeoff, 4096, false);
    try text(p.hard_boundary, 4096, true);
    return .{ .name = p.name, .definition = p.definition, .desired_outcome = p.desired_outcome, .preferred_tradeoff = p.preferred_tradeoff, .hard_boundary = p.hard_boundary, .value = try valueFrom(p.value), .retired = p.retired };
}
fn compassFrom(v: CompassWire) !CompassRecord {
    if (!std.mem.eql(u8, v.format, "1")) return error.UnsupportedIntentFormat;
    try text(v.owner_id, 160, true);
    try text(v.context, 160, true);
    if (v.priorities.len > compass.max_priorities or v.signals.len > compass.max_signals) return error.IntentRecordLimit;
    var result: CompassRecord = .{ .id = try wire.parseRequestId(v.id), .value = .{ .owner_id = v.owner_id, .context = v.context, .revision = try positive(v.revision), .disclosure = v.disclosure, .state = v.state } };
    for (v.priorities, 0..) |p, i| {
        for (v.priorities[0..i]) |prior| if (std.mem.eql(u8, prior.name, p.name)) return error.InvalidIntentRecord;
        result.value.priorities[i] = try priorityFrom(p);
    }
    result.value.priority_count = v.priorities.len;
    for (v.signals, 0..) |s, i| {
        try text(s.source, 160, true);
        try text(s.coverage, 4096, true);
        if (s.unit) |unit| try text(unit, 160, true);
        const confidence = try wire.parseDecimal(s.confidence_per_mille);
        if (confidence > 1000) return error.InvalidIntentRecord;
        result.value.signals[i] = .{ .source = s.source, .observed_at_ms = try wire.parseDecimal(s.observed_at_ms), .unit = s.unit, .coverage = s.coverage, .confidence_per_mille = @intCast(confidence), .kind = s.kind, .value = try valueFrom(s.value) };
    }
    result.value.signal_count = v.signals.len;
    return result;
}
pub fn decodeCompass(a: A, bytes: []const u8) !CompassRecord {
    return compassFrom(try parse(CompassWire, a, bytes));
}
pub fn encodeCompass(a: A, record: CompassRecord) ![]u8 {
    const c = record.value;
    if (c.priority_count > compass.max_priorities or c.signal_count > compass.max_signals) return error.IntentRecordLimit;
    const priorities = try a.alloc(Priority, c.priority_count);
    for (c.priorities[0..c.priority_count], priorities) |p, *out| out.* = .{ .name = p.name, .definition = p.definition, .desired_outcome = p.desired_outcome, .preferred_tradeoff = p.preferred_tradeoff, .hard_boundary = p.hard_boundary, .value = try valueTo(a, p.value), .retired = p.retired };
    const signals = try a.alloc(Signal, c.signal_count);
    for (c.signals[0..c.signal_count], signals) |s, *out| out.* = .{ .source = s.source, .observed_at_ms = try decimal(a, s.observed_at_ms), .unit = s.unit, .coverage = s.coverage, .confidence_per_mille = try decimal(a, s.confidence_per_mille), .kind = s.kind, .value = try valueTo(a, s.value) };
    const result: CompassWire = .{ .format = "1", .id = try idText(a, record.id), .owner_id = c.owner_id, .context = c.context, .revision = try decimal(a, c.revision), .disclosure = c.disclosure, .state = c.state, .priorities = priorities, .signals = signals };
    _ = try compassFrom(result);
    return encode(a, result);
}
fn mandateFrom(v: MandateWire) !MandateRecord {
    if (!std.mem.eql(u8, v.format, "1")) return error.UnsupportedIntentFormat;
    if (try wire.parseDecimal(v.compass_branch) != 1) return error.InvalidIntentRecord;
    try text(v.owner_id, 160, true);
    try text(v.scope_id, 160, true);
    try text(v.permitted_evidence, 4096, false);
    try text(v.permitted_actions, 160, false);
    if (v.participants.len > mandate.max_participants) return error.IntentRecordLimit;
    var result: MandateRecord = .{ .id = try wire.parseRequestId(v.id), .compass_id = try wire.parseRequestId(v.compass_id), .value = .{ .owner_id = v.owner_id, .scope_id = v.scope_id, .compass_revision = try positive(v.compass_revision), .adoption = v.adoption, .permitted_evidence = v.permitted_evidence, .permitted_actions = v.permitted_actions, .resource_ceiling = try wire.parseDecimal(v.resource_ceiling), .expires_at_ms = try positive(v.expires_at_ms), .revision = try positive(v.revision), .status = v.status } };
    for (v.participants, 0..) |participant, i| {
        try text(participant, 160, true);
        for (v.participants[0..i]) |prior| if (std.mem.eql(u8, participant, prior)) return error.InvalidIntentRecord;
        result.value.participants[i] = participant;
    }
    result.value.participant_count = v.participants.len;
    return result;
}
pub fn decodeMandate(a: A, bytes: []const u8) !MandateRecord {
    return mandateFrom(try parse(MandateWire, a, bytes));
}
pub fn encodeMandate(a: A, record: MandateRecord) ![]u8 {
    const m = record.value;
    if (m.participant_count > mandate.max_participants) return error.IntentRecordLimit;
    const result: MandateWire = .{ .format = "1", .id = try idText(a, record.id), .compass_id = try idText(a, record.compass_id), .compass_branch = try decimal(a, record.compass_branch), .owner_id = m.owner_id, .scope_id = m.scope_id, .compass_revision = try decimal(a, m.compass_revision), .adoption = m.adoption, .permitted_evidence = m.permitted_evidence, .permitted_actions = m.permitted_actions, .resource_ceiling = try decimal(a, m.resource_ceiling), .expires_at_ms = try decimal(a, m.expires_at_ms), .revision = try decimal(a, m.revision), .status = m.status, .participants = m.participants[0..m.participant_count] };
    _ = try mandateFrom(result);
    return encode(a, result);
}
