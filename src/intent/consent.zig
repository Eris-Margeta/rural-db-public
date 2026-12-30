//! Explicit self-consent records. Caller arena owns all decoded/temporary bytes.
//! Current wrappers carry consent; standalone inner records grant no authority.
const std = @import("std");
const records = @import("records.zig");
const compass = @import("compass.zig");
const A = std.mem.Allocator;
const J = std.json.Value;
pub const Kind = enum { personal, shared };
pub const Record = struct { kind: Kind, mandate: records.MandateRecord };
pub const shared_scope = "shared-project";
pub fn isFixture(principal: []const u8) bool {
    return std.mem.eql(u8, principal, "fixture-a") or std.mem.eql(u8, principal, "fixture-b");
}
pub fn rosterAllows(record: Record, principal: []const u8) bool {
    return switch (record.kind) {
        .personal => std.mem.eql(u8, record.mandate.value.owner_id, principal),
        .shared => isFixture(record.mandate.value.owner_id) and std.mem.eql(u8, record.mandate.value.scope_id, shared_scope) and isFixture(principal),
    };
}
pub fn hasConsent(record: Record, principal: []const u8) bool {
    if (!rosterAllows(record, principal) or record.mandate.value.participant_count > @import("mandate.zig").max_participants) return false;
    for (record.mandate.value.participants[0..record.mandate.value.participant_count]) |participant| if (std.mem.eql(u8, participant, principal)) return true;
    return false;
}
pub fn complete(record: Record) bool {
    return switch (record.kind) {
        .personal => hasConsent(record, record.mandate.value.owner_id),
        .shared => hasConsent(record, "fixture-a") and hasConsent(record, "fixture-b"),
    };
}
fn ceiling(action: []const u8) ?u64 {
    if (std.mem.eql(u8, action, "test_credit_transfer")) return 1_000_000_000;
    if (std.mem.eql(u8, action, "local_task_create")) return 64;
    return null;
}
pub fn usable(record: Record, current: *const compass.Compass, now_ms: u64, action: []const u8) bool {
    const maximum = ceiling(action) orelse return false;
    validate(record) catch return false;
    const value = record.mandate.value;
    return std.mem.eql(u8, value.permitted_actions, action) and value.resource_ceiling <= maximum and
        value.permits(current, action, now_ms) and (record.kind != .shared or current.disclosure == .shared_fragment);
}
pub fn eligibleAction(record: Record, current: *const compass.Compass, now_ms: u64, action: []const u8) bool {
    return usable(record, current, now_ms, action) and complete(record);
}
pub fn eligible(record: Record, current: *const compass.Compass, now_ms: u64) bool {
    return eligibleAction(record, current, now_ms, "test_credit_transfer");
}
fn validate(record: Record) !void {
    const value = record.mandate.value;
    const maximum = ceiling(value.permitted_actions) orelse return error.InvalidConsentRecord;
    if (record.mandate.compass_branch != 1 or !rosterAllows(record, value.owner_id) or
        !std.mem.eql(u8, value.permitted_evidence, "compass_summary") or
        value.resource_ceiling == 0 or value.resource_ceiling > maximum) return error.InvalidConsentRecord;
    if (value.participant_count > @import("mandate.zig").max_participants) return error.InvalidConsentRecord;
    for (value.participants[0..value.participant_count]) |participant| if (!rosterAllows(record, participant)) return error.InvalidConsentRecord;
}
fn parse(a: A, bytes: []const u8) !J {
    if (bytes.len > records.max_record_bytes) return error.IntentRecordLimit;
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidConsentRecord;
    return std.json.parseFromSliceLeaky(J, a, bytes, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error", .parse_numbers = false });
}
fn format(value: J) ![]const u8 {
    if (value != .object) return error.InvalidConsentRecord;
    const f = value.object.get("format") orelse return error.InvalidConsentRecord;
    if (f != .string) return error.InvalidConsentRecord;
    return f.string;
}
// Bound recursive serialization before visiting hostile nested wrapper values.
fn bounded(value: J, depth: usize) !void {
    if (depth > 8) return error.InvalidConsentRecord;
    switch (value) {
        .array => |items| for (items.items) |item| try bounded(item, depth + 1),
        .object => |object| for (object.values()) |item| try bounded(item, depth + 1),
        else => {},
    }
}
fn decodeValue(a: A, value: J) !Record {
    const f = try format(value);
    const task = std.mem.eql(u8, f, "3");
    if (!task and !std.mem.eql(u8, f, "2")) return error.UnsupportedConsentFormat;
    if (value.object.count() != 4) return error.InvalidConsentRecord;
    const policy = value.object.get("policy") orelse return error.InvalidConsentRecord;
    const kind = value.object.get("kind") orelse return error.InvalidConsentRecord;
    const inner = value.object.get("mandate") orelse return error.InvalidConsentRecord;
    if (policy != .string or !std.mem.eql(u8, policy.string, if (task) "self-consent/task/1" else "self-consent/1") or kind != .string) return error.InvalidConsentRecord;
    try bounded(inner, 0);
    const result: Record = .{ .kind = std.meta.stringToEnum(Kind, kind.string) orelse return error.InvalidConsentRecord, .mandate = try records.decodeMandate(a, try std.json.Stringify.valueAlloc(a, inner, .{})) };
    try validate(result);
    if (!std.mem.eql(u8, result.mandate.value.permitted_actions, if (task) "local_task_create" else "test_credit_transfer")) return error.InvalidConsentRecord;
    return result;
}
pub fn decode(a: A, bytes: []const u8) !Record {
    return decodeValue(a, try parse(a, bytes));
}
pub fn decodeCatalog(a: A, bytes: []const u8) !records.MandateRecord {
    return (try decode(a, bytes)).mandate;
}

pub fn encode(a: A, record: Record) ![]u8 {
    try validate(record);
    const inner = try records.encodeMandate(a, record.mandate);
    const parsed = try parse(a, inner);
    const task = std.mem.eql(u8, record.mandate.value.permitted_actions, "local_task_create");
    const bytes = try std.json.Stringify.valueAlloc(a, .{ .format = if (task) "3" else "2", .policy = if (task) "self-consent/task/1" else "self-consent/1", .kind = record.kind, .mandate = parsed }, .{});
    if (bytes.len > records.max_record_bytes) {
        a.free(bytes);
        return error.IntentRecordLimit;
    }
    return bytes;
}

test "validate rejects participant_count above mandate maximum" {
    var record: Record = undefined;
    record.kind = .personal;
    record.mandate.compass_branch = 1;
    record.mandate.value.owner_id = "fixture-a";
    record.mandate.value.permitted_actions = "test_credit_transfer";
    record.mandate.value.permitted_evidence = "compass_summary";
    record.mandate.value.resource_ceiling = 1;
    record.mandate.value.participant_count = @import("mandate.zig").max_participants + 1;
    try std.testing.expectError(error.InvalidConsentRecord, validate(record));
}
