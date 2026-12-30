//! Owned control-branch mandate views and principal-bound pending6 preparation.
const std = @import("std");
const mandate = @import("../intent/mandate.zig");
const consent = @import("../intent/consent.zig");
const session = @import("session.zig");
const client = @import("client.zig");
const view = @import("view.zig");
const mutation = @import("mutation.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const framing = @import("../mcp/framing.zig");
const A = std.mem.Allocator;
const J = std.json.Value;
pub const Query = struct { shared: bool = false, id: ?[16]u8 = null };
pub const Summary = struct { id: [16]u8, owner: []const u8, kind: consent.Kind, revision: u64, status: mandate.Status, complete: bool, eligible: bool };
pub const Detail = struct { record: consent.Record, complete: bool, eligible: bool };
pub const Snapshot = struct {
    // Pure decode has no admission discovery; only an authenticated async load fills this.
    receipt_epoch: ?u64 = null,
    arena: std.heap.ArenaAllocator,
    stamp: contracts.ViewStamp,
    principal: session.Principal,
    query: Query,
    entries: []Summary,
    record: ?Detail,
    pub fn deinit(self: *Snapshot) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
fn principalName(p: session.Principal) []const u8 {
    return switch (p) {
        .owner => "owner",
        .fixture_a => "fixture-a",
        .fixture_b => "fixture-b",
    };
}
fn fixture(name: []const u8) bool {
    return std.mem.eql(u8, name, "fixture-a") or std.mem.eql(u8, name, "fixture-b");
}
fn object(v: J) !std.json.ObjectMap {
    return if (v == .object) v.object else error.InvalidMandate;
}
fn only(o: std.json.ObjectMap, names: []const []const u8) !void {
    if (o.count() != names.len) return error.InvalidMandate;
    for (names) |name| if (!o.contains(name)) return error.InvalidMandate;
}
fn string(o: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const v = o.get(name) orelse return error.InvalidMandate;
    return if (v == .string) v.string else error.InvalidMandate;
}
fn positive(o: std.json.ObjectMap, name: []const u8) !u64 {
    const n = try wire.parseDecimal(try string(o, name));
    if (n == 0) return error.InvalidMandate;
    return n;
}
fn identifier(value: []const u8) !void {
    if (value.len == 0 or value.len > 160 or !std.unicode.utf8ValidateSlice(value)) return error.InvalidMandate;
}
fn boolean(o: std.json.ObjectMap, name: []const u8) !bool {
    const v = o.get(name) orelse return error.InvalidMandate;
    return if (v == .bool) v.bool else error.InvalidMandate;
}
fn visible(owner: []const u8, kind: consent.Kind, p: session.Principal, q: Query) !void {
    if (q.shared) {
        if (p == .owner or !fixture(owner) or kind != .shared) return error.MandateScopeMismatch;
    } else if (!std.mem.eql(u8, owner, principalName(p))) return error.MandateScopeMismatch;
}
// Public Value inputs must be bounded before recursive serialization.
fn bounded(v: J, depth: usize) !void {
    if (depth > 16) return error.InvalidMandate;
    switch (v) {
        .array => |array| {
            if (array.items.len > 4096) return error.InvalidMandate;
            for (array.items) |item| try bounded(item, depth + 1);
        },
        .object => |o| {
            if (o.count() > 4096) return error.InvalidMandate;
            for (o.values()) |item| try bounded(item, depth + 1);
        },
        .string, .number_string => |text| if (text.len > 64 * 1024) return error.InvalidMandate,
        else => {},
    }
}
fn serialized(a: A, v: J) ![]u8 {
    try bounded(v, 0);
    var buffer: [1024 * 1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    std.json.Stringify.value(v, .{}, &writer) catch return error.ResponseTooLarge;
    return a.dupe(u8, writer.buffered());
}
pub fn load(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8, principal: session.Principal, query: Query) !Snapshot {
    if (query.shared and principal == .owner) return error.MandateScopeMismatch;
    const selected = try session.Session.loadPrincipal(a, io, directory, principal);
    if (expected_store) |store| if (!std.mem.eql(u8, &store, &selected.descriptor.store_id)) return error.StoreIdentityMismatch;
    const receipt_epoch = try selected.currentReceiptEpoch(a, io);
    var id: [16]u8 = undefined;
    try io.randomSecure(&id);
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = std.fmt.bytesToHex(id, .lower)[0..], .branch_id = "2", .operation = if (query.id != null) "mandate_get" else "mandate_list", .arguments = .{ .view = if (query.shared) "shared" else "personal", .id = if (query.id) |requested| std.fmt.bytesToHex(requested, .lower)[0..] else null } }, .{ .emit_null_optional_fields = false });
    defer a.free(raw);
    var response = try selected.sendBounded(a, io, .query, raw, 10_000, 1024 * 1024);
    defer response.deinit();
    var snapshot = try decode(a, &response, selected.descriptor.store_id, principal, query);
    snapshot.receipt_epoch = receipt_epoch;
    return snapshot;
}
pub fn decode(a: A, response: *const client.Response, store: [16]u8, principal: session.Principal, query: Query) !Snapshot {
    const stamp = try view.decodeStamp(response, store, 2);
    if (stamp.schema_version != 1 or stamp.metric_version != 0 or stamp.snapshot > stamp.coverage_position or stamp.authority_epoch != stamp.snapshot) return error.InvalidMandate;
    const root = try object(response.parsed.value);
    try only(root, &.{ "protocol", "request_id", "ok", "result", "delivery_authority_epoch", "view" });
    if (query.shared and principal == .owner) return error.MandateScopeMismatch;
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const aa = arena.allocator();
    const value = root.get("result").?;
    var result: Snapshot = .{ .arena = undefined, .stamp = stamp, .principal = principal, .query = query, .entries = &.{}, .record = null };
    if (query.id) |id| {
        const detail = try object(value);
        try only(detail, &.{ "record", "complete", "eligible" });
        const r = try consent.decode(aa, try serialized(aa, detail.get("record").?));
        if (!std.mem.eql(u8, &r.mandate.id, &id)) return error.MandateIdentityMismatch;
        try visible(r.mandate.value.owner_id, r.kind, principal, query);
        const complete = try boolean(detail, "complete");
        const eligible = try boolean(detail, "eligible");
        if (complete != consent.complete(r) or (eligible and !complete)) return error.InvalidMandate;
        result.record = .{ .record = r, .complete = complete, .eligible = eligible };
    } else {
        if (value != .array or value.array.items.len > 64) return error.InvalidMandate;
        result.entries = try aa.alloc(Summary, value.array.items.len);
        for (value.array.items, result.entries, 0..) |row, *entry, index| {
            const o = try object(row);
            try only(o, &.{ "id", "owner", "kind", "revision", "status", "complete", "eligible" });
            const owner = try string(o, "owner");
            try identifier(owner);
            entry.* = .{ .id = try wire.parseRequestId(try string(o, "id")), .owner = try aa.dupe(u8, owner), .kind = std.meta.stringToEnum(consent.Kind, try string(o, "kind")) orelse return error.InvalidMandate, .revision = try positive(o, "revision"), .status = std.meta.stringToEnum(mandate.Status, try string(o, "status")) orelse return error.InvalidMandate, .complete = try boolean(o, "complete"), .eligible = try boolean(o, "eligible") };
            if (entry.eligible and !entry.complete) return error.InvalidMandate;
            for (result.entries[0..index]) |prior| if (std.mem.eql(u8, &prior.id, &entry.id)) return error.InvalidMandate;
            try visible(entry.owner, entry.kind, principal, query);
        }
    }
    result.arena = arena;
    return result;
}
fn validateArgs(a: A, operation: []const u8, value: J, principal: session.Principal) !void {
    const args = try object(value);
    if (std.mem.eql(u8, operation, "mandate_create")) {
        try only(args, &.{"record"});
        const r = try consent.decode(a, try serialized(a, args.get("record").?));
        const m = r.mandate.value;
        if (!std.mem.eql(u8, m.owner_id, principalName(principal)) or m.revision != 1 or m.status != .active or m.adoption != .exact_revision or m.participant_count != 1 or !std.mem.eql(u8, m.participants[0], principalName(principal))) return error.InvalidMandate;
        return;
    }
    if (!std.mem.eql(u8, operation, "mandate_consent") and !std.mem.eql(u8, operation, "mandate_revoke") and !std.mem.eql(u8, operation, "mandate_retire")) return error.UnsupportedOperation;
    try only(args, &.{ "id", "expected_revision" });
    _ = try wire.parseRequestId(try string(args, "id"));
    _ = try positive(args, "expected_revision");
}
pub fn prepare(a: A, stamp: contracts.ViewStamp, request_id: mutation.ReceiptIdentity, principal: session.Principal, operation: []const u8, args: J) !mutation.Command {
    if (stamp.branch_id != 2) return error.InvalidBranch;
    try bounded(args, 0);
    if (request_id.receipt_epoch == 0) return error.InvalidReceiptEpoch;
    var epoch_buffer: [20]u8 = undefined;
    var head_buffer: [20]u8 = undefined;
    var buffer: [1024 * 1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    std.json.Stringify.value(.{ .protocol = client.protocol, .store_id = std.fmt.bytesToHex(stamp.store_id, .lower)[0..], .receipt_epoch = try std.fmt.bufPrint(&epoch_buffer, "{d}", .{request_id.receipt_epoch}), .request_id = std.fmt.bytesToHex(request_id.request_id, .lower)[0..], .branch_id = "2", .expected_head = try std.fmt.bufPrint(&head_buffer, "{d}", .{stamp.snapshot}), .operation = operation, .arguments = args }, .{}, &writer) catch return error.ResponseTooLarge;
    return fromBody(a, stamp.store_id, writer.buffered(), principal);
}
pub fn fromBody(a: A, store: [16]u8, raw: []const u8, principal: session.Principal) !mutation.Command {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    framing.preflight(aa, raw, .{ .max_message_bytes = 1024 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 }) catch |err| switch (err) {
        error.ParseBudgetExceeded => return error.OutOfMemory,
        else => return err,
    };
    const root = try object(try std.json.parseFromSliceLeaky(J, aa, raw, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error", .parse_numbers = false }));
    try only(root, &.{ "protocol", "store_id", "receipt_epoch", "request_id", "branch_id", "expected_head", "operation", "arguments" });
    try wire.protocolMatches(try string(root, "protocol"));
    if (!std.mem.eql(u8, &try wire.parseRequestId(try string(root, "store_id")), &store)) return error.StoreIdentityMismatch;
    if (try wire.parseDecimal(try string(root, "branch_id")) != 2) return error.InvalidBranch;
    _ = try wire.parseDecimal(try string(root, "expected_head"));
    const epoch = try wire.parseDecimal(try string(root, "receipt_epoch"));
    if (epoch == 0) return error.InvalidReceiptEpoch;
    const id = try wire.parseRequestId(try string(root, "request_id"));
    try validateArgs(aa, try string(root, "operation"), root.get("arguments").?, principal);
    return .{ .receipt_epoch = epoch, .store_id = store, .branch_id = 2, .request_id = id, .body = try a.dupe(u8, raw), .pending_version = 6, .principal = principal };
}

test "identifier rejects empty, oversized, and invalid utf8 inputs" {
    try std.testing.expectError(error.InvalidMandate, identifier(""));

    var one: [1]u8 = undefined;
    one[0] = 'a';
    try identifier(one[0..]);

    var max: [160]u8 = undefined;
    for (&max) |*byte| byte.* = 'a';
    try identifier(max[0..]);

    var too_long: [161]u8 = undefined;
    for (&too_long) |*byte| byte.* = 'a';
    try std.testing.expectError(error.InvalidMandate, identifier(too_long[0..]));

    const invalid_utf8 = [_]u8{ 0xc0, 0x80 };
    try std.testing.expectError(error.InvalidMandate, identifier(invalid_utf8[0..]));
}
