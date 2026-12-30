//! Owned main-branch Compass views and principal-bound pending5 preparation.
const std = @import("std");
const records = @import("../intent/records.zig");
const intent = @import("../intent/compass.zig");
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
pub const Summary = struct { id: [16]u8, owner: []const u8, context: []const u8, revision: u64, state: intent.State, disclosure: intent.Disclosure };
pub const Snapshot = struct {
    // Pure decode has no admission discovery; only an authenticated async load fills this.
    receipt_epoch: ?u64 = null,
    arena: std.heap.ArenaAllocator,
    stamp: contracts.ViewStamp,
    principal: session.Principal,
    query: Query,
    entries: []Summary,
    record: ?records.CompassRecord,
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
    return if (v == .object) v.object else error.InvalidCompass;
}
fn only(o: std.json.ObjectMap, names: []const []const u8) !void {
    if (o.count() != names.len) return error.InvalidCompass;
    for (names) |name| if (!o.contains(name)) return error.InvalidCompass;
}
fn string(o: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const v = o.get(name) orelse return error.InvalidCompass;
    return if (v == .string) v.string else error.InvalidCompass;
}
fn positive(o: std.json.ObjectMap, name: []const u8) !u64 {
    const n = try wire.parseDecimal(try string(o, name));
    if (n == 0) return error.InvalidCompass;
    return n;
}
fn identifier(value: []const u8) !void {
    if (value.len == 0 or value.len > 160 or !std.unicode.utf8ValidateSlice(value)) return error.InvalidCompass;
}
fn visible(owner: []const u8, context: []const u8, disclosure: intent.Disclosure, p: session.Principal, q: Query) !void {
    if (q.shared) {
        if (p == .owner or !fixture(owner) or !std.mem.eql(u8, context, "shared-project") or disclosure != .shared_fragment) return error.CompassScopeMismatch;
    } else if (!std.mem.eql(u8, owner, principalName(p))) return error.CompassScopeMismatch;
}
pub fn load(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8, principal: session.Principal, query: Query) !Snapshot {
    if (query.shared and principal == .owner) return error.CompassScopeMismatch;
    const selected = try session.Session.loadPrincipal(a, io, directory, principal);
    if (expected_store) |store| if (!std.mem.eql(u8, &store, &selected.descriptor.store_id)) return error.StoreIdentityMismatch;
    const receipt_epoch = try selected.currentReceiptEpoch(a, io);
    var id: [16]u8 = undefined;
    try io.randomSecure(&id);
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = std.fmt.bytesToHex(id, .lower)[0..], .branch_id = "1", .operation = if (query.id != null) "compass_get" else "compass_list", .arguments = .{ .view = if (query.shared) "shared" else "personal", .id = if (query.id) |requested| std.fmt.bytesToHex(requested, .lower)[0..] else null } }, .{ .emit_null_optional_fields = false });
    defer a.free(raw);
    var response = try selected.sendBounded(a, io, .query, raw, 10_000, 1024 * 1024);
    defer response.deinit();
    var snapshot = try decode(a, &response, selected.descriptor.store_id, principal, query);
    snapshot.receipt_epoch = receipt_epoch;
    return snapshot;
}
pub fn decode(a: A, response: *const client.Response, store: [16]u8, principal: session.Principal, query: Query) !Snapshot {
    const stamp = try view.decodeStamp(response, store, 1);
    if (stamp.schema_version != 1 or stamp.metric_version != 0 or stamp.snapshot > stamp.coverage_position or stamp.authority_epoch > stamp.coverage_position) return error.InvalidCompass;
    const root = try object(response.parsed.value);
    try only(root, &.{ "protocol", "request_id", "ok", "result", "delivery_authority_epoch", "view" });
    if (query.shared and principal == .owner) return error.CompassScopeMismatch;
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const aa = arena.allocator();
    const value = root.get("result").?;
    var result: Snapshot = .{ .arena = undefined, .stamp = stamp, .principal = principal, .query = query, .entries = &.{}, .record = null };
    if (query.id) |id| {
        const r = try records.decodeCompass(aa, try std.json.Stringify.valueAlloc(aa, value, .{}));
        if (!std.mem.eql(u8, &r.id, &id)) return error.CompassIdentityMismatch;
        try visible(r.value.owner_id, r.value.context, r.value.disclosure, principal, query);
        result.record = r;
    } else {
        if (value != .array or value.array.items.len > 64) return error.InvalidCompass;
        result.entries = try aa.alloc(Summary, value.array.items.len);
        for (value.array.items, result.entries, 0..) |row, *entry, index| {
            const o = try object(row);
            try only(o, &.{ "id", "owner", "context", "revision", "state", "disclosure" });
            const owner = try string(o, "owner");
            const context = try string(o, "context");
            try identifier(owner);
            try identifier(context);
            entry.* = .{ .id = try wire.parseRequestId(try string(o, "id")), .owner = try aa.dupe(u8, owner), .context = try aa.dupe(u8, context), .revision = try positive(o, "revision"), .state = std.meta.stringToEnum(intent.State, try string(o, "state")) orelse return error.InvalidCompass, .disclosure = std.meta.stringToEnum(intent.Disclosure, try string(o, "disclosure")) orelse return error.InvalidCompass };
            for (result.entries[0..index]) |prior| if (std.mem.eql(u8, &prior.id, &entry.id)) return error.InvalidCompass;
            try visible(entry.owner, entry.context, entry.disclosure, principal, query);
        }
    }
    result.arena = arena;
    return result;
}
fn validateArgs(a: A, operation: []const u8, value: J, principal: session.Principal) !void {
    const args = try object(value);
    if (std.mem.eql(u8, operation, "compass_create")) {
        try only(args, &.{"record"});
        const r = try records.decodeCompass(a, try std.json.Stringify.valueAlloc(a, args.get("record").?, .{}));
        if (r.value.revision != 1 or !std.mem.eql(u8, r.value.owner_id, principalName(principal))) return error.InvalidCompass;
        if (r.value.disclosure == .shared_fragment) try visible(r.value.owner_id, r.value.context, r.value.disclosure, principal, .{ .shared = true });
        return;
    }
    if (std.mem.eql(u8, operation, "priority_replace")) {
        try only(args, &.{ "id", "name", "expected_revision", "priority" });
        const p = try records.decodePriority(a, try std.json.Stringify.valueAlloc(a, args.get("priority").?, .{}));
        if (p.retired or !std.mem.eql(u8, p.name, try string(args, "name"))) return error.InvalidCompass;
    } else if (std.mem.eql(u8, operation, "priority_retire")) {
        try only(args, &.{ "id", "name", "expected_revision" });
        try identifier(try string(args, "name"));
    } else if (std.mem.eql(u8, operation, "compass_set_state")) {
        try only(args, &.{ "id", "state", "expected_revision" });
        _ = std.meta.stringToEnum(intent.State, try string(args, "state")) orelse return error.InvalidCompass;
    } else if (std.mem.eql(u8, operation, "compass_set_disclosure")) {
        try only(args, &.{ "id", "disclosure", "expected_revision" });
        const disclosure = std.meta.stringToEnum(intent.Disclosure, try string(args, "disclosure")) orelse return error.InvalidCompass;
        if (disclosure == .shared_fragment and principal == .owner) return error.CompassScopeMismatch;
    } else return error.UnsupportedOperation;
    _ = try wire.parseRequestId(try string(args, "id"));
    _ = try positive(args, "expected_revision");
}
pub fn prepare(a: A, stamp: contracts.ViewStamp, request_id: mutation.ReceiptIdentity, principal: session.Principal, operation: []const u8, args: J) !mutation.Command {
    if (stamp.branch_id != 1) return error.InvalidBranch;
    if (request_id.receipt_epoch == 0) return error.InvalidReceiptEpoch;
    var epoch_buffer: [20]u8 = undefined;
    var head_buffer: [20]u8 = undefined;
    const body = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .store_id = std.fmt.bytesToHex(stamp.store_id, .lower)[0..], .receipt_epoch = try std.fmt.bufPrint(&epoch_buffer, "{d}", .{request_id.receipt_epoch}), .request_id = std.fmt.bytesToHex(request_id.request_id, .lower)[0..], .branch_id = "1", .expected_head = try std.fmt.bufPrint(&head_buffer, "{d}", .{stamp.snapshot}), .operation = operation, .arguments = args }, .{});
    defer a.free(body);
    return fromBody(a, stamp.store_id, body, principal);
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
    if (try wire.parseDecimal(try string(root, "branch_id")) != 1) return error.InvalidBranch;
    _ = try wire.parseDecimal(try string(root, "expected_head"));
    const epoch = try wire.parseDecimal(try string(root, "receipt_epoch"));
    if (epoch == 0) return error.InvalidReceiptEpoch;
    const id = try wire.parseRequestId(try string(root, "request_id"));
    try validateArgs(aa, try string(root, "operation"), root.get("arguments").?, principal);
    return .{ .receipt_epoch = epoch, .store_id = store, .branch_id = 1, .request_id = id, .body = try a.dupe(u8, raw), .pending_version = 5, .principal = principal };
}
