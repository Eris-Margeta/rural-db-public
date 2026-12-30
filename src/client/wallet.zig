//! Owned fixture-only TEST_CREDIT projection and exact pending7 commands.
const std = @import("std");
const intent = @import("../economy/intent.zig");
const session = @import("session.zig");
const client = @import("client.zig");
const view = @import("view.zig");
const mutation = @import("mutation.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const framing = @import("../mcp/framing.zig");
const A = std.mem.Allocator;
const J = std.json.Value;
pub const Account = struct { balance: i64, held: i64, available: i64 };
pub const Row = struct { id: [16]u8, reserved: i64, captured: i64, released: i64, status: intent.Status, mandate_id: [16]u8, mandate_revision: u64, compass_id: [16]u8, compass_revision: u64, quarantined: bool };
pub const Snapshot = struct {
    // Pure decode has no admission discovery; only an authenticated async load fills this.
    receipt_epoch: ?u64 = null,
    arena: std.heap.ArenaAllocator,
    stamp: contracts.ViewStamp,
    principal: session.Principal,
    revision: u64,
    account: Account,
    rows: []Row,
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
fn object(v: J) !std.json.ObjectMap {
    return if (v == .object) v.object else error.InvalidWallet;
}
fn only(o: std.json.ObjectMap, names: []const []const u8) !void {
    if (o.count() != names.len) return error.InvalidWallet;
    for (names) |name| if (!o.contains(name)) return error.InvalidWallet;
}
fn string(o: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const v = o.get(name) orelse return error.InvalidWallet;
    return if (v == .string) v.string else error.InvalidWallet;
}
fn positive(o: std.json.ObjectMap, name: []const u8) !u64 {
    const n = try wire.parseDecimal(try string(o, name));
    if (n == 0) return error.InvalidWallet;
    return n;
}
fn boolean(o: std.json.ObjectMap, name: []const u8) !bool {
    const v = o.get(name) orelse return error.InvalidWallet;
    return if (v == .bool) v.bool else error.InvalidWallet;
}

fn requireFixture(p: session.Principal) !void {
    if (p == .owner) return error.WalletScopeMismatch;
}
fn nonnegative(o: std.json.ObjectMap, name: []const u8) !i64 {
    const n = try wire.parseDecimal(try string(o, name));
    return std.math.cast(i64, n) orelse error.InvalidWallet;
}
fn sum(x: i64, y: i64) !i64 {
    return std.math.add(i64, x, y) catch error.InvalidWallet;
}
/// Deterministic query envelope; Session adds authentication.
pub fn queryBody(a: A, request_id: [16]u8) ![]u8 {
    return std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = std.fmt.bytesToHex(request_id, .lower)[0..], .branch_id = "2", .operation = "wallet_get", .arguments = struct {}{} }, .{});
}
pub fn load(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8, principal: session.Principal) !Snapshot {
    try requireFixture(principal);
    const selected = try session.Session.loadPrincipal(a, io, directory, principal);
    if (expected_store) |store| if (!std.mem.eql(u8, &store, &selected.descriptor.store_id)) return error.StoreIdentityMismatch;
    const receipt_epoch = try selected.currentReceiptEpoch(a, io);
    var request_id: [16]u8 = undefined;
    try io.randomSecure(&request_id);
    const raw = try queryBody(a, request_id);
    defer a.free(raw);
    var response = try selected.sendBounded(a, io, .query, raw, 10_000, 128 * 1024);
    defer response.deinit();
    var snapshot = try decode(a, &response, selected.descriptor.store_id, principal);
    snapshot.receipt_epoch = receipt_epoch;
    return snapshot;
}
pub fn decode(a: A, response: *const client.Response, store: [16]u8, principal: session.Principal) !Snapshot {
    try requireFixture(principal);
    const stamp = try view.decodeStamp(response, store, 2);
    if (stamp.schema_version != 1 or stamp.metric_version != 0 or stamp.authority_epoch != stamp.snapshot or stamp.coverage_position < stamp.snapshot) return error.InvalidWallet;
    const root = try object(response.parsed.value);
    try only(root, &.{ "protocol", "request_id", "ok", "result", "delivery_authority_epoch", "view" });
    const result = try object(root.get("result").?);
    try only(result, &.{ "asset", "scale", "revision", "account", "intents" });
    if (!std.mem.eql(u8, try string(result, "asset"), "TEST_CREDIT") or !std.mem.eql(u8, try string(result, "scale"), "2")) return error.InvalidWallet;
    const account = try object(result.get("account").?);
    try only(account, &.{ "id", "balance", "held", "available" });
    if (!std.mem.eql(u8, try string(account, "id"), principalName(principal))) return error.WalletScopeMismatch;
    const amounts: Account = .{ .balance = try nonnegative(account, "balance"), .held = try nonnegative(account, "held"), .available = try nonnegative(account, "available") };
    if (amounts.balance < amounts.held or amounts.available != amounts.balance - amounts.held) return error.InvalidWallet;
    const rows = result.get("intents").?;
    if (rows != .array or rows.array.items.len > 32) return error.InvalidWallet;
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const entries = try arena.allocator().alloc(Row, rows.array.items.len);
    var held: i64 = 0;
    for (rows.array.items, entries, 0..) |value, *row, i| {
        const o = try object(value);
        try only(o, &.{ "id", "reserved", "captured", "released", "status", "mandate_id", "mandate_revision", "compass_id", "compass_revision", "quarantined" });
        row.* = .{ .id = try wire.parseRequestId(try string(o, "id")), .reserved = try nonnegative(o, "reserved"), .captured = try nonnegative(o, "captured"), .released = try nonnegative(o, "released"), .status = std.meta.stringToEnum(intent.Status, try string(o, "status")) orelse return error.InvalidWallet, .mandate_id = try wire.parseRequestId(try string(o, "mandate_id")), .mandate_revision = try positive(o, "mandate_revision"), .compass_id = try wire.parseRequestId(try string(o, "compass_id")), .compass_revision = try positive(o, "compass_revision"), .quarantined = try boolean(o, "quarantined") };
        for (entries[0..i]) |prior| if (std.mem.eql(u8, &prior.id, &row.id)) return error.InvalidWallet;
        const used = try sum(row.captured, row.released);
        if (row.reserved <= 0 or used > row.reserved) return error.InvalidWallet;
        const remaining = row.reserved - used;
        if (remaining > 0) {
            if (row.status != .pending and row.status != .unknown) return error.InvalidWallet;
        } else {
            if (row.status == .pending or row.status == .unknown or row.quarantined) return error.InvalidWallet;
        }
        held = try sum(held, remaining);
    }
    if (held != amounts.held) return error.InvalidWallet;
    return .{ .arena = arena, .stamp = stamp, .principal = principal, .revision = try positive(result, "revision"), .account = amounts, .rows = entries };
}
fn bounded(v: J, depth: usize) !void {
    if (depth > 4) return error.InvalidWallet;
    switch (v) {
        .object => |o| {
            if (o.count() > 16) return error.InvalidWallet;
            for (o.keys()) |k| if (k.len > 160) return error.InvalidWallet;
            for (o.values()) |x| try bounded(x, depth + 1);
        },
        .array => |items| {
            if (items.items.len > 16) return error.InvalidWallet;
            for (items.items) |x| try bounded(x, depth + 1);
        },
        .string, .number_string => |s| if (s.len > 160) return error.InvalidWallet,
        else => {},
    }
}
fn validateArgs(value: J, principal: session.Principal, operation: []const u8) !void {
    try requireFixture(principal);
    const o = try object(value);
    if (std.mem.eql(u8, operation, "wallet_reserve")) {
        try only(o, &.{ "id", "mandate_id", "expected_mandate_revision", "expected_revision", "amount" });
        _ = try wire.parseRequestId(try string(o, "mandate_id"));
        _ = try positive(o, "expected_mandate_revision");
    } else if (std.mem.eql(u8, operation, "wallet_capture") or std.mem.eql(u8, operation, "wallet_release")) {
        try only(o, &.{ "id", "expected_revision", "amount" });
    } else if (std.mem.eql(u8, operation, "wallet_unknown")) {
        try only(o, &.{ "id", "expected_revision" });
    } else if (std.mem.eql(u8, operation, "wallet_reconcile")) {
        try only(o, &.{ "id", "expected_revision", "resolution" });
        if (!std.mem.eql(u8, try string(o, "resolution"), "no_additional_effect")) return error.InvalidWallet;
    } else return error.UnsupportedOperation;
    _ = try wire.parseRequestId(try string(o, "id"));
    _ = try positive(o, "expected_revision");
    if (o.contains("amount")) {
        if (try positive(o, "amount") > 1_000_000_000) return error.InvalidWallet;
    }
}
pub fn prepare(a: A, stamp: contracts.ViewStamp, request_id: mutation.ReceiptIdentity, principal: session.Principal, operation: []const u8, args: J) !mutation.Command {
    if (stamp.branch_id != 2) return error.InvalidBranch;
    try bounded(args, 0);
    try validateArgs(args, principal, operation);
    if (request_id.receipt_epoch == 0) return error.InvalidReceiptEpoch;
    var epoch_buffer: [20]u8 = undefined;
    var head_buffer: [20]u8 = undefined;
    var buffer: [4096]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    std.json.Stringify.value(.{ .protocol = client.protocol, .store_id = std.fmt.bytesToHex(stamp.store_id, .lower)[0..], .receipt_epoch = try std.fmt.bufPrint(&epoch_buffer, "{d}", .{request_id.receipt_epoch}), .request_id = std.fmt.bytesToHex(request_id.request_id, .lower)[0..], .branch_id = "2", .expected_head = try std.fmt.bufPrint(&head_buffer, "{d}", .{stamp.snapshot}), .operation = operation, .arguments = args }, .{}, &writer) catch return error.ResponseTooLarge;
    return fromBody(a, stamp.store_id, writer.buffered(), principal);
}
pub fn fromBody(a: A, store: [16]u8, raw: []const u8, principal: session.Principal) !mutation.Command {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    framing.preflight(aa, raw, .{ .max_message_bytes = 4096, .max_depth = 4, .max_fields = 32, .max_values = 64, .max_value_bytes = 160 }) catch |err| switch (err) {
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
    try validateArgs(root.get("arguments").?, principal, try string(root, "operation"));
    return .{ .receipt_epoch = epoch, .store_id = store, .branch_id = 2, .request_id = id, .body = try a.dupe(u8, raw), .pending_version = 7, .principal = principal };
}
