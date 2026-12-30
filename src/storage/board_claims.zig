//! Board head transitions and pure stand-in imports. See R-B01b.md for
//! provisional key, absent-head, journal, and forest/post mapping contracts.
const std = @import("std");
pub const board = @import("board_shapes.zig");
pub const receipts = @import("receipt_log.zig");
pub const Address = board.Address;
pub const Hash = receipts.Hash;
const A = std.mem.Allocator;

pub const journal_node = "board_claims";
pub const journal_at = "1970-01-01T00:00:00Z";
pub const ClaimResult = union(enum) { claimed: Hash, mismatch: ?Hash };
pub const TransitionResult = receipts.CasResult;

/// Closed namespace, using the complete padded task address without aliases.
pub fn headKey(task: Address) [88]u8 {
    return "board/task/".* ++ std.fmt.bytesToHex(task, .lower) ++ "/head".*;
}
pub fn addressSlot(hash: Hash) !Address {
    if ((hash[0] != 0x12 and hash[0] != 0x1e) or hash[1] != 32) return error.InvalidAddress;
    return hash ++ .{ 0, 0 };
}
pub fn claimDatum(a: A, task: Address, agent: Address, expected: ?Hash) ![]u8 {
    return board.encodeRecord(a, .claim, .{ .record = &.{
        .{ .addr = agent },
        .{ .addr = if (expected) |h| try addressSlot(h) else .{0} ** 36 },
        .{ .addr = task },
    } });
}

/// Retain the candidate datum before exposing its address. The journal records
/// attempts, including losers; only the CAS head denotes successful ownership.
/// There is exactly one casAll call with one op and no pre-read or retry. The
/// log must provide ReceiptLog's allocator/append/casAll interface; the generic
/// seam also permits a counting delegate in tests. Use a thread-safe allocator.
pub fn claim(log: anytype, task_addr: Address, claimant_key: Address, expected_head: ?Hash) !ClaimResult {
    const bytes = try claimDatum(log.allocator, task_addr, claimant_key, expected_head);
    defer log.allocator.free(bytes);
    const datum = try board.recordAddress(.claim, bytes);
    const json = try board.encodeJson(log.allocator, .claim, bytes);
    defer log.allocator.free(json);
    const attempt = try log.append(journal_node, "claim", journal_at, json);
    receipts.freeReceipt(log.allocator, attempt);
    const key = headKey(task_addr);
    const result = try log.casAll(&.{.{ .key = &key, .expected = expected_head, .new = datum[0..34].* }});
    return switch (result) {
        .swapped => .{ .claimed = datum[0..34].* },
        .mismatch => |m| .{ .mismatch = m.current },
    };
}

fn transition(log: anytype, task: Address, expected: Hash, result: Hash) !TransitionResult {
    // Validate all address inputs before invoking the single CAS.
    _ = try addressSlot(expected);
    _ = try addressSlot(result);
    if (task[1] > 34) return error.InvalidAddress;
    for (task[2 + @as(usize, task[1]) ..]) |b| if (b != 0) return error.InvalidAddress;
    const key = headKey(task);
    return switch (try log.casAll(&.{.{ .key = &key, .expected = expected, .new = result }})) {
        .swapped => .swapped,
        .mismatch => |m| .{ .mismatch = m.current },
    };
}
/// Result datums are supplied and retained by the caller. Both operations move
/// claim -> result, without reading, appending, retrying, or clearing the head.
pub fn release(log: anytype, task: Address, expected: Hash, result: Hash) !TransitionResult {
    return transition(log, task, expected, result);
}
pub fn complete(log: anytype, task: Address, expected: Hash, result: Hash) !TransitionResult {
    return transition(log, task, expected, result);
}

pub const Source = enum { card, claim, result, forest_intent, forest_outcome, forest_site };
pub const Imported = struct {
    source: Source,
    record: board.Record,
    address: Address,
    /// Original canonical JSON address, distinct from binary record identity.
    source_address: Address,
    pub fn deinit(self: *Imported, a: A) void {
        self.record.deinit(a);
        self.* = undefined;
    }
};

pub fn importBoard(a: A, json: []const u8) !Imported {
    var r = try board.decodeJson(a, json);
    errdefer r.deinit(a);
    const source: Source = switch (r.kind) {
        .card => .card,
        .claim => .claim,
        .result => .result,
        else => return error.UnsupportedStandIn,
    };
    return .{ .source = source, .address = try board.recordAddress(r.kind, r.bytes), .record = r, .source_address = board.blobAddress(json) };
}

const J = std.json.Value;
fn fields(v: J, names: []const []const u8) !void {
    if (v != .object or v.object.count() != names.len) return error.InvalidForest;
    for (v.object.keys(), names) |key, name| if (!std.mem.eql(u8, key, name)) return error.InvalidForest;
}
fn text(v: J) !void {
    if (v != .string) return error.InvalidForest;
    try board.codec.textValid(v.string);
}
fn stringField(v: J, key: []const u8) !void {
    try text(v.object.get(key) orelse return error.InvalidForest);
}
fn equals(v: J, s: []const u8) bool {
    return v == .string and std.mem.eql(u8, v.string, s);
}

/// Schema-directed validation of receipts.py output, followed by an exact
/// canonical JSON check matching canon.py (sorted keys, compact, raw UTF-8).
/// Only trusted shallow schemas reach Stringify; arbitrary nested JSON refuses.
fn forestSource(a: A, json: []const u8) !Source {
    if (json.len > board.codec.limit - 24) return error.TooLarge;
    const parsed = try std.json.parseFromSlice(J, a, json, .{ .allocate = .alloc_always, .max_value_len = board.codec.limit });
    defer parsed.deinit();
    const v = parsed.value;
    if (v != .object) return error.InvalidForest;
    const id = v.object.get("shape") orelse return error.InvalidForest;
    const source: Source = if (equals(id, "intent@1")) blk: {
        try fields(v, &.{ "actor", "destination", "grant", "idempotency_key", "payload", "shape" });
        for ([_][]const u8{ "actor", "destination", "grant", "idempotency_key", "payload" }) |key| try stringField(v, key);
        break :blk .forest_intent;
    } else if (equals(id, "outcome@1")) blk: {
        try fields(v, &.{ "evidence", "intent", "reconciled", "shape", "status" });
        for ([_][]const u8{ "evidence", "intent", "status" }) |key| try stringField(v, key);
        if (v.object.get("reconciled").? != .bool) return error.InvalidForest;
        break :blk .forest_outcome;
    } else if (equals(id, "site@1")) blk: {
        try fields(v, &.{ "headers", "routes", "shape", "tree" });
        try stringField(v, "tree");
        const headers = v.object.get("headers").?;
        if (headers != .object) return error.InvalidForest;
        var previous: ?[]const u8 = null;
        for (headers.object.keys(), headers.object.values()) |key, value| {
            try board.codec.textValid(key);
            try text(value);
            if (previous) |p| if (std.mem.order(u8, p, key) != .lt) return error.InvalidForest;
            previous = key;
        }
        const routes = v.object.get("routes").?;
        if (routes != .array or routes.array.items.len != 1) return error.InvalidForest;
        const route = routes.array.items[0];
        try fields(route, &.{ "kind", "prefix" });
        if (!equals(route.object.get("kind").?, "static") or !equals(route.object.get("prefix").?, "/")) return error.InvalidForest;
        break :blk .forest_site;
    } else return error.UnsupportedStandIn;
    const canonical = try std.json.Stringify.valueAlloc(a, v, .{});
    defer a.free(canonical);
    if (!std.mem.eql(u8, json, canonical)) return error.NonCanonicalJson;
    return source;
}

/// Minimal lossless mapping: the complete receipt is a post@1 inline body.
/// No forest fields are discarded or guessed into unrelated Board fields.
pub fn importForest(a: A, json: []const u8) !Imported {
    const source = try forestSource(a, json);
    const body: board.Value = .{ .text = json };
    const bytes = try board.encodeRecord(a, .post, .{ .record = &.{.{ .one_of = .{ .index = 1, .value = &body } }} });
    errdefer a.free(bytes);
    return .{ .source = source, .record = .{ .kind = .post, .bytes = bytes }, .address = try board.recordAddress(.post, bytes), .source_address = board.blobAddress(json) };
}

/// Revalidates the record and source discriminator, returning owned JSON bytes.
pub fn exportJson(a: A, imported: Imported) ![]u8 {
    switch (imported.source) {
        .card, .claim, .result => {
            const expected: board.Kind = switch (imported.source) {
                .card => .card,
                .claim => .claim,
                .result => .result,
                else => unreachable,
            };
            if (imported.record.kind != expected) return error.InvalidForest;
            return board.encodeJson(a, expected, imported.record.bytes);
        },
        else => {
            if (imported.record.kind != .post) return error.InvalidForest;
            const view = try board.codec.decodeRecord(board.schema(.post).type, imported.record.bytes, .{});
            const body = try (try view.field("body")).?.variant();
            if (body.index != 1) return error.InvalidForest;
            const json = try body.value.raw();
            if (try forestSource(a, json) != imported.source) return error.InvalidForest;
            return a.dupe(u8, json);
        },
    }
}
