const std = @import("std");
const records = @import("../intent/proposals.zig");
const templates = @import("../intent/templates.zig");
const session = @import("session.zig");
const client = @import("client.zig");
const view = @import("view.zig");
const mutation = @import("mutation.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const framing = @import("../mcp/framing.zig");
const A = std.mem.Allocator;
const J = std.json.Value;
pub const Mode = enum { proposals, tasks, compare };
pub const Query = struct { mode: Mode = .proposals, arguments: []const u8 = "{}" };
pub const Entry = struct { record: records.Proposal, quarantined: bool };
pub const Comparison = struct { compass_id: [16]u8, compass_revision: u64, summary: templates.Summary, plans: [2]templates.Plan };
pub const Snapshot = struct {
    // Pure decode has no admission discovery; only an authenticated async load fills this.
    receipt_epoch: ?u64 = null,
    arena: std.heap.ArenaAllocator,
    stamp: contracts.ViewStamp,
    principal: session.Principal,
    query: Query,
    proposals: []Entry,
    tasks: []records.Task,
    comparison: ?Comparison,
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
    return if (v == .object) v.object else error.InvalidProposal;
}
fn only(o: std.json.ObjectMap, names: []const []const u8) !void {
    if (o.count() != names.len) return error.InvalidProposal;
    for (names) |name| if (!o.contains(name)) return error.InvalidProposal;
}
fn string(o: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const v = o.get(name) orelse return error.InvalidProposal;
    return if (v == .string) v.string else error.InvalidProposal;
}
fn positive(o: std.json.ObjectMap, name: []const u8) !u64 {
    const n = try wire.parseDecimal(try string(o, name));
    if (n == 0) return error.InvalidProposal;
    return n;
}
fn boolean(o: std.json.ObjectMap, name: []const u8) !bool {
    const v = o.get(name) orelse return error.InvalidProposal;
    return if (v == .bool) v.bool else error.InvalidProposal;
}

fn requireFixture(p: session.Principal) !void {
    if (p == .owner) return error.ProposalScopeMismatch;
}

fn text(s: []const u8, max: usize) !void {
    if (s.len == 0 or s.len > max or !std.unicode.utf8ValidateSlice(s)) return error.InvalidProposal;
}
fn bounded(v: J, depth: usize) !void {
    if (depth > 4) return error.InvalidProposal;
    switch (v) {
        .object => |o| {
            if (o.count() > 32) return error.InvalidProposal;
            for (o.keys()) |k| if (k.len > 160) return error.InvalidProposal;
            for (o.values()) |x| try bounded(x, depth + 1);
        },
        .array => |ar| {
            if (ar.items.len > 64) return error.InvalidProposal;
            for (ar.items) |x| try bounded(x, depth + 1);
        },
        .string, .number_string => |s| if (s.len > 4096) return error.InvalidProposal,
        else => {},
    }
}
fn serialize(a: A, v: J) ![]u8 {
    try bounded(v, 0);
    var buffer: [64 * 1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    std.json.Stringify.value(v, .{}, &writer) catch return error.ResponseTooLarge;
    return a.dupe(u8, writer.buffered());
}
/// Caller arena owns parsed values; framing is bounded before parsing.
pub fn parseArguments(a: A, raw: []const u8) !J {
    framing.preflight(a, raw, .{ .max_message_bytes = 64 * 1024, .max_depth = 4, .max_fields = 64, .max_values = 128, .max_value_bytes = 4096 }) catch |err| switch (err) {
        error.ParseBudgetExceeded => return error.OutOfMemory,
        else => return err,
    };
    return std.json.parseFromSliceLeaky(J, a, raw, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error", .parse_numbers = false });
}
fn plans(v: J) ![2]templates.Plan {
    if (v != .array or v.array.items.len != 2) return error.InvalidProposal;
    var result: [2]templates.Plan = undefined;
    for (v.array.items, &result) |value, *out| {
        const o = try object(value);
        try only(o, &.{ "name", "cost", "benefit", "unknown" });
        out.* = .{ .name = try string(o, "name"), .cost = try string(o, "cost"), .benefit = try string(o, "benefit"), .unknown = try string(o, "unknown") };
    }
    return templates.compare(result[0], result[1]);
}
fn queryArgs(a: A, q: Query) !J {
    const v = try parseArguments(a, q.arguments);
    const o = try object(v);
    if (q.mode == .compare) {
        try only(o, &.{ "compass_id", "expected_compass_revision", "plans" });
        _ = try wire.parseRequestId(try string(o, "compass_id"));
        _ = try positive(o, "expected_compass_revision");
        _ = try plans(o.get("plans").?);
    } else try only(o, &.{});
    return v;
}
pub fn validateQuery(a: A, q: Query) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    _ = try queryArgs(arena.allocator(), q);
}
pub fn load(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8, principal: session.Principal, query: Query) !Snapshot {
    try requireFixture(principal);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const args = try queryArgs(aa, query);
    const selected = try session.Session.loadPrincipal(a, io, directory, principal);
    if (expected_store) |store| if (!std.mem.eql(u8, &store, &selected.descriptor.store_id)) return error.StoreIdentityMismatch;
    const receipt_epoch = try selected.currentReceiptEpoch(a, io);
    var id: [16]u8 = undefined;
    try io.randomSecure(&id);
    const raw = try std.json.Stringify.valueAlloc(aa, .{ .protocol = client.protocol, .request_id = std.fmt.bytesToHex(id, .lower)[0..], .branch_id = "2", .operation = switch (query.mode) {
        .proposals => "proposal_list",
        .tasks => "task_list",
        .compare => "plan_compare",
    }, .arguments = args }, .{});
    var response = try selected.sendBounded(a, io, .query, raw, 10_000, 1024 * 1024);
    defer response.deinit();
    var snapshot = try decode(a, &response, selected.descriptor.store_id, principal, query);
    snapshot.receipt_epoch = receipt_epoch;
    return snapshot;
}
pub fn decode(a: A, response: *const client.Response, store: [16]u8, principal: session.Principal, query: Query) !Snapshot {
    try requireFixture(principal);
    const stamp = try view.decodeStamp(response, store, 2);
    if (stamp.schema_version != 1 or stamp.metric_version != 0 or stamp.authority_epoch != stamp.snapshot or stamp.coverage_position < stamp.snapshot) return error.InvalidProposal;
    const root = try object(response.parsed.value);
    try only(root, &.{ "protocol", "request_id", "ok", "result", "delivery_authority_epoch", "view" });
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const aa = arena.allocator();
    const requested = try queryArgs(aa, query);
    var out: Snapshot = .{ .arena = undefined, .stamp = stamp, .principal = principal, .query = .{ .mode = query.mode, .arguments = try aa.dupe(u8, query.arguments) }, .proposals = &.{}, .tasks = &.{}, .comparison = null };
    const result = root.get("result").?;
    if (query.mode == .compare) {
        const o = try object(result);
        try only(o, &.{ "compass_id", "compass_revision", "summary", "plans" });
        const rid = try wire.parseRequestId(try string(o, "compass_id"));
        const rev = try positive(o, "compass_revision");
        if (!std.mem.eql(u8, &rid, &try wire.parseRequestId(try string(requested.object, "compass_id"))) or rev != try positive(requested.object, "expected_compass_revision")) return error.InvalidProposal;
        const wanted = try plans(requested.object.get("plans").?);
        const actual = try plans(o.get("plans").?);
        var owned: [2]templates.Plan = undefined;
        for (wanted, actual, &owned) |w, v, *p| {
            inline for (.{ "name", "cost", "benefit", "unknown" }) |field| {
                if (!std.mem.eql(u8, @field(w, field), @field(v, field))) return error.InvalidProposal;
                @field(p, field) = try aa.dupe(u8, @field(v, field));
            }
        }
        const summary = try object(o.get("summary").?);
        try only(summary, &.{ "active_priorities", "signals", "unknown_signals", "observations", "inferences" });
        const active = try wire.parseDecimal(try string(summary, "active_priorities"));
        const signals = try wire.parseDecimal(try string(summary, "signals"));
        const unknown = try wire.parseDecimal(try string(summary, "unknown_signals"));
        const observations = try wire.parseDecimal(try string(summary, "observations"));
        const inferences = try wire.parseDecimal(try string(summary, "inferences"));
        // Every signal is exactly one of the two kinds.
        if (active > 16 or signals > 64 or unknown > signals or observations > signals or inferences != signals - observations) return error.InvalidProposal;
        out.comparison = .{ .compass_id = rid, .compass_revision = rev, .summary = .{ .active_priorities = @intCast(active), .signals = @intCast(signals), .unknown_signals = @intCast(unknown), .observations = @intCast(observations), .inferences = @intCast(inferences) }, .plans = owned };
    } else {
        if (result != .array or result.array.items.len > 64) return error.InvalidProposal;
        if (query.mode == .proposals) {
            out.proposals = try aa.alloc(Entry, result.array.items.len);
            for (result.array.items, out.proposals, 0..) |v, *entry, i| {
                const o = try object(v);
                try only(o, &.{ "record", "quarantined" });
                entry.* = .{ .record = try records.decodeProposal(aa, try serialize(aa, o.get("record").?)), .quarantined = try boolean(o, "quarantined") };
                if (!std.mem.eql(u8, entry.record.owner, principalName(principal))) return error.ProposalScopeMismatch;
                if (entry.record.status != .pending and entry.quarantined) return error.InvalidProposal;
                for (out.proposals[0..i]) |prior| if (std.mem.eql(u8, &prior.record.id, &entry.record.id)) return error.InvalidProposal;
            }
        } else {
            out.tasks = try aa.alloc(records.Task, result.array.items.len);
            for (result.array.items, out.tasks, 0..) |v, *entry, i| {
                entry.* = try records.decodeTask(aa, try serialize(aa, v));
                if (!std.mem.eql(u8, entry.owner, principalName(principal))) return error.ProposalScopeMismatch;
                for (out.tasks[0..i]) |prior| if (std.mem.eql(u8, &prior.id, &entry.id)) return error.InvalidProposal;
            }
        }
    }
    out.arena = arena;
    return out;
}
fn validateArgs(v: J, principal: session.Principal, operation: []const u8) !void {
    try requireFixture(principal);
    const o = try object(v);
    if (std.mem.eql(u8, operation, "proposal_prepare")) {
        try only(o, &.{ "id", "mandate_id", "expected_mandate_revision", "title", "rationale" });
        _ = try wire.parseRequestId(try string(o, "mandate_id"));
        _ = try positive(o, "expected_mandate_revision");
        try text(try string(o, "title"), 160);
        try text(try string(o, "rationale"), 4096);
    } else if (std.mem.eql(u8, operation, "proposal_apply") or std.mem.eql(u8, operation, "proposal_cancel") or std.mem.eql(u8, operation, "proposal_reconcile")) {
        try only(o, &.{ "id", "expected_revision" });
        _ = try positive(o, "expected_revision");
    } else return error.UnsupportedOperation;
    _ = try wire.parseRequestId(try string(o, "id"));
}
pub fn prepare(a: A, stamp: contracts.ViewStamp, request_id: mutation.ReceiptIdentity, principal: session.Principal, operation: []const u8, args: J) !mutation.Command {
    if (stamp.branch_id != 2) return error.InvalidBranch;
    try bounded(args, 0);
    try validateArgs(args, principal, operation);
    if (request_id.receipt_epoch == 0) return error.InvalidReceiptEpoch;
    var epoch_buffer: [20]u8 = undefined;
    var head_buffer: [20]u8 = undefined;
    var buffer: [64 * 1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    std.json.Stringify.value(.{ .protocol = client.protocol, .store_id = std.fmt.bytesToHex(stamp.store_id, .lower)[0..], .receipt_epoch = try std.fmt.bufPrint(&epoch_buffer, "{d}", .{request_id.receipt_epoch}), .request_id = std.fmt.bytesToHex(request_id.request_id, .lower)[0..], .branch_id = "2", .expected_head = try std.fmt.bufPrint(&head_buffer, "{d}", .{stamp.snapshot}), .operation = operation, .arguments = args }, .{}, &writer) catch return error.ResponseTooLarge;
    return fromBody(a, stamp.store_id, writer.buffered(), principal);
}
pub fn fromBody(a: A, store: [16]u8, raw: []const u8, principal: session.Principal) !mutation.Command {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    framing.preflight(aa, raw, .{ .max_message_bytes = 64 * 1024, .max_depth = 4, .max_fields = 32, .max_values = 64, .max_value_bytes = 4096 }) catch |err| switch (err) {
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
    return .{ .receipt_epoch = epoch, .store_id = store, .branch_id = 2, .request_id = id, .body = try a.dupe(u8, raw), .pending_version = 8, .principal = principal };
}
