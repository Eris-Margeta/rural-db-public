//! Pure command preparation and strict commit receipt validation; no transport.
const std = @import("std");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const document = @import("../model/document.zig");
const client = @import("client.zig");
const Allocator = std.mem.Allocator;
pub const Operation = enum { create, replace, delete };
pub const ReceiptIdentity = struct { receipt_epoch: u64, request_id: [16]u8 };
pub const Command = struct {
    receipt_epoch: u64,
    store_id: [16]u8,
    branch_id: u64,
    request_id: [16]u8,
    body: []u8,
    pending_version: u8 = 2,
    principal: @import("session.zig").Principal = .owner,
    pub fn deinit(self: *Command, a: Allocator) void {
        a.free(self.body);
    }
};
pub const Receipt = struct { request_id: [16]u8, branch_id: u64, committed_head: u64, durable_position: u64, replayed: bool };

pub const RelationOperation = enum { create, delete };

fn prepared(a: Allocator, stamp: contracts.ViewStamp, request: ReceiptIdentity, operation: []const u8, arguments: anytype) !Command {
    if (request.receipt_epoch == 0) return error.InvalidReceiptEpoch;
    if (!contracts.isDataBranch(stamp.branch_id)) return error.InvalidBranch;
    var branch_buf: [20]u8 = undefined;
    var head_buf: [20]u8 = undefined;
    var epoch_buf: [20]u8 = undefined;
    const store = std.fmt.bytesToHex(stamp.store_id, .lower);
    const identity = std.fmt.bytesToHex(request.request_id, .lower);
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .store_id = &store, .receipt_epoch = try std.fmt.bufPrint(&epoch_buf, "{d}", .{request.receipt_epoch}), .request_id = &identity, .branch_id = try std.fmt.bufPrint(&branch_buf, "{d}", .{stamp.branch_id}), .expected_head = try std.fmt.bufPrint(&head_buf, "{d}", .{stamp.snapshot}), .operation = operation, .arguments = arguments }, .{ .emit_null_optional_fields = false });
    errdefer a.free(raw);
    @import("../mcp/framing.zig").preflight(a, raw, .{ .max_message_bytes = 1024 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 }) catch |err| switch (err) {
        error.ParseBudgetExceeded => return error.OutOfMemory,
        else => return err,
    };
    return .{ .store_id = stamp.store_id, .branch_id = stamp.branch_id, .receipt_epoch = request.receipt_epoch, .request_id = request.request_id, .body = raw, .pending_version = 2 };
}

/// Copies all input data into the returned command; replace means merge-patch.
pub fn prepareDocument(a: Allocator, stamp: contracts.ViewStamp, request: ReceiptIdentity, operation: Operation, collection: []const u8, id: []const u8, body_or_set: std.json.Value, unset: []const []const u8, revision: ?u64) !Command {
    try document.validateAddress(collection, id);
    if (operation == .create and revision != null) return error.UnexpectedRevision;
    if (operation != .create and revision == null) return error.RevisionRequired;
    if (operation != .replace and unset.len != 0) return error.InvalidUnset;
    if (unset.len > 256) return error.InvalidUnset;
    if (operation == .delete) {
        if (body_or_set != .null) return error.InvalidDocument;
    } else {
        if (body_or_set != .object) return error.InvalidDocument;
        const raw = try std.json.Stringify.valueAlloc(a, body_or_set, .{});
        defer a.free(raw);
        if (raw.len > document.max_document_bytes) return error.DocumentTooLarge;
        for (unset, 0..) |field, index| {
            try wire.validateIdentifier(field);
            if (body_or_set.object.contains(field)) return error.InvalidUnset;
            for (unset[0..index]) |prior| if (std.mem.eql(u8, prior, field)) return error.InvalidUnset;
        }
    }
    var revision_buf: [20]u8 = undefined;
    const rev = if (revision) |value| try std.fmt.bufPrint(&revision_buf, "{d}", .{value}) else null;
    return prepared(a, stamp, request, if (operation == .replace) "merge_patch" else @tagName(operation), .{ .collection = collection, .id = id, .body = if (operation == .create) body_or_set else @as(?std.json.Value, null), .set = if (operation == .replace) body_or_set else @as(?std.json.Value, null), .unset = if (operation == .replace) unset else @as(?[]const []const u8, null), .expected_revision = rev });
}

pub fn prepareSchema(a: Allocator, stamp: contracts.ViewStamp, request: ReceiptIdentity, collection: []const u8, definition: std.json.Value) !Command {
    try document.validateAddress(collection, "schema");
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const raw = try std.json.Stringify.valueAlloc(arena.allocator(), definition, .{});
    _ = try @import("../model/catalog.zig").decode(arena.allocator(), raw);
    return prepared(a, stamp, request, "define_schema", .{ .collection = collection, .schema = definition });
}

pub fn prepareRelation(a: Allocator, stamp: contracts.ViewStamp, request: ReceiptIdentity, operation: RelationOperation, id: []const u8, from: ?[]const u8, to: ?[]const u8, kind: ?[]const u8, properties: std.json.Value) !Command {
    if (operation == .delete) {
        const checked_key = try @import("../graph/relations.zig").key(a, id);
        defer a.free(checked_key);
        if (from != null or to != null or kind != null or properties != .null) return error.InvalidRelation;
        return prepared(a, stamp, request, "delete_relation", .{ .id = id });
    }
    try wire.validateIdentifier(id);
    const source = from orelse return error.InvalidRelation;
    const target = to orelse return error.InvalidRelation;
    const relation_kind = kind orelse return error.InvalidRelation;
    try document.validateKey(a, source);
    try document.validateKey(a, target);
    try wire.validateIdentifier(relation_kind);
    if (std.mem.eql(u8, source, target) or properties != .object) return error.InvalidRelation;
    const raw = try std.json.Stringify.valueAlloc(a, properties, .{});
    defer a.free(raw);
    if (raw.len > document.max_document_bytes) return error.DocumentTooLarge;
    return prepared(a, stamp, request, "create_relation", .{ .id = id, .from = source, .to = target, .kind = relation_kind, .properties = properties });
}

/// New branch intents have a dedicated durable version; ordinary intents retain
/// their original validators and bytes.
pub fn prepareFork(a: Allocator, stamp: contracts.ViewStamp, request_id: ReceiptIdentity, target: u64) !Command {
    if (target < contracts.first_user_branch or target == stamp.branch_id) return error.InvalidBranch;
    var target_buffer: [20]u8 = undefined;
    var command = try prepared(a, stamp, request_id, "fork", .{ .target_branch_id = try std.fmt.bufPrint(&target_buffer, "{d}", .{target}) });
    command.pending_version = 3;
    return command;
}
pub fn prepareDrop(a: Allocator, stamp: contracts.ViewStamp, request_id: ReceiptIdentity) !Command {
    if (stamp.branch_id < contracts.first_user_branch) return error.InvalidBranch;
    var command = try prepared(a, stamp, request_id, "drop", struct {}{});
    command.pending_version = 3;
    return command;
}
const BranchIdentity = struct { receipt_epoch: u64, store: [16]u8, source: u64, request: [16]u8, receipt_branch: u64 };
fn branchIdentity(raw: []const u8) !BranchIdentity {
    if (raw.len > 4096) return error.InvalidBranchCommand;
    var storage: [32768]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    const Envelope = struct { protocol: []const u8, store_id: []const u8, receipt_epoch: []const u8, request_id: []const u8, branch_id: []const u8, expected_head: []const u8, operation: []const u8, arguments: std.json.Value };
    var parsed = std.json.parseFromSlice(Envelope, fixed.allocator(), raw, .{ .duplicate_field_behavior = .@"error" }) catch return error.InvalidBranchCommand;
    defer parsed.deinit();
    const value = parsed.value;
    if (!std.mem.eql(u8, value.protocol, client.protocol) or value.arguments != .object) return error.InvalidBranchCommand;
    const epoch = try wire.parseDecimal(value.receipt_epoch);
    if (epoch == 0) return error.InvalidReceiptEpoch;
    const branch = try wire.parseDecimal(value.branch_id);
    if (!contracts.isDataBranch(branch)) return error.InvalidBranch;
    _ = try wire.parseDecimal(value.expected_head);
    const args = value.arguments.object;
    const target = if (std.mem.eql(u8, value.operation, "fork")) blk: {
        if (args.count() != 1) return error.InvalidBranchCommand;
        const target = try wire.parseDecimal(try string(args, "target_branch_id"));
        if (target < contracts.first_user_branch or target == branch) return error.InvalidBranch;
        break :blk target;
    } else if (std.mem.eql(u8, value.operation, "drop")) blk: {
        if (args.count() != 0 or branch < contracts.first_user_branch) return error.InvalidBranchCommand;
        break :blk branch;
    } else return error.InvalidBranchCommand;
    return .{ .receipt_epoch = epoch, .store = try wire.parseRequestId(value.store_id), .source = branch, .request = try wire.parseRequestId(value.request_id), .receipt_branch = target };
}
/// Strict version-three parser shared by durable recovery and receipt checking.
pub fn fromBranchBody(a: Allocator, store: [16]u8, raw: []const u8) !Command {
    const identity = try branchIdentity(raw);
    if (!std.mem.eql(u8, &store, &identity.store)) return error.StoreIdentityMismatch;
    return .{ .receipt_epoch = identity.receipt_epoch, .store_id = store, .branch_id = identity.source, .request_id = identity.request, .body = try a.dupe(u8, raw), .pending_version = 3 };
}
pub const MergeChoice = enum { base, source, target };
pub const MergeResolution = struct { id: []const u8, choice: MergeChoice };
pub const max_merge_bytes = 64 * 1024;
fn validateMerge(target: u64, source: u64, collection: []const u8, resolutions: []const MergeResolution) !void {
    if (!contracts.isDataBranch(target) or !contracts.isDataBranch(source) or source == target) return error.InvalidBranch;
    try document.validateAddress(collection, "merge");
    if (resolutions.len > 128) return error.InvalidResolution;
    for (resolutions, 0..) |resolution, index| {
        try document.validateAddress(collection, resolution.id);
        for (resolutions[0..index]) |previous| if (std.mem.eql(u8, previous.id, resolution.id)) return error.InvalidResolution;
    }
}
/// Saves the supplied plan and heads verbatim in meaning; conflict membership
/// and current authorization remain service decisions.
pub fn prepareMerge(a: Allocator, stamp: contracts.ViewStamp, request_id: ReceiptIdentity, source_branch_id: u64, source_head: u64, collection: []const u8, plan_hash: [32]u8, resolutions: []const MergeResolution) !Command {
    try validateMerge(stamp.branch_id, source_branch_id, collection, resolutions);
    var source_buffer: [20]u8 = undefined;
    var head_buffer: [20]u8 = undefined;
    var command = try prepared(a, stamp, request_id, "merge", .{ .source_branch_id = try std.fmt.bufPrint(&source_buffer, "{d}", .{source_branch_id}), .source_head = try std.fmt.bufPrint(&head_buffer, "{d}", .{source_head}), .collection = collection, .plan_hash = &std.fmt.bytesToHex(plan_hash, .lower), .resolutions = resolutions });
    errdefer command.deinit(a);
    if (command.body.len > max_merge_bytes) return error.InvalidMergeCommand;
    command.pending_version = 4;
    return command;
}
fn mergeIdentity(raw: []const u8) !BranchIdentity {
    if (raw.len > max_merge_bytes) return error.InvalidMergeCommand;
    var storage: [256 * 1024]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    const Envelope = struct { protocol: []const u8, store_id: []const u8, receipt_epoch: []const u8, request_id: []const u8, branch_id: []const u8, expected_head: []const u8, operation: []const u8, arguments: struct { source_branch_id: []const u8, source_head: []const u8, collection: []const u8, plan_hash: []const u8, resolutions: []const struct { id: []const u8, choice: []const u8 } } };
    var parsed = std.json.parseFromSlice(Envelope, fixed.allocator(), raw, .{ .duplicate_field_behavior = .@"error" }) catch return error.InvalidMergeCommand;
    defer parsed.deinit();
    const value = parsed.value;
    if (!std.mem.eql(u8, value.protocol, client.protocol) or !std.mem.eql(u8, value.operation, "merge")) return error.InvalidMergeCommand;
    const epoch = try wire.parseDecimal(value.receipt_epoch);
    if (epoch == 0) return error.InvalidReceiptEpoch;
    const target = try wire.parseDecimal(value.branch_id);
    const source = try wire.parseDecimal(value.arguments.source_branch_id);
    _ = try wire.parseDecimal(value.expected_head);
    _ = try wire.parseDecimal(value.arguments.source_head);
    const hash = value.arguments.plan_hash;
    if (hash.len != 64) return error.InvalidMergeCommand;
    for (hash) |byte| if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'))) return error.InvalidMergeCommand;
    if (value.arguments.resolutions.len > 128) return error.InvalidResolution;
    var resolutions: [128]MergeResolution = undefined;
    for (value.arguments.resolutions, 0..) |resolution, index| resolutions[index] = .{ .id = resolution.id, .choice = std.meta.stringToEnum(MergeChoice, resolution.choice) orelse return error.InvalidResolution };
    try validateMerge(target, source, value.arguments.collection, resolutions[0..value.arguments.resolutions.len]);
    return .{ .receipt_epoch = epoch, .store = try wire.parseRequestId(value.store_id), .source = target, .request = try wire.parseRequestId(value.request_id), .receipt_branch = target };
}
pub fn fromMergeBody(a: Allocator, store: [16]u8, raw: []const u8) !Command {
    const identity = try mergeIdentity(raw);
    if (!std.mem.eql(u8, &store, &identity.store)) return error.StoreIdentityMismatch;
    return .{ .receipt_epoch = identity.receipt_epoch, .store_id = store, .branch_id = identity.source, .request_id = identity.request, .body = try a.dupe(u8, raw), .pending_version = 4 };
}

pub fn receiptBranch(command: *const Command) !u64 {
    if (command.pending_version == 6 or command.pending_version == 7 or command.pending_version == 8) {
        if (command.branch_id != 2) return error.InvalidBranchCommand;
        return 2;
    }
    if (command.pending_version == 5) {
        if (command.branch_id != 1) return error.InvalidBranchCommand;
        return 1;
    }
    if (command.principal != .owner) return error.InvalidBranchCommand;
    if (command.pending_version == 2) return command.branch_id;
    if (command.pending_version != 3 and command.pending_version != 4) return error.InvalidBranchCommand;
    const identity = if (command.pending_version == 4) try mergeIdentity(command.body) else try branchIdentity(command.body);
    if (!std.mem.eql(u8, &identity.store, &command.store_id) or !std.mem.eql(u8, &identity.request, &command.request_id) or identity.source != command.branch_id or identity.receipt_epoch != command.receipt_epoch) return error.InvalidBranchCommand;
    return identity.receipt_branch;
}

pub fn receipt(command: *const Command, response: *const client.Response) !Receipt {
    const request = std.fmt.bytesToHex(command.request_id, .lower);
    if (!std.mem.eql(u8, response.request_id, &request)) return error.ResponseIdentityMismatch;
    if (!response.ok) return error.ServiceRejected;
    const root = response.parsed.value;
    if (root != .object) return error.InvalidReceipt;
    if (!std.mem.eql(u8, try string(root.object, "request_id"), &request)) return error.ResponseIdentityMismatch;
    const value = root.object.get("receipt") orelse return error.InvalidReceipt;
    if (value != .object or value.object.count() != 8) return error.InvalidReceipt;
    const obj = value.object;
    if (try wire.parseDecimal(try string(obj, "receipt_epoch")) != command.receipt_epoch) return error.ReceiptEpochMismatch;
    if (!std.mem.eql(u8, &(try wire.parseRequestId(try string(obj, "store_id"))), &command.store_id)) return error.StoreIdentityMismatch;
    if (!std.mem.eql(u8, try string(obj, "request_id"), &request)) return error.ResponseIdentityMismatch;
    const branch = try wire.parseDecimal(try string(obj, "branch_id"));
    if (branch != try receiptBranch(command)) return error.BranchIdentityMismatch;
    for ([_][]const u8{ "logical_request_hash", "engine_command_hash" }) |key| {
        const hash = try string(obj, key);
        if (hash.len != 64) return error.InvalidReceipt;
        for (hash) |byte| if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'))) return error.InvalidReceipt;
    }
    const result = root.object.get("result") orelse return error.InvalidReceipt;
    if (result != .object or result.object.count() != 1) return error.InvalidReceipt;
    const replayed = result.object.get("replayed") orelse return error.InvalidReceipt;
    if (replayed != .bool) return error.InvalidReceipt;
    return .{ .request_id = command.request_id, .branch_id = branch, .committed_head = try wire.parseDecimal(try string(obj, "committed_head")), .durable_position = try wire.parseDecimal(try string(obj, "durable_position")), .replayed = replayed.bool };
}
fn string(obj: std.json.ObjectMap, key: []const u8) ![]const u8 {
    const v = obj.get(key) orelse return error.InvalidReceipt;
    return if (v == .string) v.string else error.InvalidReceipt;
}

test "mergeIdentity over max_merge_bytes returns InvalidMergeCommand" {
    const allocator = std.testing.allocator;
    const large_len = max_merge_bytes + 1;
    const raw = try allocator.alloc(u8, large_len);
    defer allocator.free(raw);
    @memset(raw, 'a');
    try std.testing.expectError(error.InvalidMergeCommand, mergeIdentity(raw));
}

test "validateMerge rejects invalid target source or equal branches" {
    const invalid_branch: u64 = 0;
    const valid_target: u64 = contracts.first_user_branch;
    const valid_source: u64 = contracts.first_user_branch + 1;
    const empty_resolutions: []const MergeResolution = &.{};

    try std.testing.expectError(error.InvalidBranch, validateMerge(invalid_branch, valid_source, "items", empty_resolutions));
    try std.testing.expectError(error.InvalidBranch, validateMerge(valid_target, invalid_branch, "items", empty_resolutions));
    try std.testing.expectError(error.InvalidBranch, validateMerge(valid_target, valid_target, "items", empty_resolutions));

    if (contracts.isDataBranch(valid_target) and contracts.isDataBranch(valid_source)) {
        try validateMerge(valid_target, valid_source, "items", empty_resolutions);
    }
}
