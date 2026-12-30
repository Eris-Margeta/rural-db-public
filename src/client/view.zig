//! Owned, bounded conversion from service query replies to native lens records.
const std = @import("std");
const client = @import("client.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const document = @import("../model/document.zig");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

pub const Snapshot = struct {
    // Pure decode has no admission discovery; only an authenticated async load fills this.
    receipt_epoch: ?u64 = null,
    stamp: contracts.ViewStamp,
    records: [][]u8,
    schema_json: ?[]u8 = null,
    schema_error: ?[]const u8 = null,
    pub fn deinit(self: *Snapshot, a: Allocator) void {
        for (self.records) |record| a.free(record);
        a.free(self.records);
        if (self.schema_json) |bytes| a.free(bytes);
    }
};

pub fn load(a: Allocator, io: std.Io, directory: []const u8, expected_store: ?[16]u8, branch: u64, collection: []const u8) !Snapshot {
    const Session = @import("session.zig").Session;
    const session = try Session.load(a, io, directory);
    if (expected_store) |expected| if (!std.mem.eql(u8, &expected, &session.descriptor.store_id)) return error.StoreIdentityMismatch;
    const receipt_epoch = try session.currentReceiptEpoch(a, io);
    try document.validateAddress(collection, "query");
    var identity: [16]u8 = undefined;
    try io.randomSecure(&identity);
    const request_id = std.fmt.bytesToHex(identity, .lower);
    const branch_text = try std.fmt.allocPrint(a, "{d}", .{branch});
    defer a.free(branch_text);
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &request_id, .branch_id = branch_text, .operation = "list", .arguments = .{ .collection = collection, .limit = "50" } }, .{});
    defer a.free(raw);
    var response = try session.send(a, io, .query, raw, 10_000);
    defer response.deinit();
    var result = try decode(a, &response, session.descriptor.store_id, branch, collection);
    errdefer result.deinit(a);
    loadSchema(a, io, &session, branch, collection, &result) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => return err,
        else => result.schema_error = "Schema unavailable or does not match records; editing disabled.",
    };
    result.receipt_epoch = receipt_epoch;
    return result;
}

fn loadSchema(a: Allocator, io: std.Io, session: *const @import("session.zig").Session, branch: u64, collection: []const u8, snapshot: *Snapshot) !void {
    var identity: [16]u8 = undefined;
    try io.randomSecure(&identity);
    const request = std.fmt.bytesToHex(identity, .lower);
    var branch_buf: [20]u8 = undefined;
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &request, .branch_id = try std.fmt.bufPrint(&branch_buf, "{d}", .{branch}), .operation = "get_schema", .arguments = .{ .collection = collection } }, .{});
    defer a.free(raw);
    var response = try session.send(a, io, .query, raw, 10_000);
    defer response.deinit();
    if (!response.ok) return error.SchemaUnavailable;
    _ = try decodeStamp(&response, snapshot.stamp.store_id, snapshot.stamp.branch_id);
    const root = try object(response.parsed.value);
    const encoded = try std.json.Stringify.valueAlloc(a, try field(root, "result"), .{});
    defer a.free(encoded);
    try attachSchema(a, snapshot, encoded);
}

/// Canonical owned schema bytes attach only after every retained record agrees.
/// Under expand-only evolution, older records (1 <= schema_version <= definition.version)
/// remain compatible with the active definition.
pub fn attachSchema(a: Allocator, snapshot: *Snapshot, encoded: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const catalog = @import("../model/catalog.zig");
    const definition = try catalog.decode(arena.allocator(), encoded);
    for (snapshot.records) |record| {
        const decoded = try document.decode(arena.allocator(), record);
        if (!std.mem.eql(u8, decoded.header.schema_id, definition.id) or decoded.header.schema_version == 0 or decoded.header.schema_version > definition.version) return error.SchemaIdentityMismatch;
    }
    const owned = try catalog.encode(a, definition);
    if (snapshot.schema_json) |old| a.free(old);
    snapshot.schema_json = owned;
    snapshot.schema_error = null;
}

/// Shared strict view identity for owned document and relation responses.
pub fn decodeStamp(response: *const client.Response, expected_store: [16]u8, branch: u64) !contracts.ViewStamp {
    if (!response.ok) return error.ServiceRejected;
    const root = try object(response.parsed.value);
    const view = try object(try field(root, "view"));
    if (view.count() != 7) return error.InvalidView;
    const stamp: contracts.ViewStamp = .{
        .store_id = try wire.parseRequestId(try string(view, "store_id")),
        .branch_id = try decimal(view, "branch_id"),
        .snapshot = try decimal(view, "snapshot"),
        .schema_version = try decimal(view, "schema_version"),
        .metric_version = try decimal(view, "metric_version"),
        .authority_epoch = try decimal(view, "authority_epoch"),
        .coverage_position = try decimal(view, "coverage_position"),
    };
    if (!std.mem.eql(u8, &stamp.store_id, &expected_store)) return error.StoreIdentityMismatch;
    if (stamp.branch_id != branch) return error.BranchIdentityMismatch;
    if (stamp.schema_version == 0 or stamp.authority_epoch != try decimal(root, "delivery_authority_epoch")) return error.InvalidView;
    return stamp;
}

pub fn decode(a: Allocator, response: *const client.Response, expected_store: [16]u8, branch: u64, collection: []const u8) !Snapshot {
    if (!response.ok) return error.ServiceRejected;
    try document.validateAddress(collection, "query");
    const root = try object(response.parsed.value);
    const stamp = try decodeStamp(response, expected_store, branch);
    const result = try field(root, "result");
    if (result != .array) return error.InvalidView;
    if (result.array.items.len > 200) return error.ViewTooLarge;
    const records = try a.alloc([]u8, result.array.items.len);
    var initialized: usize = 0;
    errdefer {
        for (records[0..initialized]) |record| a.free(record);
        a.free(records);
    }
    var total: usize = 0;
    for (result.array.items, 0..) |row, index| {
        const obj = try object(row);
        if (obj.count() != 11) return error.InvalidView;
        const id = try string(obj, "id");
        try document.validateAddress(collection, id);
        if (!std.mem.eql(u8, try string(obj, "collection"), collection)) return error.CollectionIdentityMismatch;
        const schema_id = try string(obj, "schema_id");
        try wire.validateIdentifier(schema_id);
        const owner = try string(obj, "owner_id");
        const scope = try string(obj, "scope_id");
        try wire.validateIdentifier(owner);
        try wire.validateIdentifier(scope);
        const revision = try decimal(obj, "revision");
        const schema_version = try decimal(obj, "schema_version");
        if (revision == 0 or schema_version == 0) return error.InvalidView;
        const deleted = try field(obj, "deleted");
        if (deleted != .bool or deleted.bool) return error.InvalidView;
        // Duplicate identities cannot form an unambiguous selection model.
        for (result.array.items[0..index]) |previous| if (std.mem.eql(u8, id, try string(try object(previous), "id"))) return error.DuplicateIdentity;
        records[index] = try document.encode(a, .{ .id = id, .collection = collection, .schema_id = schema_id, .schema_version = schema_version, .revision = revision, .owner_id = owner, .scope_id = scope, .semantics = try field(obj, "semantics"), .provenance = try field(obj, "provenance") }, try field(obj, "body"));
        initialized += 1;
        total += records[index].len;
        if (total > 1024 * 1024) return error.ViewTooLarge;
    }
    return .{ .stamp = stamp, .records = records };
}
fn object(value: Value) !std.json.ObjectMap {
    return if (value == .object) value.object else error.InvalidView;
}
fn field(obj: std.json.ObjectMap, name: []const u8) !Value {
    return obj.get(name) orelse error.InvalidView;
}
fn string(obj: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const value = try field(obj, name);
    return if (value == .string) value.string else error.InvalidView;
}
fn decimal(obj: std.json.ObjectMap, name: []const u8) !u64 {
    return wire.parseDecimal(try string(obj, name));
}
