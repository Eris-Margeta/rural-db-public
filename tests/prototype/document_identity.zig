const std = @import("std");
const rural = @import("rural");
const document = rural.document;

test "document identity escapes separator independently" {
    const first = try document.key(std.testing.allocator, "a/b", "c");
    defer std.testing.allocator.free(first);
    const second = try document.key(std.testing.allocator, "a", "b/c");
    defer std.testing.allocator.free(second);
    try std.testing.expectEqualStrings("document/a%2Fb/c", first);
    try std.testing.expectEqualStrings("document/a/b%2Fc", second);
    try std.testing.expect(!std.mem.eql(u8, first, second));
}
test "document identity keeps ordinary addresses and rejects percent" {
    const key = try document.key(std.testing.allocator, "notes", "task-1");
    defer std.testing.allocator.free(key);
    try std.testing.expectEqualStrings("document/notes/task-1", key);
    try std.testing.expectError(error.InvalidIdentifier, document.key(std.testing.allocator, "a%2Fb", "c"));
    try std.testing.expectError(error.InvalidIdentifier, document.key(std.testing.allocator, "a", "b%2Fc"));
}
test "document identity bounds identifiers before escape expansion" {
    const maximum = [_]u8{'/'} ** 160;
    const key = try document.key(std.testing.allocator, &maximum, &maximum);
    defer std.testing.allocator.free(key);
    try std.testing.expectEqual(@as(usize, "document/".len + 480 + 1 + 480), key.len);
    const oversized = [_]u8{'a'} ** 161;
    try std.testing.expectError(error.InvalidIdentifier, document.key(std.testing.allocator, &oversized, "b"));
    try std.testing.expectError(error.InvalidIdentifier, document.key(std.testing.allocator, "a", &oversized));
}
fn allocation(allocator: std.mem.Allocator) !void {
    const key = try document.key(allocator, "a/b", "c/d");
    defer allocator.free(key);
    try std.testing.expectEqualStrings("document/a%2Fb/c%2Fd", key);
}
test "document identity key allocation releases every failed allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocation, .{});
}

const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1024 * 1024 } };
fn write(request_id: u8, head: u64, collection: []const u8, id: []const u8, body: []const u8) rural.documents.Write {
    return .{ .request_id = .{request_id} ** 16, .branch_id = 1, .expected_head = head, .collection = collection, .id = id, .schema = .{ .id = "note", .version = 1, .fields = &.{.{ .name = "title", .primitive = .string }} }, .owner_id = "owner", .scope_id = "scope", .body_json = body };
}
fn expectTitle(db: *rural.database.Database, collection: []const u8, id: []const u8, title: []const u8) !void {
    const bytes = (try rural.documents.get(std.testing.allocator, db, 1, collection, id)).?;
    defer std.testing.allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings(collection, parsed.value.object.get("collection").?.string);
    try std.testing.expectEqualStrings(id, parsed.value.object.get("id").?.string);
    try std.testing.expectEqualStrings(title, parsed.value.object.get("body").?.object.get("title").?.string);
}
test "document identity slash addresses coexist through replace and reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        _ = try rural.documents.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, "a/b", "c", "{\"title\":\"first\"}"));
        _ = try rural.documents.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(2, 1, "a", "b/c", "{\"title\":\"second\"}"));
        var replacement = write(3, 2, "a", "b/c", "{\"title\":\"changed\"}");
        replacement.expected_revision = 1;
        _ = try rural.documents.replace(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, replacement);
        try expectTitle(&db, "a/b", "c", "first");
        try expectTitle(&db, "a", "b/c", "changed");
    }
    var reopened = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer reopened.close();
    try expectTitle(&reopened, "a/b", "c", "first");
    try expectTitle(&reopened, "a", "b/c", "changed");
}
test "document identity mismatched stored envelope rejects get and replace" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    const encoded = "{\"id\":\"other\",\"collection\":\"notes\",\"schema_id\":\"note\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"scope\",\"deleted\":false,\"body\":{\"title\":\"old\"}}";
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "document/notes/requested", .value = encoded } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{9} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    if (rural.documents.get(std.testing.allocator, &db, 1, "notes", "requested")) |bytes| {
        if (bytes) |value| std.testing.allocator.free(value);
        return error.TestUnexpectedResult;
    } else |err| try std.testing.expectEqual(error.DocumentIdentityMismatch, err);
    var replacement = write(10, 1, "notes", "requested", "{\"title\":\"new\"}");
    replacement.expected_revision = 1;
    try std.testing.expectError(error.DocumentIdentityMismatch, rural.documents.replace(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, replacement));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

test "document identity mismatched stored envelope rejects replacement independently" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    const encoded = "{\"id\":\"other\",\"collection\":\"notes\",\"schema_id\":\"note\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"scope\",\"deleted\":false,\"body\":{\"title\":\"old\"}}";
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "document/notes/requested", .value = encoded } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{9} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    var replacement = write(10, 1, "notes", "requested", "{\"title\":\"new\"}");
    replacement.expected_revision = 1;
    try std.testing.expectError(error.DocumentIdentityMismatch, rural.documents.replace(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, replacement));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

fn keyValidation(a: std.mem.Allocator) !void {
    const encoded = try document.key(a, "a/b", "c/d");
    defer a.free(encoded);
    try document.validateKey(a, encoded);
}
test "canonical document key validation roundtrips escaped addresses with OOM rollback" {
    try keyValidation(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, keyValidation, .{});
}
test "canonical document key validation rejects aliases extra separators and protected addresses" {
    for ([_][]const u8{ "document/a/b/c", "document/a%2fb/c", "document/a%25b/c", "document/a%20b/c", "other/a/b", "document//b" }) |encoded| {
        if (document.validateKey(std.testing.allocator, encoded)) |_| return error.TestUnexpectedResult else |_| {}
    }
    try std.testing.expectError(error.ReservedNamespace, document.validateKey(std.testing.allocator, "document/ledger/a"));
}

const borrowed_envelope =
    \\{"id":"entry","collection":"notes","schema_id":"s","schema_version":18446744073709551615,"revision":0,"owner_id":"o","scope_id":"p","deleted":false,"body":{"plain":"é","escaped":"a\tb","number":-0.125e+2,"nested":{"unknown":[null,true,9223372036854775808]}}}
;

fn compareBorrowed(bytes: []const u8) !void {
    var owned_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer owned_arena.deinit();
    var borrowed_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer borrowed_arena.deinit();
    const owned = try document.decode(owned_arena.allocator(), bytes);
    const candidate = try document.decodeBorrowed(borrowed_arena.allocator(), bytes);
    const owned_json = try std.json.Stringify.valueAlloc(std.testing.allocator, owned.value, .{});
    defer std.testing.allocator.free(owned_json);
    const candidate_json = try std.json.Stringify.valueAlloc(std.testing.allocator, candidate.value, .{});
    defer std.testing.allocator.free(candidate_json);
    try std.testing.expectEqualStrings(owned_json, candidate_json);
    try std.testing.expectEqualStrings(owned.header.id, candidate.header.id);
    try std.testing.expectEqualStrings(owned.header.collection, candidate.header.collection);
    try std.testing.expectEqual(owned.header.schema_version, candidate.header.schema_version);
    try std.testing.expectEqual(owned.header.revision, candidate.header.revision);
    try std.testing.expectEqual(owned.header.deleted, candidate.header.deleted);
}

fn compareBorrowedError(bytes: []const u8) !void {
    var owned_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer owned_arena.deinit();
    var borrowed_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer borrowed_arena.deinit();
    const owned = document.decode(owned_arena.allocator(), bytes);
    const candidate = document.decodeBorrowed(borrowed_arena.allocator(), bytes);
    if (owned) |_| return error.OwnedUnexpectedSuccess else |owned_error| {
        if (candidate) |_| return error.BorrowedUnexpectedSuccess else |candidate_error| {
            try std.testing.expectEqualStrings(@errorName(owned_error), @errorName(candidate_error));
        }
    }
}

test "borrowed document decoder preserves complete envelope and value semantics" {
    try compareBorrowed(borrowed_envelope);
    try compareBorrowed(
        \\{"id":"entry","collection":"notes","schema_id":"s","schema_version":1,"revision":0,"owner_id":"o","scope_id":"p","deleted":false,"semantics":{"future":[{"flag":true}]},"provenance":"unknown","body":{"key\u0020space":"a\nb","array":[1,2,3]}}
    );
    const input = try std.testing.allocator.dupe(u8, borrowed_envelope);
    defer std.testing.allocator.free(input);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try document.decodeBorrowed(arena.allocator(), input);
    const id_at = std.mem.indexOf(u8, input, "entry") orelse return error.MissingFixture;
    try std.testing.expectEqual(@intFromPtr(input.ptr + id_at), @intFromPtr(parsed.header.id.ptr));
    const body = parsed.body.object;
    const number = body.get("number") orelse return error.MissingFixture;
    const number_at = std.mem.indexOf(u8, input, "-0.125e+2") orelse return error.MissingFixture;
    try std.testing.expectEqual(@intFromPtr(input.ptr + number_at), @intFromPtr(number.number_string.ptr));
    const escaped = body.get("escaped") orelse return error.MissingFixture;
    try std.testing.expectEqualStrings("a\tb", escaped.string);
    const escaped_ptr = @intFromPtr(escaped.string.ptr);
    const source_ptr = @intFromPtr(input.ptr);
    try std.testing.expect(escaped_ptr < source_ptr or escaped_ptr >= source_ptr + input.len);
}

test "borrowed document decoder matches malformed duplicate bound and envelope error order" {
    const invalid = [_][]const u8{
        "{\"body\":{},\"body\":{}}",
        "{\"body\":{\"x\":1,\"\\u0078\":2}}",
        "{\"body\":", "{\"body\":[]}", "{\"body\":{}}",
        "{\"body\":{},\"id\":false}", "{} {}",
        "{\"body\":{\"n\":01}}", "{\"body\":{\"n\":1e}}",
        "{\"id\":\"entry\",\"collection\":\"notes\",\"schema_id\":\"s\",\"schema_version\":18446744073709551616,\"revision\":0,\"owner_id\":\"o\",\"scope_id\":\"p\",\"deleted\":false,\"body\":{}}",
        "{\"id\":\"entry\",\"collection\":\"notes\",\"schema_id\":\"s\",\"schema_version\":-1,\"revision\":0,\"owner_id\":\"o\",\"scope_id\":\"p\",\"deleted\":false,\"body\":{}}",
        "{\"body\":{\"bad\":\"\xC0\xAF\"}}",
        "{\"body\":{\"bad\":\"\\uD800\"}}",
    };
    for (invalid) |bytes| try compareBorrowedError(bytes);
    for (0..borrowed_envelope.len) |length| try compareBorrowedError(borrowed_envelope[0..length]);
    const oversized = try std.testing.allocator.alloc(u8, document.max_document_bytes + 1);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, ' ');
    try std.testing.expectError(error.DocumentTooLarge, document.decodeBorrowed(std.testing.allocator, oversized));
    try compareBorrowedError(oversized);
    const exact = try std.testing.allocator.alloc(u8, document.max_document_bytes);
    defer std.testing.allocator.free(exact);
    @memcpy(exact[0..borrowed_envelope.len], borrowed_envelope);
    @memset(exact[borrowed_envelope.len..], ' ');
    try compareBorrowed(exact);
    var precedence_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer precedence_arena.deinit();
    try std.testing.expectError(error.InvalidDocument, document.decodeBorrowed(precedence_arena.allocator(), "{\"body\":[],\"id\":false}"));
    try std.testing.expectError(error.DuplicateField, document.decodeBorrowed(precedence_arena.allocator(), "{\"body\":[],\"body\":{}}"));
}

fn borrowedDecodeAllocation(a: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    _ = try document.decodeBorrowed(arena.allocator(), borrowed_envelope);
}

test "borrowed document decoder rolls back every failed arena allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, borrowedDecodeAllocation, .{});
}
