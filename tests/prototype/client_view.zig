const std = @import("std");
const rural = @import("rural");
const client = rural.client;
const view = rural.client_view;
const document = rural.document;
const id = "00000000000000000000000000000000";
const row = "{\"id\":\"a\",\"collection\":\"projects\",\"schema_id\":\"project\",\"schema_version\":\"1\",\"revision\":\"2\",\"owner_id\":\"owner\",\"scope_id\":\"projects\",\"body\":{\"title\":\"One\"},\"semantics\":null,\"provenance\":null,\"deleted\":false}";
const row2 = "{\"id\":\"b\",\"collection\":\"projects\",\"schema_id\":\"project\",\"schema_version\":\"1\",\"revision\":\"2\",\"owner_id\":\"owner\",\"scope_id\":\"projects\",\"body\":{\"title\":\"One\"},\"semantics\":null,\"provenance\":null,\"deleted\":false}";
fn fixture(a: std.mem.Allocator) !client.Response {
    const bytes = "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"" ++ id ++ "\",\"ok\":true,\"delivery_authority_epoch\":\"1\",\"view\":{\"store_id\":\"" ++ id ++ "\",\"branch_id\":\"1\",\"snapshot\":\"3\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"1\",\"coverage_position\":\"3\"},\"result\":[" ++ row ++ "," ++ row2 ++ "]}";
    return client.decode(a, bytes, id);
}
fn successful(a: std.mem.Allocator) !void {
    var response = try fixture(a);
    defer response.deinit();
    var snapshot = try view.decode(a, &response, .{0} ** 16, 1, "projects");
    defer snapshot.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), snapshot.records.len);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const decoded = try document.decode(arena.allocator(), snapshot.records[0]);
    try std.testing.expectEqual(@as(u64, 2), decoded.header.revision);
}
test "service view owns canonical records with allocation rollback" {
    try successful(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, successful, .{});
}
test "service view rejects identity and metadata mismatch" {
    const a = std.testing.allocator;
    var response = try fixture(a);
    defer response.deinit();
    try std.testing.expectError(error.StoreIdentityMismatch, view.decode(a, &response, .{1} ** 16, 1, "projects"));
    try std.testing.expectError(error.BranchIdentityMismatch, view.decode(a, &response, .{0} ** 16, 2, "projects"));
    try std.testing.expectError(error.CollectionIdentityMismatch, view.decode(a, &response, .{0} ** 16, 1, "tasks"));
    const root = &response.parsed.value.object;
    root.getPtr("delivery_authority_epoch").?.* = .{ .string = "2" };
    try std.testing.expectError(error.InvalidView, view.decode(a, &response, .{0} ** 16, 1, "projects"));
}
test "service view rejects malformed rows and noncanonical numbers" {
    const a = std.testing.allocator;
    var response = try fixture(a);
    defer response.deinit();
    const rows = &response.parsed.value.object.getPtr("result").?.array;
    const first = &rows.items[0].object;
    const revision = first.getPtr("revision").?;
    const saved = revision.*;
    revision.* = .{ .string = "02" };
    try std.testing.expectError(error.InvalidDecimal, view.decode(a, &response, .{0} ** 16, 1, "projects"));
    revision.* = saved;
    const body = first.getPtr("body").?;
    const old_body = body.*;
    body.* = .null;
    try std.testing.expectError(error.InvalidDocument, view.decode(a, &response, .{0} ** 16, 1, "projects"));
    body.* = old_body;
    rows.items[1].object.getPtr("id").?.* = .{ .string = "a" };
    try std.testing.expectError(error.DuplicateIdentity, view.decode(a, &response, .{0} ** 16, 1, "projects"));
}

fn schemaAttachment(a: std.mem.Allocator) !void {
    var response = try fixture(a);
    defer response.deinit();
    var snapshot = try view.decode(a, &response, @splat(0), 1, "projects");
    defer snapshot.deinit(a);
    try view.attachSchema(a, &snapshot, "{\"format\":\"3\",\"id\":\"project\",\"version\":\"1\",\"fields\":[]}");
    try std.testing.expect(snapshot.schema_json != null);
    try std.testing.expect(snapshot.schema_error == null);
}
test "view schema attachment checks every record and preserves ownership on failure" {
    try schemaAttachment(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, schemaAttachment, .{});
}

test "view schema mismatch preserves prior attached schema" {
    const a = std.testing.allocator;
    var response = try fixture(a);
    defer response.deinit();
    var snapshot = try view.decode(a, &response, @splat(0), 1, "projects");
    defer snapshot.deinit(a);
    try view.attachSchema(a, &snapshot, "{\"format\":\"3\",\"id\":\"project\",\"version\":\"1\",\"fields\":[]}");
    try std.testing.expectError(error.SchemaIdentityMismatch, view.attachSchema(a, &snapshot, "{\"format\":\"3\",\"id\":\"other\",\"version\":\"1\",\"fields\":[]}"));
    try std.testing.expect(std.mem.indexOf(u8, snapshot.schema_json.?, "project") != null);
}
