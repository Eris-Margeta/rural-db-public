//! D18: ordinary Application content manifests + local file custody.
//! Large bytes stay outside ≤64 KiB document envelopes. Runtime port seams
//! are not expanded here (no application.zig lease).
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Status = rural.database.Status;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);
const Sha256 = std.crypto.hash.sha2.Sha256;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

const manifest_schema =
    \\{"collection":"ubi_content_manifests","schema":{"format":"3","id":"ubi.content_manifest","version":"1","fields":[
    \\{"name":"logical_revision","primitive":"string","required":true},
    \\{"name":"content_digest","primitive":"string","required":true},
    \\{"name":"byte_length","primitive":"string","required":true},
    \\{"name":"media_type","primitive":"string","required":true},
    \\{"name":"availability","primitive":"string","required":true},
    \\{"name":"custody_kind","primitive":"string","required":true}
    \\]}}
;

fn raw(app: *App, body: []const u8, query: bool) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = std.testing.io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (query) .query else .command,
        .principal_id = "owner",
        .can_write = true,
    });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}

fn envelope(origin: Status, session_id: [16]u8, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    var buffer: [96]u8 = undefined;
    const expected = if (head) |h|
        try std.fmt.bufPrint(&buffer, ",\"receipt_epoch\":\"{d}\",\"expected_head\":\"{d}\"", .{ origin.receipt_epoch, h })
    else
        "";
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        rural.product_contracts.protocol,
        std.fmt.bytesToHex(origin.store_id, .lower),
        std.fmt.bytesToHex(session_id, .lower),
        std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
        branch,
        expected,
        operation,
        args,
    });
}

fn send(app: *App, origin: Status, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try envelope(origin, app.session_id, id, branch, head, operation, args);
    defer std.testing.allocator.free(bytes);
    return raw(app, bytes, head == null);
}

fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}

fn failure(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try expectField(reply.value.object.get("error").?, "code", code);
}

const FieldMismatch = struct { field: []const u8, expected: []const u8, actual: Value };

fn mismatch(field: []const u8, expected: []const u8, actual: Value) std.json.Formatter(FieldMismatch) {
    return std.json.fmt(FieldMismatch{ .field = field, .expected = expected, .actual = actual }, .{});
}

fn expectField(object: Value, field: []const u8, expected: []const u8) !void {
    try std.testing.expect(object == .object);
    const actual = object.object.get(field) orelse return error.MissingField;
    if (actual != .string or !std.mem.eql(u8, actual.string, expected)) {
        std.debug.print("manifest mismatch {f}\n", .{mismatch(field, expected, actual)});
        return error.TestExpectedEqual;
    }
}

test "manifest field diagnostic quotes hostile text" {
    const hostile = "bad\n\x1b\"";
    try std.testing.expectFmt(
        \\{"field":"key","expected":"value","actual":"bad\n\u001b\""}
    , "{f}", .{mismatch("key", "value", .{ .string = hostile })});
}

fn headOf(reply: Reply) !u64 {
    return try std.fmt.parseInt(u64, reply.value.object.get("receipt").?.object.get("committed_head").?.string, 10);
}

fn digestHex(bytes: []const u8) [64]u8 {
    var hasher = Sha256.init(.{});
    hasher.update(bytes);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return std.fmt.bytesToHex(out, .lower);
}

const Consume = enum { ok, missing, invalid, malformed };

fn consumeManifest(body: Value, custody_root: std.Io.Dir) !Consume {
    const io = std.testing.io;
    const obj = body.object;
    const digest_v = obj.get("content_digest") orelse return .malformed;
    const len_v = obj.get("byte_length") orelse return .malformed;
    const avail_v = obj.get("availability") orelse return .malformed;
    const kind_v = obj.get("custody_kind") orelse return .malformed;
    if (digest_v != .string or len_v != .string or avail_v != .string or kind_v != .string) return .malformed;
    if (!std.mem.eql(u8, kind_v.string, "local_file")) return .invalid;
    const expected_len = std.fmt.parseInt(usize, len_v.string, 10) catch return .malformed;
    if (std.mem.eql(u8, avail_v.string, "missing")) return .missing;
    if (!std.mem.eql(u8, avail_v.string, "published") and !std.mem.eql(u8, avail_v.string, "staged")) return .invalid;

    const bytes = custody_root.readFileAlloc(io, digest_v.string, std.testing.allocator, .limited(max_content_decode_bytes)) catch return .missing;
    defer std.testing.allocator.free(bytes);
    if (bytes.len != expected_len) return .invalid;
    const actual = digestHex(bytes);
    if (!std.mem.eql(u8, digest_v.string, &actual)) return .invalid;
    if (!std.mem.eql(u8, avail_v.string, "published")) return .invalid;
    return .ok;
}

const max_content_decode_bytes: usize = 1048576;

fn createManifestArgs(
    allocator: std.mem.Allocator,
    id: []const u8,
    digest: []const u8,
    byte_length: usize,
    availability: []const u8,
) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{{\"collection\":\"ubi_content_manifests\",\"id\":\"{s}\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"{s}\",\"byte_length\":\"{d}\",\"media_type\":\"text/plain\",\"availability\":\"{s}\",\"custody_kind\":\"local_file\"}}}}",
        .{ id, digest, byte_length, availability },
    );
}

fn publishedBody(reply: Reply, digest: []const u8, length: usize) !Value {
    try ok(reply);
    const result = reply.value.object.get("result").?;
    try expectField(result, "id", "doc-body-1");
    try expectField(result, "revision", "1");
    const body = result.object.get("body").?;
    var length_buffer: [20]u8 = undefined;
    try expectField(body, "content_digest", digest);
    try expectField(body, "byte_length", try std.fmt.bufPrint(&length_buffer, "{d}", .{length}));
    try expectField(body, "logical_revision", "1");
    try expectField(body, "media_type", "text/plain");
    try expectField(body, "availability", "published");
    try expectField(body, "custody_kind", "local_file");
    return body;
}

fn getAfterReopen(dir: std.Io.Dir, origin: Status, args: []const u8) !Reply {
    const io = std.testing.io;
    var db = try Database.open(std.testing.allocator, io, dir, "store", options);
    defer db.close();
    const credentials = try rural.service_profile.Credentials.generate(io);
    var app: App = .{ .database = &db, .session_id = credentials.session_id };
    defer app.deinitLeases();
    return send(&app, origin, 4, 1, null, "get", args);
}

test "D18 published manifest matches local custody reopen and missing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDir(io, "custody", .fromMode(0o700));
    var custody = try tmp.dir.openDir(io, "custody", .{});
    defer custody.close(io);

    const payload = "selected oversized-capable body bytes";
    const digest = digestHex(payload);
    try custody.writeFile(io, .{ .sub_path = &digest, .data = payload });

    const get_args = "{\"collection\":\"ubi_content_manifests\",\"id\":\"doc-body-1\"}";
    const origin = publish: {
        var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        const status = try db.status();
        var app: App = .{ .database = &db, .session_id = .{2} ** 16 };
        defer app.deinitLeases();

        const schema_reply = try send(&app, status, 1, 1, 0, "define_schema", manifest_schema);
        defer schema_reply.deinit();
        try ok(schema_reply);
        const after_schema = try headOf(schema_reply);

        const args = try createManifestArgs(std.testing.allocator, "doc-body-1", &digest, payload.len, "published");
        defer std.testing.allocator.free(args);
        const created = try send(&app, status, 2, 1, after_schema, "create", args);
        defer created.deinit();
        try ok(created);

        const got = try send(&app, status, 3, 1, null, "get", get_args);
        defer got.deinit();
        const body = try publishedBody(got, &digest, payload.len);
        try std.testing.expect(try consumeManifest(body, custody) == .ok);
        break :publish status;
    };

    const reopened = try getAfterReopen(tmp.dir, origin, get_args);
    defer reopened.deinit();
    const body = try publishedBody(reopened, &digest, payload.len);
    try std.testing.expect(try consumeManifest(body, custody) == .ok);

    // Truncate custody → invalid on consume.
    try custody.deleteFile(io, &digest);
    try custody.writeFile(io, .{ .sub_path = &digest, .data = payload[0 .. payload.len - 1] });
    try std.testing.expect(try consumeManifest(body, custody) == .invalid);

    // Missing custody file → missing.
    try custody.deleteFile(io, &digest);
    try std.testing.expect(try consumeManifest(body, custody) == .missing);

    const without_bytes = try getAfterReopen(tmp.dir, origin, get_args);
    defer without_bytes.deinit();
    const still_published = try publishedBody(without_bytes, &digest, payload.len);
    try std.testing.expect(try consumeManifest(still_published, custody) == .missing);
}

test "D18 dangling published manifest and explicit missing refuse consume" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDir(io, "custody", .fromMode(0o700));
    var custody = try tmp.dir.openDir(io, "custody", .{});
    defer custody.close(io);

    var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    const origin = try db.status();
    var app: App = .{ .database = &db, .session_id = .{3} ** 16 };
    defer app.deinitLeases();

    const schema_reply = try send(&app, origin, 1, 1, 0, "define_schema", manifest_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const after_schema = try headOf(schema_reply);

    // Dangling artifactId analogue: published manifest with digest and no file.
    const ghost_digest = digestHex("never-staged");
    const ghost_args = try createManifestArgs(std.testing.allocator, "dangling-1", &ghost_digest, 12, "published");
    defer std.testing.allocator.free(ghost_args);
    const ghost = try send(&app, origin, 2, 1, after_schema, "create", ghost_args);
    defer ghost.deinit();
    try ok(ghost);
    const got = try send(&app, origin, 3, 1, null, "get", "{\"collection\":\"ubi_content_manifests\",\"id\":\"dangling-1\"}");
    defer got.deinit();
    try ok(got);
    const dangling_body = got.value.object.get("result").?.object.get("body").?;
    try expectField(dangling_body, "content_digest", &ghost_digest);
    try expectField(dangling_body, "availability", "published");
    try std.testing.expect(try consumeManifest(dangling_body, custody) == .missing);

    // Explicit missing availability.
    const head = try headOf(ghost);
    const missing_args = try createManifestArgs(std.testing.allocator, "missing-1", &ghost_digest, 12, "missing");
    defer std.testing.allocator.free(missing_args);
    const missing = try send(&app, origin, 4, 1, head, "create", missing_args);
    defer missing.deinit();
    try ok(missing);
    const got_missing = try send(&app, origin, 5, 1, null, "get", "{\"collection\":\"ubi_content_manifests\",\"id\":\"missing-1\"}");
    defer got_missing.deinit();
    try ok(got_missing);
    const missing_body = got_missing.value.object.get("result").?.object.get("body").?;
    try expectField(missing_body, "availability", "missing");
    try std.testing.expect(try consumeManifest(missing_body, custody) == .missing);
    // Even if matching bytes arrive locally, the explicit missing state still applies.
    try custody.writeFile(io, .{ .sub_path = &ghost_digest, .data = "never-staged" });
    try std.testing.expect(try consumeManifest(dangling_body, custody) == .ok);
    try std.testing.expect(try consumeManifest(missing_body, custody) == .missing);

    // Protected branch refuse.
    const protected = try send(&app, origin, 6, 2, 2, "create", ghost_args);
    defer protected.deinit();
    try failure(protected, "forbidden");
}

test "D18 refuse oversized inline document body as content substitute" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    const origin = try db.status();
    var app: App = .{ .database = &db, .session_id = .{4} ** 16 };
    defer app.deinitLeases();

    const schema =
        \\{"collection":"notes","schema":{"format":"3","id":"note","version":"1","fields":[{"name":"body","primitive":"string","required":true}]}}
    ;
    const schema_reply = try send(&app, origin, 1, 1, 0, "define_schema", schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const after_schema = try headOf(schema_reply);

    const big = try std.testing.allocator.alloc(u8, 70_000);
    defer std.testing.allocator.free(big);
    @memset(big, 'b');
    const quoted = try std.json.Stringify.valueAlloc(std.testing.allocator, big, .{});
    defer std.testing.allocator.free(quoted);
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"huge\",\"body\":{{\"body\":{s}}}}}", .{quoted});
    defer std.testing.allocator.free(args);
    const reply = try send(&app, origin, 2, 1, after_schema, "create", args);
    defer reply.deinit();
    // ValueTooLong in JSON preflight is reported as invalid_request.
    try failure(reply, "invalid_request");
    const small = try send(&app, origin, 2, 1, after_schema, "create",
        \\{"collection":"notes","id":"huge","body":{"body":"b"}}
    );
    defer small.deinit();
    try ok(small);
}
