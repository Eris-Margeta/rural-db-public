//! Literal response bounds; actual control/feed schedules share this root.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
test "native response prewalk admits derived18 and defensive21 but refuses22 before encoding" {
    var arrays: [22]std.array_list.Managed(std.json.Value) = undefined;
    for (&arrays) |*array| array.* = .init(a);
    defer for (&arrays) |*array| array.deinit();
    var value: std.json.Value = .{ .integer = 7 };
    for (&arrays, 0..) |*array, index| {
        try array.append(value);
        value = .{ .array = array.* };
        if (index == 17) try rural.service_application.checkNativeResponseValue(value, 21);
        if (index == 20) try rural.service_application.checkNativeResponseValue(value, 21);
    }
    try std.testing.expectError(error.TooDeep, rural.service_application.checkNativeResponseValue(value, 21));
}

const App = rural.service_application.Application;
fn control(app: *App, epoch: u64, identity: u8, can_control: bool, expected: u64, floor: u64) !std.json.Parsed(std.json.Value) {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const status = try app.database.status();
    const body = try std.fmt.allocPrint(arena.allocator(),
        "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"receipt_rotate\",\"arguments\":{{\"expected_active\":\"{d}\",\"new_floor\":\"{d}\"}}}}",
        .{ std.fmt.bytesToHex(status.store_id, .lower), epoch, std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{identity} ** 16, .lower), expected, floor });
    const raw = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = app.database.io, .body = body, .route = .command,
        .principal_id = "owner", .can_write = true, .can_control_receipts = can_control,
        .deadline = std.Io.Clock.Timestamp.now(app.database.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }) });
    return std.json.parseFromSlice(std.json.Value, a, raw.body, .{ .allocate = .alloc_always });
}
fn expectCode(reply: *const std.json.Parsed(std.json.Value), code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
}
test "native public canonical receipt control authorizes replay before expected epoch CAS" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDir(io, "native", .fromMode(0o700));
    var db = try rural.database.Database.openNative(a, io, tmp.dir, "native", .{ .mode = .create,
        .store_id = .{21} ** 16, .incarnation = .{22} ** 16, .receipt_cap = 2,
        .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024 });
    var db_live = true;
    defer if (db_live) db.closeChecked() catch {};
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{23} ** 16 }; defer app.deinitLeases();
    const full = try db.status();
    try std.testing.expectEqual(@as(usize, 2), full.receipts);
    try std.testing.expectError(error.ReceiptCapacity, db.receipt(full.store_id, 1, .{79} ** 16, full.context));
    var denied = try control(&app, 1, 80, false, 1, 1); defer denied.deinit();
    try expectCode(&denied, "forbidden");
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
    var first = try control(&app, 1, 80, true, 1, 1); defer first.deinit();
    try std.testing.expect(first.value.object.get("ok").?.bool);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).receipt_epoch);
    var replay = try control(&app, 1, 80, true, 1, 1); defer replay.deinit();
    try std.testing.expect(replay.value.object.get("ok").?.bool);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
    var revoked = try control(&app, 1, 80, false, 1, 1); defer revoked.deinit();
    try expectCode(&revoked, "forbidden");
    var sealed = try control(&app, 1, 81, true, 1, 1); defer sealed.deinit();
    try expectCode(&sealed, "sealed_receipt_epoch");
    var retired = try control(&app, 2, 82, true, 2, 2); defer retired.deinit();
    try std.testing.expect(retired.value.object.get("ok").?.bool);
    var expired = try control(&app, 1, 80, true, 1, 1); defer expired.deinit();
    try expectCode(&expired, "receipt_expired_unknown_outcome");
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);
    app.deinitLeases();
    db_live = false;
    try db.closeChecked();
    db = try rural.database.Database.openNative(a, io, tmp.dir, "native", .{ .mode = .existing,
        .store_id = .{21} ** 16, .incarnation = .{22} ** 16, .receipt_cap = 2,
        .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024 });
    db_live = true;
    var recovered = try control(&app, 2, 82, true, 2, 2); defer recovered.deinit();
    try std.testing.expect(recovered.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);
}

test "server discovery preserves exact maximum u64 receipt identities as decimal strings" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 var db=try rural.database.Database.open(a,io,tmp.dir,"numeric",.{ .state=.{ .max_receipts=1024 },.journal=.{ .max_payload=8192,.max_log_bytes=65536 } });defer db.close();
 try rural.service_profile.bootstrap(&db);
 // Construct metadata only for serialization: no mutation/recovery qualification.
 const engine=&db.backend.wal.engine;
 const epochs=engine.receipt_epochs;const sequence=engine.sequence;const floor=engine.receipt_sequence_floor;
 defer {engine.receipt_epochs=epochs;engine.sequence=sequence;engine.receipt_sequence_floor=floor;}
 engine.receipt_epochs=.{ .active=std.math.maxInt(u64),.floor=std.math.maxInt(u64) };
 engine.sequence=std.math.maxInt(u64)-1;engine.receipt_sequence_floor=std.math.maxInt(u64);
 var app:App=.{ .database=&db,.session_id=.{1} ** 16 };defer app.deinitLeases();
 var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();
 const raw=try App.dispatch(&app,.{ .allocator=arena.allocator(),.io=io,.body="{}",.route=.status,.principal_id="owner",.can_write=true,
 .deadline=std.Io.Clock.Timestamp.now(io,.awake).addDuration(.{ .clock=.awake,.raw=.fromSeconds(10) }) });
 var parsed=try std.json.parseFromSlice(std.json.Value,a,raw.body,.{ .allocate=.alloc_always });defer parsed.deinit();
 try std.testing.expect(parsed.value.object.get("ok").?.bool);
 const result=parsed.value.object.get("result").?.object;
 try std.testing.expectEqualStrings("18446744073709551615",result.get("receipt_epoch").?.string);
 try std.testing.expectEqualStrings("18446744073709551615",result.get("receipt_floor").?.string);
 try std.testing.expectEqualStrings("18446744073709551615",result.get("receipt_sequence_floor").?.string);
 try std.testing.expectEqualStrings("18446744073709551614",result.get("durable_position").?.string);
}
