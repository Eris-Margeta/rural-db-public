const std = @import("std");
const rural = @import("rural");
test "producer validates API declarations" {
    std.testing.refAllDecls(rural.sky_producer);
}
const p = rural.sky_producer;
const a = std.testing.allocator;
const io = std.testing.io;
const store = [_]u8{1} ** 16;
const descriptor = "{\"protocol\":\"rural.prototype/2\",\"endpoint_port\":1234,\"store_id\":\"01010101010101010101010101010101\",\"session_id\":\"02020202020202020202020202020202\",\"owner_token_file\":\"runtime-owner-token\"}";
const event: p.Event = .{ .event_id = "e1", .metric_id = "m1", .metric_version = "1", .units = "2", .event_time_ms = "3", .kind = "raw" };
fn profile(dir: std.Io.Dir) !void {
    try dir.writeFile(io, .{ .sub_path = "runtime.json", .data = descriptor });
    const token = try dir.createFile(io, "runtime-owner-token", .{ .permissions = .fromMode(0o600) });
    defer token.close(io);
    try token.writePositionalAll(io, &(.{'a'} ** 64), 0);
}
var mode: enum { success, timeout, stale, unknown, busy } = .success;
var sends: usize = 0;
var busy_left: usize = 0;
fn fake(allocator: std.mem.Allocator, _: std.Io, _: []const u8, _: [16]u8, route: rural.client_connection.Route, body: []const u8) !rural.client.Response {
    if (route == .status) return rural.client.decode(allocator, "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"00000000000000000000000000000000\",\"ok\":true,\"result\":{\"store_id\":\"01010101010101010101010101010101\",\"main_head\":\"7\"}}", "00000000000000000000000000000000");
    sends += 1;
    if (mode == .timeout) return error.Timeout;
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{ .parse_numbers = false });
    defer parsed.deinit();
    const id = parsed.value.object.get("request_id").?.string;
    if (mode == .busy and busy_left > 0) {
        busy_left -= 1;
        const refused = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"ok\":false,\"error\":{{\"code\":\"busy\",\"rejection_proven\":true,\"retry\":\"same_identity\",\"retry_after_ms\":\"2\"}}}}", .{id});
        defer allocator.free(refused);
        return rural.client.decode(allocator, refused, id);
    }
    const response = if (mode == .stale or mode == .unknown)
        try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"ok\":false,\"error\":{{\"code\":\"{s}\",\"message\":\"rejected\",\"rejection_proven\":true}}}}", .{ id, if (mode == .stale) "stale_head" else "outcome_unknown" })
    else
        try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"ok\":true,\"result\":{{\"replayed\":false,\"accepted\":\"1\",\"duplicates\":\"0\"}},\"receipt\":{{\"receipt_epoch\":\"{s}\",\"store_id\":\"01010101010101010101010101010101\",\"branch_id\":\"1\",\"request_id\":\"{s}\",\"committed_head\":\"8\",\"durable_position\":\"8\",\"logical_request_hash\":\"{s}\",\"engine_command_hash\":\"{s}\"}}}}", .{ id, parsed.value.object.get("receipt_epoch").?.string, id, std.fmt.bytesToHex(try rural.request_hash.logicalHash(allocator, "owner", parsed.value), .lower), [_]u8{'0'} ** 64 });
    defer allocator.free(response);
    return rural.client.decode(allocator, response, id);
}
test "producer durable exact retry restart lock pin and acknowledgement" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    var live = true;
    defer if (live) producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    sends = 0;
    try producer.enqueue("s1", &.{event});
    try std.testing.expectEqual(@as(usize, 0), sends);
    const original = try a.dupe(u8, producer.outbox.first().?.payload);
    defer a.free(original);
    try std.testing.expectError(error.ProducerBusy, p.Producer.init(a, io, path, path, 1));
    mode = .timeout;
    try std.testing.expectError(error.Timeout, producer.sendFirst());
    try std.testing.expectEqualStrings(original, producer.outbox.first().?.payload);
    producer.deinit();
    live = false;
    producer = try p.Producer.init(a, io, path, path, 1);
    live = true;
    producer.exchange_fn = fake;
    try std.testing.expectEqualStrings(original, producer.outbox.first().?.payload);
    mode = .unknown;
    try std.testing.expectError(error.ServiceRejected, producer.sendFirst());
    try std.testing.expectEqualStrings(original, producer.outbox.first().?.payload);
    mode = .success;
    const delivery = (try producer.sendFirst()).?;
    try std.testing.expectEqual(@as(u64, 1), delivery.accepted);
    try std.testing.expect(producer.outbox.first() == null);
    const pin = try tmp.dir.openFile(io, "producer-store.json", .{});
    defer pin.close(io);
    try std.testing.expectEqual(@as(u32, 0o600), (try pin.stat(io)).permissions.toMode() & 0o777);
}
test "producer proven stale head retains durable original identity and events" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    try producer.enqueue("s1", &.{event});
    const original = try a.dupe(u8, producer.outbox.first().?.request_id);
    defer a.free(original);
    mode = .stale;
    try std.testing.expectError(error.ServiceRejected, producer.sendFirst());
    try std.testing.expectEqualStrings(original, producer.outbox.first().?.request_id);
    mode = .success;
    _ = try producer.drain();
}
test "producer failed acknowledgement retains intent and foreign staging" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    try producer.enqueue("s1", &.{event});
    try tmp.dir.writeFile(io, .{ .sub_path = ".rural-outbox-staging-producer.outbox", .data = "foreign" });
    try std.testing.expectError(error.PathAlreadyExists, producer.sendFirst());
    try std.testing.expect(producer.outbox.first() != null);
}
test "logical request hash rejects nonobjects and ignores only session" {
    try std.testing.expectError(error.InvalidRequest, rural.request_hash.logicalHash(a, "owner", .null));
    var first = try std.json.parseFromSlice(std.json.Value, a, "{\"x\":\"a\",\"session_id\":\"1\"}", .{});
    defer first.deinit();
    var second = try std.json.parseFromSlice(std.json.Value, a, "{\"session_id\":\"2\",\"x\":\"a\"}", .{});
    defer second.deinit();
    try std.testing.expectEqual(try rural.request_hash.logicalHash(a, "owner", first.value), try rural.request_hash.logicalHash(a, "owner", second.value));
}
fn uncertain(_: *const @FieldType(p.Producer, "outbox"), _: std.Io, _: std.Io.Dir, _: []const u8) anyerror!void {
    return error.SaveOutcomeUnknown;
}
test "producer uncertain publication poisons same instance until reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    producer.save_fn = uncertain;
    try std.testing.expectError(error.SaveOutcomeUnknown, producer.enqueue("s1", &.{event}));
    try std.testing.expectError(error.ProducerPoisoned, producer.enqueue("s1", &.{event}));
    try std.testing.expectError(error.ProducerPoisoned, producer.sendFirst());
    try std.testing.expectError(error.ProducerPoisoned, producer.drain());
}
test "producer refuses nonempty foreign lock" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try tmp.dir.writeFile(io, .{ .sub_path = ".producer.lock", .data = "foreign" });
    try std.testing.expectError(error.InvalidSpool, p.Producer.init(a, io, path, path, 1));
}
fn mismatched(allocator: std.mem.Allocator, xio: std.Io, profile_path: []const u8, pin: [16]u8, route: rural.client_connection.Route, body: []const u8) !rural.client.Response {
    var response = try fake(allocator, xio, profile_path, pin, route, body);
    if (route == .command) response.request_id = "ffffffffffffffffffffffffffffffff";
    return response;
}
test "producer mismatched rejection identity cannot rebase" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    try producer.enqueue("s1", &.{event});
    const original = try a.dupe(u8, producer.outbox.first().?.payload);
    defer a.free(original);
    producer.exchange_fn = mismatched;
    mode = .stale;
    try std.testing.expectError(error.InvalidReceipt, producer.sendFirst());
    try std.testing.expectEqualStrings(original, producer.outbox.first().?.payload);
}
fn oom(allocator: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(allocator, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    try producer.enqueue("s1", &.{event});
    _ = try producer.sendFirst();
}
test "producer allocation rollback releases lock intent and receipt owners" {
    try std.testing.checkAllAllocationFailures(a, oom, .{});
}
test "producer verifies receipt hash counts and exact advancing durable head" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    try producer.enqueue("s1", &.{event});
    const entry = producer.outbox.first().?;
    var response = try fake(a, io, path, store, .command, entry.payload);
    defer response.deinit();
    const original = try std.json.Stringify.valueAlloc(a, response.parsed.value, .{});
    defer a.free(original);
    for ([_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "\"durable_position\":\"8\"", .new = "\"durable_position\":\"9\"" },
        .{ .old = "\"committed_head\":\"8\"", .new = "\"committed_head\":\"7\"" },
        .{ .old = "\"accepted\":\"1\"", .new = "\"accepted\":\"2\"" },
        .{ .old = "\"branch_id\":\"1\"", .new = "\"branch_id\":\"2\"" },
        .{ .old = "\"replayed\":false", .new = "\"replayed\":\"false\"" },
    }) |change| {
        const raw = try std.mem.replaceOwned(u8, a, original, change.old, change.new);
        defer a.free(raw);
        var bad = try rural.client.decode(a, raw, entry.request_id);
        defer bad.deinit();
        try std.testing.expectError(error.InvalidReceipt, p.validateReceipt(a, &bad, store, entry.request_id, entry.payload));
    }
    var wrong = try std.json.parseFromSlice(std.json.Value, a, entry.payload, .{ .parse_numbers = false });
    defer wrong.deinit();
    const expected = try rural.request_hash.logicalHash(a, "owner", wrong.value);
    const tampered = try std.mem.replaceOwned(u8, a, original, &std.fmt.bytesToHex(expected, .lower), &(.{'0'} ** 64));
    defer a.free(tampered);
    var bad = try rural.client.decode(a, tampered, entry.request_id);
    defer bad.deinit();
    try std.testing.expectError(error.InvalidReceipt, p.validateReceipt(a, &bad, store, entry.request_id, entry.payload));
}
test "producer persisted store pin survives empty spool and refuses switched profile" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    producer.deinit();
    const changed = try std.mem.replaceOwned(u8, a, descriptor, "01010101010101010101010101010101", "03030303030303030303030303030303");
    defer a.free(changed);
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = changed });
    try std.testing.expectError(error.StoreMismatch, p.Producer.init(a, io, path, path, 1));
}
test "producer recovered spool refuses missing pin and unexpected command fields" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    producer.exchange_fn = fake;
    mode = .success;
    try producer.enqueue("s1", &.{event});
    const raw = try a.dupe(u8, producer.outbox.first().?.payload);
    defer a.free(raw);
    const id = try a.dupe(u8, producer.outbox.first().?.request_id);
    defer a.free(id);
    producer.deinit();
    var box = rural.outbox.Outbox.init(a);
    defer box.deinit();
    const foreign = try std.fmt.allocPrint(a, "{{\"session_id\":\"02020202020202020202020202020202\",{s}", .{raw[1..]});
    defer a.free(foreign);
    try box.enqueue(id, foreign);
    try box.save(io, tmp.dir, "producer.outbox");
    try std.testing.expectError(error.UnknownField, p.Producer.init(a, io, path, path, 1));
    try tmp.dir.deleteFile(io, "producer-store.json");
    try std.testing.expectError(error.MissingStorePin, p.Producer.init(a, io, path, path, 1));
}
test "producer validates copied bounded event input before persistence" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    try std.testing.expectError(error.InvalidEvents, producer.enqueue("s1", &.{}));
    const many = [_]p.Event{event} ** 65;
    try std.testing.expectError(error.InvalidEvents, producer.enqueue("s1", &many));
    var invalid = event;
    invalid.kind = "correction";
    try std.testing.expectError(error.InvalidEvents, producer.enqueue("s1", &.{invalid}));
    var mutable_id = [_]u8{ 'e', '2' };
    var copied = event;
    copied.event_id = &mutable_id;
    try producer.enqueue("s1", &.{copied});
    mutable_id[1] = '3';
    try std.testing.expect(std.mem.indexOf(u8, producer.outbox.first().?.payload, "e2") != null);
}
var proof_variant: enum { absent, string, negative, conflict } = .absent;
fn unproven(allocator: std.mem.Allocator, xio: std.Io, profile_path: []const u8, pin: [16]u8, route: rural.client_connection.Route, body: []const u8) !rural.client.Response {
    var response = try fake(allocator, xio, profile_path, pin, route, body);
    if (route == .command) {
        const failure = &response.parsed.value.object.getPtr("error").?.object;
        switch (proof_variant) {
            .absent => _ = failure.swapRemove("rejection_proven"),
            .string => failure.getPtr("rejection_proven").?.* = .{ .string = "true" },
            .negative => failure.getPtr("rejection_proven").?.* = .{ .bool = false },
            .conflict => failure.getPtr("code").?.* = .{ .string = "conflict" },
        }
    }
    return response;
}
test "producer absent malformed false proof and generic conflict retain exact intent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .success;
    try producer.enqueue("s1", &.{event});
    const original = try a.dupe(u8, producer.outbox.first().?.payload);
    defer a.free(original);
    producer.exchange_fn = unproven;
    mode = .stale;
    for ([_]@TypeOf(proof_variant){ .absent, .string, .negative, .conflict }) |variant| {
        proof_variant = variant;
        try std.testing.expectError(error.ServiceRejected, producer.sendFirst());
        try std.testing.expectEqualStrings(original, producer.outbox.first().?.payload);
    }
}
test "producer head-free intent retries proven busy with the same identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    mode = .busy;
    busy_left = 1;
    sends = 0;
    try producer.enqueue("s1", &.{event});
    try std.testing.expectEqual(@as(usize, 0), sends);
    const original = try a.dupe(u8, producer.outbox.first().?.payload);
    defer a.free(original);
    try std.testing.expect(std.mem.indexOf(u8, original, "expected_head") == null);
    try std.testing.expectError(error.Busy, producer.sendFirst());
    try std.testing.expectEqual(@as(u64, 2), producer.retry_after_ms);
    try std.testing.expectEqualStrings(original, producer.outbox.first().?.payload);
    busy_left = 3;
    const total = try producer.drain();
    try std.testing.expectEqual(@as(u64, 1), total.accepted);
    try std.testing.expectEqual(@as(usize, 5), sends);
    try std.testing.expect(producer.outbox.first() == null);
}


test "stale-head response never changes original producer intent identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var producer = try p.Producer.init(a, io, path, path, 1);
    defer producer.deinit();
    producer.exchange_fn = fake;
    try producer.enqueue("s1", &.{event});
    const original = try a.dupe(u8, producer.outbox.first().?.payload);
    defer a.free(original);
    const identity = try a.dupe(u8, producer.outbox.first().?.request_id);
    defer a.free(identity);
    mode = .stale;
    try std.testing.expectError(error.ServiceRejected, producer.sendFirst());
    try std.testing.expectEqualStrings(identity, producer.outbox.first().?.request_id);
    try std.testing.expectEqualStrings(original, producer.outbox.first().?.payload);
}


test "producer reopened after epoch advance retains old payload and creates explicit new epoch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try profile(tmp.dir);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var old = try p.Producer.init(a, io, path, path, 1);
    var old_live = true;
    defer if (old_live) old.deinit();
    try old.enqueue("s1", &.{event});
    const retained = try a.dupe(u8, old.outbox.first().?.payload);
    defer a.free(retained);
    old.deinit(); old_live = false;
    var current = try p.Producer.init(a, io, path, path, 2);
    defer current.deinit();
    try std.testing.expectEqualStrings(retained, current.outbox.first().?.payload);
    try current.enqueue("s1", &.{event});
    var first = try std.json.parseFromSlice(std.json.Value, a, current.outbox.pending.items[0].payload, .{});
    defer first.deinit();
    var second = try std.json.parseFromSlice(std.json.Value, a, current.outbox.pending.items[1].payload, .{});
    defer second.deinit();
    try std.testing.expectEqualStrings("1", first.value.object.get("receipt_epoch").?.string);
    try std.testing.expectEqualStrings("2", second.value.object.get("receipt_epoch").?.string);
}
