const std = @import("std");
const rural = @import("rural");
const worker = rural.visual_mutation_worker;
const Worker = worker.Worker;
const client = worker.client;
const captured_epoch: u64 = 23;
const namespace =
    \\{"protocol":"rural.prototype/2","store_id":"03030303030303030303030303030303","receipt_epoch":"23","request_id":"04040404040404040404040404040404",
;
const owner_body = namespace ++
    \\"branch_id":"7","expected_head":"9","operation":"delete","arguments":{"collection":"tasks","id":"first","expected_revision":"1"}}
;
const compass_body = namespace ++
    \\"branch_id":"1","expected_head":"7","operation":"compass_set_state","arguments":{"id":"11111111111111111111111111111111","state":"paused","expected_revision":"1"}}
;
var body = owner_body.*;
const command: worker.mutation.Command = .{ .body = &body, .receipt_epoch = captured_epoch, .store_id = @splat(3), .request_id = @splat(4), .branch_id = 7 };
var entered: std.Io.Event = .unset;
var release: std.Io.Event = .unset;
var exited: std.atomic.Value(bool) = .init(false);

fn delayed(a: std.mem.Allocator, io: std.Io, directory: []const u8, store: [16]u8, raw: []const u8, version: u8, principal: worker.Principal) !client.Response {
    try std.testing.expectEqual(worker.Principal.owner, principal);
    const scratch = try a.dupe(u8, "owned until drain");
    defer a.free(scratch);
    defer exited.store(true, .release);
    entered.set(io);
    try release.wait(io);
    try std.testing.expect(std.mem.eql(u8, "directory", directory));
    try std.testing.expect(std.mem.eql(u8, owner_body, raw));
    try std.testing.expectEqual(@as(u8, 2), version);
    try std.testing.expectEqual([_]u8{3} ** 16, store);
    return client.decode(a, "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"04040404040404040404040404040404\",\"ok\":true,\"result\":{}}", "04040404040404040404040404040404");
}
fn fail(_: std.mem.Allocator, _: std.Io, _: []const u8, _: [16]u8, _: []const u8, _: u8, _: worker.Principal) !client.Response {
    return error.TestSendFailure;
}
fn reset() void {
    entered = .unset;
    release = .unset;
    exited.store(false, .release);
}
fn waitDone(w: *Worker) void {
    w.future.?.await(w.io);
}

test "mutation worker pending read is nonblocking, busy until consumed, and transfers ownership" {
    reset();
    const a = std.testing.allocator;
    const io = std.testing.io;
    var w = try Worker.init(a, io, "directory");
    var closed = false;
    defer if (!closed) w.deinit();
    w.send_fn = delayed;
    var local_body = body;
    var local_command = command;
    local_command.body = &local_body;
    try w.start(&local_command);
    local_body[0] = 'X';
    local_command.store_id = @splat(9);
    local_command.pending_version = 3;
    try entered.wait(io);
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectError(error.Busy, w.start(&command));
    release.set(io);
    waitDone(&w);
    try std.testing.expectError(error.Busy, w.start(&command));
    var result = (try w.poll()).?;
    defer result.deinit();
    try std.testing.expect((try w.poll()) == null);
    w.deinit();
    closed = true;
    try std.testing.expectEqualStrings("04040404040404040404040404040404", result.request_id);
}

test "mutation worker sender failure is delivered once and allows retry" {
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.send_fn = fail;
    for (0..2) |_| {
        try w.start(&command);
        waitDone(&w);
        try std.testing.expectError(error.TestSendFailure, w.poll());
        try std.testing.expect((try w.poll()) == null);
    }
}

test "mutation worker cancellation drains sender before reclaiming inputs" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    w.send_fn = delayed;
    try w.start(&command);
    try entered.wait(w.io);
    w.deinit();
    try std.testing.expect(exited.load(.acquire));
}

fn allocations(a: std.mem.Allocator) !void {
    var w = try Worker.init(a, std.testing.io, "directory");
    defer w.deinit();
    w.send_fn = fail;
    try w.start(&command);
    waitDone(&w);
    try std.testing.expectError(error.TestSendFailure, w.poll());
}
test "mutation worker init and failed start allocation rollback" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocations, .{});
}

test "mutation worker deinit reclaims completed unread response" {
    reset();
    var w = try Worker.init(std.testing.allocator, std.testing.io, "directory");
    defer w.deinit();
    w.send_fn = delayed;
    try w.start(&command);
    release.set(w.io);
    waitDone(&w);
}

fn resultAllocations(a: std.mem.Allocator) !void {
    reset();
    var w = try Worker.init(a, std.testing.io, "directory");
    defer w.deinit();
    w.send_fn = delayed;
    release.set(w.io);
    try w.start(&command);
    waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit();
    try std.testing.expectEqualStrings("04040404040404040404040404040404", result.request_id);
}
test "mutation worker background allocation failure drains and frees partial output" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, resultAllocations, .{});
}

test "mutation worker refuses a changed runtime store before exchange" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(directory);
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = "{\"protocol\":\"rural.prototype/2\",\"endpoint_port\":1,\"store_id\":\"09090909090909090909090909090909\",\"session_id\":\"02020202020202020202020202020202\",\"owner_token_file\":\"runtime-owner-token\"}" });
    const token = try tmp.dir.createFile(io, "runtime-owner-token", .{ .permissions = .fromMode(0o600) });
    defer token.close(io);
    try token.writePositionalAll(io, &(.{'a'} ** 64), 0);
    var w = try Worker.init(a, io, directory);
    defer w.deinit();
    try w.start(&command);
    waitDone(&w);
    try std.testing.expectError(error.RuntimeIdentityMismatch, w.poll());
}

const fixture_directory = "fixture\n\x1b\"";
var principal_sends: usize = 0;

fn principalSender(a: std.mem.Allocator, io: std.Io, directory: []const u8, store: [16]u8, raw: []const u8, version: u8, principal: worker.Principal) !client.Response {
    entered.set(io);
    try release.wait(io);
    principal_sends += 1;
    try std.testing.expect(std.mem.eql(u8, fixture_directory, directory));
    try std.testing.expectEqual(command.store_id, store);
    try std.testing.expect(std.mem.eql(u8, compass_body, raw));
    try std.testing.expectEqual(@as(u8, 5), version);
    try std.testing.expectEqual(worker.Principal.fixture_a, principal);
    return client.decode(a, "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"04040404040404040404040404040404\",\"ok\":true,\"result\":{}}", "04040404040404040404040404040404");
}
test "worker captures principal before caller changes selection" {
    reset();
    principal_sends = 0;
    const a = std.testing.allocator;
    var w = try Worker.init(a, std.testing.io, fixture_directory);
    defer w.deinit();
    w.send_fn = principalSender;
    var cmd = try rural.client_pending.fromBodyPrincipal(a, command.store_id, compass_body, 5, .fixture_a);
    defer cmd.deinit(a);
    try w.start(&cmd);
    try entered.wait(std.testing.io);
    cmd.principal = .fixture_b;
    cmd.receipt_epoch += 1;
    cmd.store_id = @splat(9);
    @memset(cmd.body, 'X');
    release.set(std.testing.io);
    waitDone(&w);
    var result = (try w.poll()).?;
    defer result.deinit();
    try std.testing.expect((try w.poll()) == null);
    try std.testing.expectEqual(@as(usize, 1), principal_sends);
}

fn expectMissingCredential(version: u8, branch: u64, raw: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = std.testing.allocator;
    const io = std.testing.io;
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = "{\"protocol\":\"rural.prototype/2\",\"endpoint_port\":1,\"store_id\":\"03030303030303030303030303030303\",\"session_id\":\"02020202020202020202020202020202\",\"owner_token_file\":\"runtime-owner-token\"}" });
    const owner_token = try tmp.dir.createFile(io, "runtime-owner-token", .{ .permissions = .fromMode(0o600) });
    defer owner_token.close(io);
    try owner_token.writePositionalAll(io, &(.{'a'} ** 64), 0);
    var cmd = try rural.client_pending.fromBodyPrincipal(a, @splat(3), raw, version, .fixture_a);
    defer cmd.deinit(a);
    var w = try Worker.init(a, io, path);
    defer w.deinit();
    try w.start(&cmd);
    waitDone(&w);
    try std.testing.expectError(error.FileNotFound, w.poll());
    var saved = (try rural.client_pending.load(a, io, path)).?;
    defer saved.deinit(a);
    try std.testing.expectEqual(worker.Principal.fixture_a, saved.principal);
    try std.testing.expectEqual(version, saved.pending_version);
    try std.testing.expectEqual(captured_epoch, saved.receipt_epoch);
    try std.testing.expectEqual(command.store_id, saved.store_id);
    try std.testing.expectEqual(command.request_id, saved.request_id);
    try std.testing.expectEqual(branch, saved.branch_id);
    try std.testing.expect(std.mem.eql(u8, raw, saved.body));
}

test "missing fixture credential preserves pending5 without owner fallback" {
    try expectMissingCredential(5, 1, compass_body);
}

test "missing fixture credential preserves pending6 without owner fallback" {
    const raw = namespace ++
        \\"branch_id":"2","expected_head":"7","operation":"mandate_consent","arguments":{"id":"11111111111111111111111111111111","expected_revision":"1"}}
    ;
    try expectMissingCredential(6, 2, raw);
}

test "missing fixture credential preserves pending7 without owner fallback" {
    const raw = namespace ++
        \\"branch_id":"2","expected_head":"7","operation":"wallet_unknown","arguments":{"id":"11111111111111111111111111111111","expected_revision":"1"}}
    ;
    try expectMissingCredential(7, 2, raw);
}

test "missing fixture credential preserves pending8 without owner fallback" {
    const raw = namespace ++
        \\"branch_id":"2","expected_head":"7","operation":"proposal_apply","arguments":{"id":"11111111111111111111111111111111","expected_revision":"1"}}
    ;
    try expectMissingCredential(8, 2, raw);
}
