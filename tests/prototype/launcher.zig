const std = @import("std");
const rural = @import("rural");
const launcher = rural.launcher;

test "launcher only treats transport absence as permission to attempt ordinary serve" {
    try std.testing.expect(launcher.isUnavailable(error.ConnectionRefused));
    try std.testing.expect(launcher.isUnavailable(error.DeadlineExceeded));
    for ([_]anyerror{ error.InvalidDescriptor, error.InvalidCredential, error.ServiceRejected, error.RuntimeIdentityMismatch, error.AccessDenied, error.OutOfMemory }) |err| try std.testing.expect(!launcher.isUnavailable(err));
}

test "launcher owns and reaps only directly spawned helper children" {
    var unrelated = try launcher.OwnedChild.spawn(std.testing.io, &.{ "/bin/sleep", "30" });
    defer unrelated.shutdown(std.testing.io, 10);
    var owned = try launcher.OwnedChild.spawn(std.testing.io, &.{ "/bin/sleep", "30" });
    owned.shutdown(std.testing.io, 10);
    try std.testing.expect(owned.child.id == null);
    try std.testing.expect(!try unrelated.poll());
    owned.shutdown(std.testing.io, 10);
}

test "launcher escalates uncooperative child and recognizes startup failure" {
    var child = try launcher.OwnedChild.spawn(std.testing.io, &.{ "/bin/sh", "-c", "trap '' TERM; exec /bin/sleep 30" });
    try std.Io.sleep(std.testing.io, .fromMilliseconds(50), .awake);
    child.shutdown(std.testing.io, 20);
    try std.testing.expect(child.child.id == null);
    var failed = try launcher.OwnedChild.spawn(std.testing.io, &.{ "/bin/sh", "-c", "exit 7" });
    defer failed.shutdown(std.testing.io, 10);
    for (0..100) |_| {
        if (try failed.poll()) break;
        try std.Io.sleep(std.testing.io, .fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(@as(u8, 7), failed.term.?.exited);
}

fn statusReply(comptime protocol: []const u8, comptime session_id: []const u8) []const u8 {
    return "{\"protocol\":\"" ++ protocol ++ "\",\"request_id\":\"" ++ "0" ** 32 ++ "\",\"ok\":true," ++
        "\"result\":{\"store_id\":\"" ++ "1" ** 32 ++ "\",\"session_id\":\"" ++ session_id ++ "\"}}";
}

test "launcher verifies both returned store and session identity" {
    const request_id = "0" ** 32;
    const expected_store = [_]u8{0x11} ** 16;
    const expected_session = [_]u8{0x22} ** 16;

    var response = try rural.client.decode(std.testing.allocator, statusReply("rural.prototype/2", "2" ** 32), request_id);
    defer response.deinit();
    try launcher.validateStatus(&response, expected_store, expected_session);
    try std.testing.expectError(error.RuntimeIdentityMismatch, launcher.validateStatus(&response, .{0x33} ** 16, expected_session));

    var wrong_session = try rural.client.decode(std.testing.allocator, statusReply("rural.prototype/2", "3" ** 32), request_id);
    defer wrong_session.deinit();
    try std.testing.expectError(error.RuntimeIdentityMismatch, launcher.validateStatus(&wrong_session, expected_store, expected_session));

    if (rural.client.decode(std.testing.allocator, statusReply("rural.prototype/1", "2" ** 32), request_id)) |accepted| {
        var unexpected = accepted;
        defer unexpected.deinit();
        return error.TestExpectedError;
    } else |err| {
        try std.testing.expectEqual(error.UnsupportedProtocol, err);
    }
}

test "present descriptor with absent credential is not an offline profile" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const private_dir = try tmp.dir.openFile(std.testing.io, ".", .{ .allow_directory = true });
    defer private_dir.close(std.testing.io);
    try private_dir.setPermissions(std.testing.io, .fromMode(0o700));
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const directory = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];
    try std.testing.expect((try launcher.loadSession(std.testing.allocator, std.testing.io, directory)) == null);
    const file = try tmp.dir.createFile(std.testing.io, "runtime.json", .{ .permissions = .fromMode(0o600) });
    defer file.close(std.testing.io);
    try file.writePositionalAll(std.testing.io, "{}", 0);
    try std.testing.expectError(error.InvalidCredential, launcher.loadSession(std.testing.allocator, std.testing.io, directory));
}

test "public profile refuses private runtime files before reading their contents" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const directory_file = try tmp.dir.openFile(std.testing.io, ".", .{ .allow_directory = true });
    defer directory_file.close(std.testing.io);
    try directory_file.setPermissions(std.testing.io, .fromMode(0o777));
    defer directory_file.setPermissions(std.testing.io, .fromMode(0o700)) catch {};
    const descriptor = try tmp.dir.createFile(std.testing.io, "runtime.json", .{ .permissions = .fromMode(0o600) });
    defer descriptor.close(std.testing.io);
    try descriptor.writePositionalAll(std.testing.io, "{\"protocol\":\"rural.prototype/1\",\"endpoint_port\":1234,\"store_id\":\"11111111111111111111111111111111\",\"session_id\":\"22222222222222222222222222222222\",\"owner_token_file\":\"runtime-owner-token\"}", 0);
    const token = try tmp.dir.createFile(std.testing.io, "runtime-owner-token", .{ .permissions = .fromMode(0o600) });
    defer token.close(std.testing.io);
    try token.writePositionalAll(std.testing.io, &(.{'a'} ** 64), 0);
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];
    try std.testing.expectError(error.UnsafeProfileDirectory, launcher.loadSession(std.testing.allocator, std.testing.io, path));
}
