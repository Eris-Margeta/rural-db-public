const std = @import("std");
const rural = @import("rural");
const Session = rural.client_session.Session;
const profile = rural.service_profile;
const a = std.testing.allocator;
const io = std.testing.io;

fn loadOom(allocator: std.mem.Allocator, path: []const u8) !void {
    const session = try Session.loadPrincipal(allocator, io, path, .fixture_a);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex([_]u8{3} ** 32, .lower), &session.token);
}

test "fixed fixture credentials publish privately and sessions own distinct selected bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    const credentials: profile.Credentials = .{ .session_id = .{2} ** 16, .token = .{1} ** 32 };
    try profile.publishFixtureTokens(a, io, tmp.dir, credentials.session_id, .{ .{3} ** 32, .{4} ** 32 });
    try profile.publish(a, io, tmp.dir, 1234, .{5} ** 16, credentials);
    const owner = try Session.load(a, io, path);
    const first = try Session.loadPrincipal(a, io, path, .fixture_a);
    const second = try Session.loadPrincipal(a, io, path, .fixture_b);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(credentials.token, .lower), &owner.token);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex([_]u8{3} ** 32, .lower), &first.token);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex([_]u8{4} ** 32, .lower), &second.token);
    for ([_][]const u8{ "runtime-fixture-a-token", "runtime-fixture-b-token" }) |name| {
        const stat = try tmp.dir.statFile(io, name, .{ .follow_symlinks = false });
        try std.testing.expectEqual(@as(u32, 0o600), stat.permissions.toMode() & 0o777);
        try std.testing.expectEqual(@as(u64, 64), stat.size);
    }
    try std.testing.checkAllAllocationFailures(a, loadOom, .{path});
    try profile.publishFixtureTokens(a, io, tmp.dir, .{6} ** 16, .{ .{7} ** 32, .{8} ** 32 });
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex([_]u8{3} ** 32, .lower), &first.token);
    const refreshed = try Session.loadPrincipal(a, io, path, .fixture_a);
    try std.testing.expect(!std.mem.eql(u8, &refreshed.token, &first.token));
}

test "fixture token selection refuses public symlink hardlink and oversized credential" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try profile.publish(a, io, tmp.dir, 1234, .{5} ** 16, .{ .session_id = .{2} ** 16, .token = .{1} ** 32 });
    try tmp.dir.symLink(io, "runtime-owner-token", "runtime-fixture-a-token", .{});
    try std.testing.expectError(error.InvalidCredential, Session.loadPrincipal(a, io, path, .fixture_a));
    try tmp.dir.deleteFile(io, "runtime-fixture-a-token");
    try std.Io.Dir.hardLink(tmp.dir, "runtime-owner-token", tmp.dir, "runtime-fixture-a-token", io, .{});
    try std.testing.expectError(error.InvalidCredential, Session.loadPrincipal(a, io, path, .fixture_a));
    try tmp.dir.deleteFile(io, "runtime-fixture-a-token");
    const file = try tmp.dir.createFile(io, "runtime-fixture-a-token", .{ .permissions = .fromMode(0o644) });
    defer file.close(io);
    try file.writeStreamingAll(io, &(.{'a'} ** 64));
    try std.testing.expectError(error.InvalidCredential, Session.loadPrincipal(a, io, path, .fixture_a));
    try file.setPermissions(io, .fromMode(0o600));
    try file.writePositionalAll(io, "a", 64);
    try std.testing.expectError(error.InvalidCredential, Session.loadPrincipal(a, io, path, .fixture_a));
    try std.testing.expectError(error.FileNotFound, Session.loadPrincipal(a, io, path, .fixture_b));
}
