//! Same-user local endpoint and persistent transport enrollment integration.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const listener = @import("server/listener.zig");
const session = @import("server/session.zig");
const payload = @import("storage/store_payload.zig");
const t = tx.types;
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = @splat(4), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true };
const leaf = "session-home";

const Pair = struct {
    client: std.Io.net.Stream,
    peer: std.Io.net.Stream,

    fn connect(server: *listener.Listener, store: *tx.Store, xdg: []const u8) !Pair {
        const client = try listener.connect(io, store.directory.dir, xdg);
        errdefer client.close(io);
        return .{ .client = client, .peer = try server.accept() };
    }

    fn close(pair: Pair) void {
        pair.peer.close(io);
        pair.client.close(io);
    }

    fn expectShutdown(pair: Pair) !void {
        var scratch: [16]u8 = undefined;
        var reader = pair.client.reader(io, &scratch);
        var one: [1]u8 = undefined;
        try testing.expectEqual(0, try reader.interface.readSliceShort(&one));
    }
};

fn welcome(store: *tx.Store) !void {
    const node = "atlas";
    const bytes = try session.welcome(a, node, scope.store_id, store.life);
    defer a.free(bytes);
    try payload.validate(.{ .operation = .hello, .number = 0, .kind = .answer }, bytes);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00\x01\x00\x00\x00\x09\x00\x01\x00" ++ scope.store_id, bytes[0..28]);
    try testing.expectEqualSlices(u8, &store.life, bytes[28..44]);
    const tail = "\x05\x00\x00\x00atlas" ++ [_]u8{0} ** 16 ++ "\x40\x00\x00\x00\x00\x00\x20\x00\x00\x00\x10\x00";
    try testing.expectEqualSlices(u8, tail, bytes[44..]);
}

test "transaction session same-user enrollment, reconnect replacement, recovery and BYE" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const xdg = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var receipt: t.Resolve = undefined;
    var first_life: t.Id = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        first_life = store.life;
        var registry = try session.Registry.open(&store);
        defer registry.close();
        var server = try listener.Listener.bind(io, store.directory.dir, xdg);
        defer server.close();
        try testing.expectEqual(registry.identity, server.owner);

        const first = try Pair.connect(&server, &store, xdg);
        defer first.close();
        var hello: session.Hello = .{ .id = access.client, .resume_id = false, .target = server.owner };
        const raw_hello = hello.encode();
        try testing.expectEqual(hello, try session.Hello.parse(&raw_hello));
        for (0..raw_hello.len) |end| try testing.expectError(error.Malformed, session.Hello.parse(raw_hello[0..end]));
        hello.resume_id = true;
        try testing.expectError(error.ClientForgotten, registry.attach(first.peer, access, hello));
        hello.resume_id = false;
        const first_token = try registry.attach(first.peer, access, hello);
        defer registry.detach(first_token, false) catch {};
        try registry.admit(first_token);
        try welcome(&store);

        const second = try Pair.connect(&server, &store, xdg);
        defer second.close();
        try testing.expectError(error.ClientIdTaken, registry.attach(second.peer, access, hello));
        try registry.admit(first_token);
        hello.resume_id = true;
        const second_token = try registry.attach(second.peer, access, hello);
        defer registry.detach(second_token, false) catch {};
        try testing.expect(second_token.generation > first_token.generation);
        try testing.expectError(error.Replaced, registry.admit(first_token));
        try first.expectShutdown();
        // A stale connection's BYE cannot forget the currently attached one.
        try registry.detach(first_token, true);
        try registry.admit(second_token);

        const blob = try store.stage(access, "durable outcome survives transport ID removal");
        const operation: t.Commit = .{ .scope = scope, .client = access.client, .epoch = config.epoch, .serial = 1, .reply = blob };
        const request = try tx.wire.encode(a, .{ .commit = operation });
        defer a.free(request);
        receipt = .{ .scope = scope, .client = access.client, .serial = 1, .digest = tx.wire.digest(request) };
        const committed = try store.commit(access, operation);
        defer committed.deinit(a);
        try testing.expectEqual(1, committed.generation);
        try registry.detach(second_token, false);
        try testing.expectError(error.Replaced, registry.admit(second_token));
    }

    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        try testing.expect(!std.mem.eql(u8, &first_life, &store.life));
        var registry = try session.Registry.open(&store);
        defer registry.close();
        var server = try listener.Listener.bind(io, store.directory.dir, xdg);
        defer server.close();
        const connection = try Pair.connect(&server, &store, xdg);
        defer connection.close();
        const hello: session.Hello = .{ .id = access.client, .resume_id = true, .target = server.owner };
        const resumed = try registry.attach(connection.peer, access, hello);
        defer registry.detach(resumed, false) catch {};
        try registry.admit(resumed);
        try welcome(&store);
        try registry.detach(resumed, true);
        try testing.expectError(error.Replaced, registry.admit(resumed));
        const rejected = try Pair.connect(&server, &store, xdg);
        defer rejected.close();
        try testing.expectError(error.ClientForgotten, registry.attach(rejected.peer, access, hello));
    }

    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var registry = try session.Registry.open(&store);
    defer registry.close();
    var server = try listener.Listener.bind(io, store.directory.dir, xdg);
    defer server.close();
    const connection = try Pair.connect(&server, &store, xdg);
    defer connection.close();
    try testing.expectError(error.ClientForgotten, registry.attach(connection.peer, access, .{ .id = access.client, .resume_id = true, .target = server.owner }));
    const recovered = (try store.resolve(access, receipt)) orelse return error.TestExpectedOutcome;
    defer recovered.deinit(a);
    try testing.expect(recovered.replayed);
    try testing.expectEqual(1, recovered.generation);
}

test "transaction session refuses mismatched store identity and authenticated client" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const xdg = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var registry = try session.Registry.open(&store);
    defer registry.close();
    var server = try listener.Listener.bind(io, store.directory.dir, xdg);
    defer server.close();
    const pair = try Pair.connect(&server, &store, xdg);
    defer pair.close();

    var hello: session.Hello = .{ .id = access.client, .resume_id = false, .target = server.owner };
    hello.target.device ^= 1;
    try testing.expectError(error.WrongStore, registry.attach(pair.peer, access, hello));
    hello.target = server.owner;
    hello.target.inode ^= 1;
    try testing.expectError(error.WrongStore, registry.attach(pair.peer, access, hello));
    hello.target = server.owner;
    var other = access;
    other.client[0] ^= 1;
    try testing.expectError(error.PeerRefused, registry.attach(pair.peer, other, hello));
    hello.resume_id = true;
    try testing.expectError(error.ClientForgotten, registry.attach(pair.peer, access, hello));
    hello.resume_id = false;
    const token = try registry.attach(pair.peer, access, hello);
    defer registry.detach(token, false) catch {};
    try registry.admit(token);
}

test "transaction session refuses unsafe metadata and runtime directories" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const xdg = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();

    try tmp.dir.createDir(io, "outside", .fromMode(0o700));
    try store.directory.dir.symLink(io, "../outside", ".embedder", .{ .is_directory = true });
    try testing.expectError(error.SocketFolderUnsafe, session.Registry.open(&store));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "outside/rural-server", .{}));
    try store.directory.dir.deleteFile(io, ".embedder");
    var registry = try session.Registry.open(&store);
    defer registry.close();

    try tmp.dir.writeFile(io, .{ .sub_path = "rural", .data = "keep" });
    try testing.expectError(error.SocketFolderUnsafe, listener.Listener.bind(io, store.directory.dir, xdg));
    try testing.expectEqual(4, (try tmp.dir.statFile(io, "rural", .{})).size);
    try tmp.dir.deleteFile(io, "rural");
    try tmp.dir.symLink(io, "outside", "rural", .{ .is_directory = true });
    try testing.expectError(error.SocketFolderUnsafe, listener.Listener.bind(io, store.directory.dir, xdg));
    try tmp.dir.deleteFile(io, "rural");

    const long_leaf = [_]u8{'a'} ** 80;
    try tmp.dir.createDir(io, &long_leaf, .fromMode(0o700));
    var long_path: [4096]u8 = undefined;
    const overlong = try std.fmt.bufPrint(&long_path, "{s}/{s}", .{ xdg, long_leaf });
    try testing.expectError(error.SocketPathTooLong, listener.Listener.bind(io, store.directory.dir, overlong));
    try testing.expectError(error.FileNotFound, registry.dir.statFile(io, "private-address", .{}));
}
