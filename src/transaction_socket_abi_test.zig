//! C consumer with an independently authorized same-user Zig service.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const slots = @import("storage/transaction_slots.zig");
const listener = @import("server/listener.zig");
const Core = @import("server/core.zig").Core;
const e = std.testing;
const io = e.io;
const a = e.allocator;
const scope: tx.types.Scope = .{ .store_id = @splat(0x11), .tenant_id = @splat(0x22), .domain_id = @splat(0x33) };
const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = @splat(0x44), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .client = @splat(0x55), .epoch = 1, .authority = config.authority, .read = true, .write = true };
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(0x61), .unit_id = @splat(0x62) }, .id = @splat(0x63), .maximum = 100 };

comptime {
    _ = @import("grove_abi.zig");
}
extern fn rural_test_socket(dir: [*]const u8, len: usize, runtime: [*]const u8, runtime_len: usize, phase: c_uint) c_int;

const Host = struct {
    core: *Core,
    endpoint: *listener.Listener,
    caller: tx.Access,
    failure: ?anyerror = null,
    dropped: bool = false,
    stream: std.Io.net.Stream = undefined,

    fn cut(context: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *Host = @ptrCast(@alignCast(context));
        try self.stream.shutdown(io, .both);
        self.dropped = true;
    }

    fn listen(self: *Host) !void {
        var fds = [_]std.c.pollfd{.{ .fd = self.endpoint.server.socket.handle, .events = std.c.POLL.IN, .revents = 0 }};
        if (std.c.poll(&fds, 1, 10000) != 1) return error.MissingClient;
        self.stream = try self.endpoint.accept();
        defer self.stream.close(io);
        try self.core.serve(self.stream, self.caller);
    }

    fn run(self: *Host) void {
        self.listen() catch |err| {
            self.failure = err;
        };
    }
};

test "transaction socket ABI loses a reply, reopens, resolves and enforces host policy" {
    const parent = try std.Io.Dir.openDirAbsolute(io, "/tmp", .{});
    defer parent.close(io);
    var random: [8]u8 = undefined;
    try io.randomSecure(&random);
    const name = "rural-abi-".* ++ std.fmt.bytesToHex(random, .lower);
    try parent.createDir(io, &name, .fromMode(0o700));
    defer parent.deleteTree(io, &name) catch {};
    const tmp = try parent.openDir(io, &name, .{ .follow_symlinks = false });
    defer tmp.close(io);
    var buf: [4096]u8 = undefined;
    const runtime = buf[0..try tmp.realPath(io, &buf)];
    try tx.create(a, io, tmp, "domain", config, &.{seed});
    for (0..5) |phase| {
        var store = try tx.open(a, io, tmp, "domain", config);
        defer store.close();
        var domain: [4096]u8 = undefined;
        const dir = domain[0..try store.directory.dir.realPath(io, &domain)];
        var core = try Core.init(&store, "local", &.{access.client});
        defer core.deinit();
        var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
        defer endpoint.close();
        var host: Host = .{ .core = &core, .endpoint = &endpoint, .caller = access };
        if (phase == 0) store.hook = .{ .context = &host, .visit = Host.cut };
        if (phase == 4) host.caller.write = false;
        const thread = try std.Thread.spawn(.{}, Host.run, .{&host});
        const result = rural_test_socket(dir.ptr, dir.len, runtime.ptr, runtime.len, @intCast(phase));
        thread.join();
        try e.expectEqual(0, result);
        try e.expectEqual(phase == 0, host.dropped);
        if (host.failure) |failure| {
            if (!host.dropped or failure != error.WriteFailed) return failure;
        }
        try e.expectEqual(1, store.head.generation);
        try e.expectEqual(1, store.head.live_replies);
        var admin = access;
        admin.maintain = true;
        const row = (try store.balance(admin, seed.resource, seed.id)).?;
        try e.expectEqual(93, row.free);
        try e.expectEqual(2, (try store.frontier(admin, "c")).sequence);
    }
}
