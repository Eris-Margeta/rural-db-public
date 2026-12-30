//! Real local service transport for the pinned consumer vector harness.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const slots = @import("storage/transaction_slots.zig");
const listener = @import("server/listener.zig");
const Core = @import("server/core.zig").Core;
const Client = @import("server/client.zig").Client;
const t = tx.types;
const testing = std.testing;
const Io = std.Io;
const a = testing.allocator;
const io = testing.io;

const Worker = struct {
    core: *Core,
    peer: Io.net.Stream,
    access: tx.Access,
    failure: ?anyerror = null,

    fn run(self: *Worker) void {
        defer self.peer.close(io);
        self.core.serve(self.peer, self.access) catch |err| {
            self.failure = err;
        };
    }
};

const Connection = struct {
    client: Client,
    worker: *Worker,
    thread: std.Thread,

    fn finish(self: *Connection) ?anyerror {
        self.client.close();
        self.thread.join();
        const failure = self.worker.failure;
        a.destroy(self.worker);
        return failure;
    }
};

const LostReply = struct {
    peer: Io.net.Stream,
    reached: std.atomic.Value(bool) = .init(false),

    fn visit(context: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *LostReply = @ptrCast(@alignCast(context));
        // The commit has crossed the covering barrier, but Core is still
        // inside Store.commit and cannot have sent an answer.
        try self.peer.shutdown(io, .both);
        self.reached.store(true, .release);
    }
};

pub const Service = struct {
    parent: Io.Dir,
    runtime: Io.Dir,
    name: ["rural-vectors-".len + 16]u8,
    path: [128]u8 = undefined,
    path_len: usize = 0,
    principals: [3]t.Id,
    seen: [3]bool = @splat(false),
    core: ?Core = null,
    endpoint: ?listener.Listener = null,

    pub fn init(principals: [3]t.Id) !Service {
        // Runtime paths need to fit sockaddr_un even in a long checkout.
        const parent = try Io.Dir.openDirAbsolute(io, "/tmp", .{});
        errdefer parent.close(io);
        var random: [8]u8 = undefined;
        try io.randomSecure(&random);
        const name = "rural-vectors-".* ++ std.fmt.bytesToHex(random, .lower);
        try parent.createDir(io, &name, .fromMode(0o700));
        errdefer parent.deleteTree(io, &name) catch {};
        const runtime = try parent.openDir(io, &name, .{ .follow_symlinks = false });
        errdefer runtime.close(io);
        var self: Service = .{ .parent = parent, .runtime = runtime, .name = name, .principals = principals };
        self.path_len = try runtime.realPath(io, &self.path);
        return self;
    }

    /// The caller keeps Store at a stable address until stop.
    pub fn start(self: *Service, store: *tx.Store) !void {
        self.core = try Core.init(store, "vectors", &self.principals);
        errdefer {
            self.core.?.deinit();
            self.core = null;
        }
        self.endpoint = try listener.Listener.bind(io, store.directory.dir, self.path[0..self.path_len]);
    }

    pub fn stop(self: *Service) void {
        if (self.endpoint) |*endpoint| endpoint.close();
        self.endpoint = null;
        if (self.core) |*core| core.deinit();
        self.core = null;
    }

    pub fn deinit(self: *Service) void {
        self.stop();
        self.runtime.close(io);
        self.parent.deleteTree(io, &self.name) catch {};
        self.parent.close(io);
    }

    fn connect(self: *Service, access: tx.Access) !Connection {
        const core: *Core = if (self.core) |*core| core else return error.TestServiceStopped;
        const endpoint: *listener.Listener = if (self.endpoint) |*endpoint| endpoint else return error.TestServiceStopped;
        const index = for (self.principals, 0..) |principal, i| {
            if (std.meta.eql(principal, access.client)) break i;
        } else return error.TestPrincipalUnknown;
        const directory = core.store.directory.dir;
        const target = try listener.identity(directory);
        const stream = try listener.connect(io, directory, self.path[0..self.path_len]);
        var client = Client.init(a, io, stream, access.scope, access.client);
        errdefer client.close();
        const worker = try a.create(Worker);
        errdefer a.destroy(worker);
        const peer = try endpoint.accept();
        var owns_peer = true;
        errdefer if (owns_peer) peer.close(io);
        worker.* = .{ .core = core, .peer = peer, .access = access };
        const thread = try std.Thread.spawn(.{}, Worker.run, .{worker});
        owns_peer = false;
        errdefer {
            client.close();
            thread.join();
        }
        try client.handshake(target, self.seen[index]);
        self.seen[index] = true;
        return .{ .client = client, .worker = worker, .thread = thread };
    }

    pub fn call(self: *Service, access: tx.Access, request: t.Request) ![]u8 {
        var connection = try self.connect(access);
        const result = connection.client.call(request);
        if (connection.finish()) |failure| {
            if (result) |bytes| a.free(bytes) else |_| {}
            return failure;
        }
        return result;
    }

    pub fn stage(self: *Service, access: tx.Access, bytes: []const u8) !t.Hash {
        var connection = try self.connect(access);
        const result = connection.client.stage(bytes);
        if (connection.finish()) |failure| return failure;
        return result;
    }

    pub fn loseReply(self: *Service, access: tx.Access, request: t.Commit) !void {
        var connection = try self.connect(access);
        const owner = self.core.?.store;
        var fault: LostReply = .{ .peer = connection.worker.peer };
        owner.mutex.lockUncancelable(io);
        const previous = owner.hook;
        owner.hook = .{ .context = &fault, .visit = LostReply.visit };
        owner.mutex.unlock(io);
        defer {
            owner.mutex.lockUncancelable(io);
            owner.hook = previous;
            owner.mutex.unlock(io);
        }
        const result = connection.client.call(.{ .commit = request });
        _ = connection.finish();
        if (result) |bytes| {
            a.free(bytes);
            return error.TestReplyWasDelivered;
        } else |err| {
            try testing.expectEqual(error.OutcomeUnknown, err);
        }
        try testing.expect(fault.reached.load(.acquire));
    }
};
