//! Same-user RUR1 session registration for a transaction domain. The host
//! supplies each authenticated Access before accepting a client ID. Client
//! records are the only transport journal data here. Commit outcomes live
//! in the selected transaction descriptor and survive a lost transport ID.
const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const payload = @import("../storage/store_payload.zig");
const listener = @import("listener.zig");
const journal = @import("request_journal.zig");
const Io = std.Io;
const Id = tx.types.Id;
const max_clients = listener.max_clients;
const capacity = 1024 + max_clients;

pub const Hello = struct {
    id: Id,
    resume_id: bool,
    target: listener.Identity,

    pub fn parse(bytes: []const u8) !Hello {
        try payload.validate(.{ .operation = .hello, .number = 0, .kind = .request }, bytes);
        var r = payload.Reader.init(bytes);
        _ = try r.take(4);
        const flags = try r.int(u32);
        return .{ .id = (try r.id()).*, .resume_id = flags & 1 != 0, .target = .{ .device = try r.int(u64), .inode = try r.int(u64) } };
    }

    pub fn encode(self: Hello) [40]u8 {
        var b: [40]u8 = @splat(0);
        b[0] = 1;
        b[2] = 1;
        b[4] = @intFromBool(self.resume_id);
        b[8..24].* = self.id;
        std.mem.writeInt(u64, b[24..32], self.target.device, .little);
        std.mem.writeInt(u64, b[32..40], self.target.inode, .little);
        return b;
    }
};

pub fn welcome(a: std.mem.Allocator, node: []const u8, store: Id, life: Id) ![]u8 {
    if (node.len == 0 or node.len > 255) return error.InvalidNode;
    const b = try a.alloc(u8, 76 + node.len);
    @memset(b, 0);
    // Four empty error-text bytes. Version 1, reserved zero, base ABI 1.9.
    b[4] = 1;
    std.mem.writeInt(u32, b[8..12], 0x00010009, .little);
    b[12..28].* = store;
    b[28..44].* = life;
    std.mem.writeInt(u32, b[44..48], @intCast(node.len), .little);
    @memcpy(b[48..][0..node.len], node);
    // No class-K operations exist in this isolated format. The two
    // transport floors remain zero. Client serials are independent.
    const limits = b[64 + node.len ..];
    std.mem.writeInt(u32, limits[0..4], 64, .little);
    std.mem.writeInt(u32, limits[4..8], 2 << 20, .little);
    std.mem.writeInt(u32, limits[8..12], 1 << 20, .little);
    return b;
}

pub const Token = struct { id: Id, generation: u64 };
const Client = struct { id: Id, stream: ?Io.net.Stream = null, order: u64 = 0 };

pub const Registry = struct {
    io: Io,
    dir: Io.Dir,
    log: journal.Journal,
    identity: listener.Identity,
    clients: [capacity]Client = undefined,
    count: usize = 0,
    online: usize = 0,
    clock: u64 = 0,
    mutex: Io.Mutex = .init,
    failed: bool = false,

    pub fn open(store: *tx.Store) !Registry {
        // The socket enrollment journal is outside the guarded write plan.
        if (store.config.space != null) return error.UnsupportedProfile;
        const io = store.io;
        const dir = try listener.metadata(io, store.directory.dir, true);
        errdefer dir.close(io);
        var log = try journal.Journal.open(store.a, io, dir, store.config.scope.store_id, store.life);
        errdefer log.close();
        var result: Registry = .{ .io = io, .dir = dir, .log = log, .identity = try listener.identity(store.directory.dir) };
        try log.scan(&result, restore);
        while (result.count > 1024) try result.evict();
        return result;
    }

    pub fn close(self: *Registry) void {
        std.debug.assert(self.online == 0);
        self.log.close();
        self.dir.close(self.io);
    }

    fn find(self: *const Registry, id: Id) ?usize {
        for (self.clients[0..self.count], 0..) |c, i| if (std.meta.eql(c.id, id)) return i;
        return null;
    }

    fn tick(self: *Registry) !u64 {
        self.clock = try std.math.add(u64, self.clock, 1);
        return self.clock;
    }

    fn remove(self: *Registry, i: usize) void {
        self.count -= 1;
        if (self.count != i) self.clients[i] = self.clients[self.count];
    }

    fn restore(self: *Registry, line: journal.Line) !void {
        switch (line) {
            .client => |id| {
                if (self.count == capacity or self.find(id) != null) return error.Corrupt;
                self.clients[self.count] = .{ .id = id, .order = try self.tick() };
                self.count += 1;
            },
            .client_forgotten => |id| self.remove(self.find(id) orelse return error.Corrupt),
            else => return error.Corrupt,
        }
    }

    fn write(self: *Registry, line: journal.Line) !void {
        if (self.failed) return error.OutcomeUnknown;
        if (self.log.needsCompaction()) {
            const kept = try self.log.a.alloc(journal.Line, self.count);
            defer self.log.a.free(kept);
            for (self.clients[0..self.count], kept) |c, *k| k.* = .{ .client = c.id };
            self.log.compact(kept) catch {
                self.failed = true;
                return error.OutcomeUnknown;
            };
        }
        self.log.appendSynced(line) catch {
            self.failed = true;
            return error.OutcomeUnknown;
        };
    }

    fn evict(self: *Registry) !void {
        var oldest: ?usize = null;
        for (self.clients[0..self.count], 0..) |c, i| {
            if (c.stream == null and (oldest == null or c.order < self.clients[oldest.?].order)) oldest = i;
        }
        const idx = oldest orelse return error.TooManyClients;
        try self.write(.{ .client_forgotten = self.clients[idx].id });
        self.remove(idx);
    }

    /// The caller obtains Access independently of HELLO, and separately
    /// checks its scope, rights and current policy with Store.describe.
    pub fn attach(self: *Registry, stream: Io.net.Stream, access: tx.Access, hello: Hello) !Token {
        try listener.authenticate(stream);
        if (!std.meta.eql(hello.target, self.identity)) return error.WrongStore;
        if (!std.meta.eql(hello.id, access.client)) return error.PeerRefused;
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.failed) return error.OutcomeUnknown;
        const known = self.find(hello.id);
        if (known == null and hello.resume_id) return error.ClientForgotten;
        if (known != null and !hello.resume_id) return error.ClientIdTaken;
        if (self.online == max_clients and (known == null or self.clients[known.?].stream == null)) return error.TooManyClients;
        const order = try self.tick();
        if (known == null) {
            if (self.count == capacity) try self.evict();
            try self.write(.{ .client = hello.id });
            self.clients[self.count] = .{ .id = hello.id };
            self.count += 1;
        }
        const client = &self.clients[known orelse (self.count - 1)];
        if (client.stream) |old| {
            old.shutdown(self.io, .both) catch |err| switch (err) {
                error.SocketUnconnected, error.ConnectionResetByPeer, error.ConnectionAborted => {},
                else => return err,
            };
        } else self.online += 1;
        client.stream = stream;
        client.order = order;
        return .{ .id = hello.id, .generation = order };
    }

    fn current(self: *Registry, token: Token) ?usize {
        const i = self.find(token.id) orelse return null;
        const c = self.clients[i];
        if (c.stream == null or c.order != token.generation) return null;
        return i;
    }

    /// Linearizes admission against reconnect. Work started before a
    /// replacement may finish. Later work on that connection is dropped.
    pub fn admit(self: *Registry, token: Token) !void {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.failed) return error.OutcomeUnknown;
        if (self.current(token) == null) return error.Replaced;
    }

    pub fn detach(self: *Registry, token: Token, forget: bool) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const i = self.current(token) orelse return;
        self.clients[i].stream = null;
        self.online -= 1;
        self.clients[i].order = try self.tick();
        if (forget) {
            try self.write(.{ .client_forgotten = token.id });
            self.remove(i);
        } else if (self.count - self.online > 1024) try self.evict();
    }
};
