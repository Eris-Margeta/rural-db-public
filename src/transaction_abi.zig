//! Opt-in transaction ABI. Compiled into the same archive as the neutral
//! functions so buffers use the allocator expected by rural_buf_free.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const adapter = @import("storage/transaction_dispatch.zig");
const client = @import("server/client.zig");
const max_rows = @import("storage/transaction_balances.zig").max_rows;
const Io = std.Io;
const a = std.heap.smp_allocator;
const t = tx.types;
const Buf = extern struct { ptr: ?[*]u8 = null, len: usize = 0 };
const Config = extern struct {
    store: t.Id,
    tenant: t.Id,
    domain: t.Id,
    authority: t.Digest,
    client: t.Id,
    epoch: u64,
    max_replies: u64,
    minimum_generation: u64,
    rights: u32,
};
const Seed = extern struct {
    account: t.Id,
    unit: t.Id,
    location: t.Id,
    id: t.Id,
    maximum: u64,
    location_kind: u32,
};
const Peer = extern struct {
    store: t.Id,
    tenant: t.Id,
    domain: t.Id,
    client: t.Id,
    epoch: u64,
    minimum_generation: u64,
};
const Socket = struct {
    connection: client.Client,
    // Client may close its descriptor upon losing an answer. Keep an
    // independent descriptor so concurrent Stop cannot race descriptor reuse.
    interrupt: std.c.fd_t,
    stopped: std.atomic.Value(bool) = .init(false),
    calls: Io.Mutex = .init,

    fn begin(self: *Socket) !void {
        try self.calls.lock(self.connection.io);
        if (self.stopped.load(.acquire)) {
            self.calls.unlock(self.connection.io);
            return error.Closed;
        }
    }

    fn end(self: *Socket) void {
        if (self.connection.stream == null) self.interruptCall();
        self.calls.unlock(self.connection.io);
    }

    fn interruptCall(self: *Socket) void {
        _ = std.c.shutdown(self.interrupt, std.c.SHUT.RDWR);
    }

    fn stage(self: *Socket, bytes: []const u8) !t.Hash {
        try self.begin();
        defer self.end();
        return self.connection.stage(bytes);
    }

    fn dispatch(self: *Socket, bytes: []const u8) ![]u8 {
        try self.begin();
        defer self.end();
        var region = std.heap.ArenaAllocator.init(a);
        defer region.deinit();
        const request = try tx.wire.decode(region.allocator(), bytes);
        return self.connection.call(request);
    }
};
const Handle = struct {
    runtime: Io.Threaded,
    backend: union(enum) {
        local: struct { store: tx.Store, access: tx.Access },
        socket: Socket,
    },
};

fn code(err: anyerror) i32 {
    return switch (err) {
        error.NotFound, error.FileNotFound => 1,
        error.PathAlreadyExists => 2,
        error.InvalidPath, error.InvalidConfig, error.Malformed, error.MissingCompare, error.NameTooLong, error.SymLinkLoop, error.NotDir => 3,
        error.CompareFailed => 6,
        error.RequestTooLarge, error.TooManyRows, error.TooManyAllocations, error.BlobTooLarge, error.NoSpaceLeft, error.OutOfMemory, error.Overflow => 7,
        error.Corrupt, error.InvalidState => 10,
        error.ConfigurationMismatch, error.WrongStore, error.OtherLife => 11,
        error.OutcomeUnknown, error.PublicationUnknown => 12,
        error.AccessDenied, error.WrongScope, error.PeerRefused, error.SocketFolderUnsafe => 13,
        error.StaleEpoch => 14,
        error.OperationConflict, error.IntentConflict, error.ClientIdTaken => 15,
        error.Retired => 16,
        error.Pending => 17,
        error.SerialGap => 18,
        error.FloorConflict => 19,
        error.SequenceGap => 20,
        error.PinConflict => 21,
        error.VersionUnsupported, error.FeatureUnsupported, error.UnsupportedFormat, error.UnknownOperation => 22,
        error.GenerationUnavailable => 23,
        error.Closed, error.Replaced, error.ClientForgotten, error.ServerStopping => 24,
        error.InsufficientBalance, error.SettlementExceedsMaximum => 25,
        error.CreditTooSmall => 26,
        error.StaleGeneration => 27,
        error.ReplayFull => 28,
        error.AllocationClosed, error.InvalidQuantity, error.DuplicateReservation, error.ReservationNotFound, error.ParentMismatch, error.InvalidOperation, error.AlreadySettled, error.OutstandingObligations => 29,
        error.AccountFenced => 30,
        error.GenerationExpired => 31,
        else => 8,
    };
}

export fn rural_tx_version() callconv(.c) u32 {
    return t.version;
}

const Location = struct { parent: Io.Dir, leaf: []const u8 };

fn locate(io: Io, path: []const u8) !Location {
    if (path.len < 2 or path[0] != '/' or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    var parent = try Io.Dir.cwd().openDir(io, "/", .{});
    errdefer parent.close(io);
    var parts = std.mem.splitScalar(u8, path[1..], '/');
    var leaf = parts.next() orelse return error.InvalidPath;
    while (true) {
        if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..")) return error.InvalidPath;
        const next = parts.next() orelse return .{ .parent = parent, .leaf = leaf };
        const sub = try parent.openDir(io, leaf, .{ .follow_symlinks = false });
        parent.close(io);
        parent = sub;
        leaf = next;
    }
}

fn openAt(path: []const u8, cfg: Config, seeds: []const Seed, create: bool, public_window: ?u64) !*Handle {
    if (cfg.rights & ~@as(u32, 7) != 0 or cfg.rights & 1 == 0 or (create and cfg.rights != 7)) return error.AccessDenied;
    const config: tx.Config = .{
        .scope = .{ .store_id = cfg.store, .tenant_id = cfg.tenant, .domain_id = cfg.domain },
        .epoch = cfg.epoch,
        .max_replies = cfg.max_replies,
        .authority = cfg.authority,
        .minimum_generation = cfg.minimum_generation,
        .public_window = public_window,
    };
    const h = try a.create(Handle);
    errdefer a.destroy(h);
    h.runtime = Io.Threaded.init(a, .{});
    errdefer h.runtime.deinit();
    const io = h.runtime.io();
    const location = try locate(io, path);
    const parent = location.parent;
    defer parent.close(io);
    const leaf = location.leaf;
    if (create) {
        const funding = try a.alloc(tx.Seed, seeds.len);
        defer a.free(funding);
        for (seeds, funding) |src, *out| {
            out.* = .{ .resource = .{ .account_id = src.account, .unit_id = src.unit, .location = switch (src.location_kind) {
                0 => if (std.mem.allEqual(u8, &src.location, 0)) null else return error.InvalidConfig,
                1 => .{ .device = src.location },
                2 => .{ .provider = src.location },
                else => return error.InvalidConfig,
            } }, .id = src.id, .maximum = src.maximum };
        }
        try tx.create(a, io, parent, leaf, config, funding);
    }
    const store = tx.open(a, io, parent, leaf, config) catch |err| {
        // CREATE has already published. A retry must reopen rather than seed.
        if (create) return error.PublicationUnknown;
        return err;
    };
    h.backend = .{ .local = .{ .store = store, .access = .{ .scope = config.scope, .epoch = cfg.epoch, .authority = cfg.authority, .client = cfg.client, .read = true, .write = cfg.rights & 2 != 0, .maintain = cfg.rights & 4 != 0 } } };
    return h;
}

fn connectAt(path: []const u8, xdg: ?[]const u8, peer: Peer, resume_id: bool) !*Handle {
    if (peer.epoch == 0) return error.InvalidConfig;
    const h = try a.create(Handle);
    errdefer a.destroy(h);
    h.runtime = Io.Threaded.init(a, .{});
    errdefer h.runtime.deinit();
    const io = h.runtime.io();
    const location = try locate(io, path);
    defer location.parent.close(io);
    const dir = try location.parent.openDir(io, location.leaf, .{ .follow_symlinks = false });
    defer dir.close(io);
    const scope: t.Scope = .{ .store_id = peer.store, .tenant_id = peer.tenant, .domain_id = peer.domain };
    var connection = try client.connect(a, io, dir, xdg, scope, peer.client, resume_id);
    errdefer connection.close();
    if (connection.epoch != peer.epoch) return error.StaleEpoch;
    if (connection.opening_generation < peer.minimum_generation) return error.StaleGeneration;
    const fd = std.c.fcntl(connection.stream.?.socket.handle, std.c.F.DUPFD_CLOEXEC, @as(c_int, 0));
    if (fd < 0) return error.SystemResources;
    h.backend = .{ .socket = .{ .connection = connection, .interrupt = fd } };
    return h;
}

export fn rural_tx_connect(dir: ?[*]const u8, len: usize, runtime: ?[*]const u8, runtime_len: usize, peer: ?*const Peer, flags: u32, out: *?*Handle) callconv(.c) i32 {
    var result: ?*Handle = null;
    defer out.* = result;
    if (dir == null or peer == null or len == 0 or len > 4096 or flags > 1 or runtime_len > 4096 or
        (runtime == null) != (runtime_len == 0)) return 3;
    result = connectAt(dir.?[0..len], if (runtime) |p| p[0..runtime_len] else null, peer.?.*, flags == 1) catch |err| return code(err);
    return 0;
}

export fn rural_tx_open(dir: ?[*]const u8, len: usize, cfg: ?*const Config, seeds: ?[*]const Seed, count: usize, flags: u32, out: *?*Handle) callconv(.c) i32 {
    return openWithWindow(dir, len, cfg, seeds, count, flags, null, out);
}
export fn rural_tx_open_window(dir: ?[*]const u8, len: usize, cfg: ?*const Config, seeds: ?[*]const Seed, count: usize, flags: u32, public_window: u64, out: *?*Handle) callconv(.c) i32 {
    return openWithWindow(dir, len, cfg, seeds, count, flags, public_window, out);
}
fn openWithWindow(dir: ?[*]const u8, len: usize, cfg: ?*const Config, seeds: ?[*]const Seed, count: usize, flags: u32, public_window: ?u64, out: *?*Handle) i32 {
    var result: ?*Handle = null;
    defer out.* = result;
    if (cfg == null or dir == null or len == 0 or len > 4096 or flags > 1 or (flags == 0 and count != 0) or (count != 0 and seeds == null)) return 3;
    if (count > max_rows) return 7;
    result = openAt(dir.?[0..len], cfg.?.*, if (count == 0) &.{} else seeds.?[0..count], flags == 1, public_window) catch |err| return code(err);
    return 0;
}
export fn rural_tx_stop(h: *Handle) callconv(.c) void {
    switch (h.backend) {
        .local => |*local| local.store.stop(),
        .socket => |*socket| {
            socket.stopped.store(true, .release);
            socket.interruptCall();
        },
    }
}
export fn rural_tx_close(handle: ?*Handle) callconv(.c) void {
    const h = handle orelse return;
    switch (h.backend) {
        .local => |*local| local.store.close(),
        .socket => |*socket| {
            socket.connection.close();
            _ = std.c.close(socket.interrupt);
        },
    }
    h.runtime.deinit();
    a.destroy(h);
}
export fn rural_tx_stage(h: *Handle, ptr: ?[*]const u8, len: usize, out: *t.Hash) callconv(.c) i32 {
    var hash: t.Hash = @splat(0);
    defer out.* = hash;
    const limit: u64 = switch (h.backend) {
        .local => |*local| local.store.directory.data.options.max_blob_bytes,
        .socket => client.max_stage,
    };
    if (len > limit) return 7;
    if (len != 0 and ptr == null) return 3;
    const bytes = if (len == 0) &.{} else ptr.?[0..len];
    hash = switch (h.backend) {
        .local => |*local| local.store.stage(local.access, bytes) catch |err| return code(err),
        .socket => |*socket| socket.stage(bytes) catch |err| return code(err),
    };
    return 0;
}
export fn rural_tx_dispatch(h: *Handle, request: ?[*]const u8, len: usize, out: *Buf) callconv(.c) i32 {
    var result: Buf = .{};
    defer out.* = result;
    if (len > t.max_request) return 7;
    if (request == null or len == 0) return 3;
    const reply = switch (h.backend) {
        .local => |*local| adapter.dispatch(a, &local.store, local.access, request.?[0..len]) catch |err| return code(err),
        .socket => |*socket| socket.dispatch(request.?[0..len]) catch |err| return code(err),
    };
    result = .{ .ptr = reply.ptr, .len = reply.len };
    return 0;
}
