//! Bounded embedded transactions over the frozen Root ABI. See CONTRACT.md.
const std = @import("std");
const builtin = @import("builtin");
const c = @cImport({
    @cInclude("rural_grove.h");
    @cInclude("pthread.h");
    @cInclude("sys/random.h");
});
const A = std.mem.Allocator;
pub const Hash = [34]u8;
pub const Identity = [32]u8;
const fixture = builtin.is_test or @hasDecl(@import("root"), "cell_fixture");
/// Fixture-only fault point: the version word open() reads from the linked library.
var fixture_library_abi: if (fixture) ?u32 else void = if (fixture) null else {};
pub fn setFixtureLibraryAbi(word: ?u32) void {
    if (!fixture) @compileError("fixture hooks are unavailable in production builds");
    fixture_library_abi = word;
}
fn libraryAbi() u32 {
    if (fixture) if (fixture_library_abi) |word| return word;
    return c.rural_grove_abi_version();
}
pub const Limits = struct {
    key_bytes: u64 = 256,
    value_bytes: u64 = 65536,
    branch_bytes: u64 = 128,
    mutations: u64 = 128,
    map_entries: u64 = 1024,
    receipts: u64 = 1024,
    branches: u64 = 128,
    snapshots: u64 = 64,
    output_bytes: u64 = 1048576,
    receipt_bytes: u64 = 1048576,
    scan_work: u64 = 1024,

    fn validate(l: Limits) !void {
        inline for (std.meta.fields(Limits)) |f| if (@field(l, f.name) == 0) return error.InvalidLimits;
        if (l.key_bytes > 2048 or l.branch_bytes > 248 or l.value_bytes > 1048576 or
            l.mutations > 4096 or l.map_entries > 65536 or l.receipts > 65536 or
            l.branches > 65536 or l.snapshots > 4096 or l.output_bytes > 16777216 or
            l.receipt_bytes > 16777216 or l.scan_work > 65536) return error.InvalidLimits;
    }
};
pub const Seed = struct { store: Identity, descriptor: Hash, data_root: Hash };
pub const Operation = union(enum) { write, bootstrap: ?Seed, rotate: u64, retire: u64 };
pub const Request = struct {
    branch: []const u8,
    principal: Identity,
    epoch: u64,
    id: Identity,
    intent_hash: Identity,
    expected: ?Hash,
    operation: Operation = .write,
};
pub const Mutation = struct { key: []const u8, value: ?[]const u8 };
pub const Conflict = enum { stale_head, altered_intent, branch_exists };
pub const Refusal = enum { budget, invalid, epoch, exhausted, fenced, missing_branch, foreign_store };
pub const Receipt = struct {
    bytes: []u8,
    allocator: A,
    pub fn deinit(r: *Receipt) void {
        r.allocator.free(r.bytes);
        r.* = undefined;
    }
};
pub const Outcome = union(enum) {
    committed: Receipt,
    replay: Receipt,
    conflict: Conflict,
    refused: Refusal,
    uncertain,
    pub fn deinit(o: *Outcome) void {
        switch (o.*) {
            .committed, .replay => |*r| r.deinit(),
            else => {},
        }
        o.* = undefined;
    }
};
pub const OwnedValue = struct {
    bytes: []u8,
    revision: u64,
    allocator: A,
    pub fn deinit(v: *OwnedValue) void {
        v.allocator.free(v.bytes);
        v.* = undefined;
    }
};
pub const Row = struct { key: []u8, value: OwnedValue };
pub const Page = struct {
    rows: []Row,
    more: bool,
    /// Entries returned by Root's unpaginated map list, including skipped rows.
    work_entries: u64,
    list_bytes: u64,
    allocator: A,
    pub fn deinit(p: *Page) void {
        for (p.rows) |*r| {
            p.allocator.free(r.key);
            r.value.deinit();
        }
        p.allocator.free(p.rows);
        p.* = undefined;
    }
};
const Descriptor = struct {
    store: Identity,
    branch: []const u8,
    data: Hash,
    receipts: Hash,
    sequence: u64,
    epoch: u64,
    floor: u64,
};
const Handle = opaque {};
const Pin = struct { token: u64 = 0, descriptor: Hash = undefined };
const State = struct {
    allocator: A,
    engine: *c.rural_grove_engine,
    mutex: c.pthread_mutex_t = undefined,
    limits: Limits,
    store: Identity,
    pins: []Pin,
    next_pin: u64 = 1,
    fenced: bool = false,
    hook: if (fixture) ?*const fn (Stage) bool else void = if (fixture) null else {},
    fn lock(s: *State) void {
        std.debug.assert(c.pthread_mutex_lock(&s.mutex) == 0);
    }
    fn unlock(s: *State) void {
        std.debug.assert(c.pthread_mutex_unlock(&s.mutex) == 0);
    }
};
pub const Stage = enum { before_publish, after_publish };
pub const Snapshot = struct {
    store: Identity,
    branch: []const u8,
    descriptor: Hash,
    data_root: Hash,
    sequence: u64,
    epoch: u64,
    floor: u64,
    owner: *Handle,
    token: u64,
    backing: []u8,
    pub fn release(snap: *Snapshot) !void {
        const s: *State = @ptrCast(@alignCast(snap.owner));
        s.lock();
        defer s.unlock();
        try validSnapshot(s, snap.*);
        for (s.pins) |*p| if (p.token == snap.token) {
            p.token = 0;
            break;
        };
        s.allocator.free(snap.backing);
        snap.* = undefined;
    }
    pub fn seed(snap: Snapshot) Seed {
        return .{ .store = snap.store, .descriptor = snap.descriptor, .data_root = snap.data_root };
    }
};
pub const Cell = struct {
    handle: *Handle,
    fn inner(cell: *const Cell) *State {
        return @ptrCast(@alignCast(cell.handle));
    }
    pub fn fixtureState(cell: *Cell) *State {
        if (!fixture) @compileError("fixture state access is unavailable in production builds");
        return cell.inner();
    }
    pub fn open(allocator: A, path: []const u8, local_node: []const u8, limits: Limits) !Cell {
        try limits.validate();
        if (libraryAbi() != c.RURAL_GROVE_ABI_VERSION_FULL) return error.AbiMismatch;
        const s = try allocator.create(State);
        errdefer allocator.destroy(s);
        const pins = try allocator.alloc(Pin, @intCast(limits.snapshots));
        errdefer allocator.free(pins);
        @memset(pins, .{});
        var engine: ?*c.rural_grove_engine = null;
        try status(c.rural_grove_open_v1(path.ptr, path.len, local_node.ptr, local_node.len, &engine));
        errdefer c.rural_grove_close(engine);
        s.* = .{ .allocator = allocator, .engine = engine.?, .limits = limits, .store = undefined, .pins = pins };
        if (c.pthread_mutex_init(&s.mutex, null) != 0) return error.LockInit;
        errdefer _ = c.pthread_mutex_destroy(&s.mutex);
        if (try head(s, catalog_key)) |h| {
            const b = try get(s, h);
            defer free(b);
            const cat = try catalog(s, buf(b));
            s.store = cat.store;
        } else {
            if (c.getrandom(&s.store, s.store.len, 0) != s.store.len) return error.RandomUnavailable;
            var bytes = try encodeCatalog(allocator, s.store, 0, limits);
            defer bytes.deinit(allocator);
            const h = try put(s, bytes.items);
            const op = casOp(catalog_key, null, h);
            try publish(s, &.{op});
        }
        return .{ .handle = @ptrCast(s) };
    }
    /// Immutable configured ceilings, not remaining capacity or a reservation.
    /// Caller holds the owner's lifetime and must not race close, as with identity().
    pub fn effectiveLimits(cell: *const Cell) Limits {
        return cell.inner().limits;
    }
    pub fn identity(cell: *const Cell) Identity {
        return cell.inner().store;
    }
    pub fn close(cell: *Cell) !void {
        const s = cell.inner();
        s.lock();
        for (s.pins) |p| if (p.token != 0) {
            s.unlock();
            return error.SnapshotsActive;
        };
        c.rural_grove_close(s.engine);
        s.unlock();
        _ = c.pthread_mutex_destroy(&s.mutex);
        const a = s.allocator;
        a.free(s.pins);
        a.destroy(s);
        cell.* = undefined;
    }
    /// Deliberate recovery is close (after releasing snapshots), then open.
    pub fn snapshot(cell: *Cell, branch: []const u8) !Snapshot {
        const s = cell.inner();
        s.lock();
        defer s.unlock();
        if (branch.len == 0 or branch.len > s.limits.branch_bytes) return error.InvalidBranch;
        if (s.fenced) return error.Fenced;
        var slot: ?*Pin = null;
        for (s.pins) |*p| if (p.token == 0) {
            slot = p;
            break;
        };
        const pin = slot orelse return error.SnapshotBudget;
        if (s.next_pin == std.math.maxInt(u64)) return error.Exhausted;
        const key = try branchKey(s.allocator, branch);
        defer s.allocator.free(key);
        const h = try head(s, key) orelse return error.MissingBranch;
        const b = try get(s, h);
        defer free(b);
        const copy = try s.allocator.dupe(u8, buf(b));
        errdefer s.allocator.free(copy);
        const d = try decodeDescriptor(copy);
        if (!same(d.store, s.store) or !std.mem.eql(u8, d.branch, branch)) return error.Corrupt;
        pin.* = .{ .token = s.next_pin, .descriptor = h };
        s.next_pin += 1;
        return .{ .store = d.store, .branch = d.branch, .descriptor = h, .data_root = d.data, .sequence = d.sequence, .epoch = d.epoch, .floor = d.floor, .owner = @ptrCast(s), .token = pin.token, .backing = copy };
    }
    pub fn readAt(cell: *Cell, snap: Snapshot, key: []const u8, allocator: A) !?OwnedValue {
        const s = cell.inner();
        s.lock();
        defer s.unlock();
        try validSnapshot(s, snap);
        try checkKey(s.limits, key);
        const encoded = try hex(allocator, key);
        defer allocator.free(encoded);
        const leaf = try lookup(s, snap.data_root, encoded) orelse return null;
        return try value(s, leaf, allocator, s.limits.output_bytes);
    }
    pub fn scanAt(cell: *Cell, snap: Snapshot, prefix: []const u8, after: ?[]const u8, limit: usize, allocator: A) !Page {
        const s = cell.inner();
        s.lock();
        defer s.unlock();
        try validSnapshot(s, snap);
        if (prefix.len > s.limits.key_bytes or (if (after) |v| v.len > s.limits.key_bytes else false) or
            limit == 0 or limit > s.limits.map_entries) return error.Budget;
        const count = try mapLen(s, snap.data_root);
        if (count > s.limits.map_entries or count > s.limits.scan_work) return error.Budget;
        const listing = try list(s, snap.data_root);
        defer free(listing);
        const max_list = try std.math.mul(u64, count, 52 + 2 * s.limits.key_bytes);
        if (listing.len > max_list) return error.Corrupt;
        var rows: std.ArrayList(Row) = .empty;
        errdefer {
            for (rows.items) |*r| {
                allocator.free(r.key);
                r.value.deinit();
            }
            rows.deinit(allocator);
        }
        var it = ListIterator{ .bytes = buf(listing) };
        var seen: u64 = 0;
        var used: u64 = 0;
        var more = false;
        while (try it.next()) |entry| {
            seen += 1;
            const key = try unhex(allocator, entry.key);
            defer allocator.free(key);
            try checkKey(s.limits, key);
            if (!std.mem.startsWith(u8, key, prefix) or (if (after) |v| !std.mem.lessThan(u8, v, key) else false)) continue;
            if (rows.items.len == limit) {
                more = true;
                continue;
            }
            const size = leafSize(entry.leaf);
            if (size < 16) return error.Corrupt;
            used = try std.math.add(u64, used, try std.math.add(u64, key.len + @sizeOf(Row), size - 16));
            if (used > s.limits.output_bytes) return error.Budget;
            var v = try value(s, entry.leaf, allocator, s.limits.output_bytes);
            errdefer v.deinit();
            const k = try allocator.dupe(u8, key);
            errdefer allocator.free(k);
            try rows.append(allocator, .{ .key = k, .value = v });
        }
        if (seen != count) return error.Corrupt;
        return .{ .rows = try rows.toOwnedSlice(allocator), .more = more, .work_entries = seen, .list_bytes = listing.len, .allocator = allocator };
    }
    pub fn commit(cell: *Cell, request: Request, mutations: []const Mutation) !Outcome {
        const s = cell.inner();
        s.lock();
        defer s.unlock();
        if (s.fenced) return .{ .refused = .fenced };
        return commitLocked(s, request, mutations) catch |err| switch (err) {
            error.RootUnknown => blk: {
                s.fenced = true;
                break :blk .uncertain;
            },
            error.Budget => .{ .refused = .budget },
            error.Invalid, error.InvalidKey => .{ .refused = .invalid },
            error.Exhausted => .{ .refused = .exhausted },
            else => return err,
        };
    }
    pub fn setFixtureHook(cell: *Cell, hook: ?*const fn (Stage) bool) void {
        if (!fixture) @compileError("fixture hooks are unavailable in production builds");
        cell.inner().hook = hook;
    }
};
const catalog_key = "cell/v1/catalog";
fn same(a: anytype, b: @TypeOf(a)) bool {
    return std.mem.eql(u8, &a, &b);
}
fn status(rc: i32) !void {
    return switch (rc) {
        0 => {},
        6 => error.CasMismatch,
        7 => error.Budget,
        8 => error.RootUnknown,
        10 => error.Corrupt,
        11 => error.WrongNode,
        else => error.RootRefused,
    };
}
fn buf(b: c.rural_grove_buf) []const u8 {
    return if (b.len == 0) &.{} else b.ptr[0..b.len];
}
fn free(b: c.rural_grove_buf) void {
    c.rural_grove_buf_free(b);
}
fn get(s: *State, h: Hash) !c.rural_grove_buf {
    var b: c.rural_grove_buf = .{ .ptr = null, .len = 0 };
    errdefer free(b);
    try status(c.rural_grove_arena_get(s.engine, &h, 1, 0, 0, &b));
    return b;
}
fn put(s: *State, bytes: []const u8) !Hash {
    var h: Hash = undefined;
    try status(c.rural_grove_arena_put(s.engine, bytes.ptr, bytes.len, &h));
    return h;
}
fn head(s: *State, key: []const u8) !?Hash {
    var found: i32 = 0;
    var h: Hash = undefined;
    try status(c.rural_grove_get_key(s.engine, key.ptr, key.len, &found, &h));
    return if (found == 0) null else h;
}
fn casOp(key: []const u8, expected: ?Hash, next: Hash) c.rural_grove_cas_op {
    return .{ .key = key.ptr, .key_len = key.len, .has_expected = @intFromBool(expected != null), .expected = expected orelse @splat(0), .has_new = 1, .new_value = next };
}
fn publish(s: *State, ops: []const c.rural_grove_cas_op) !void {
    var mismatch: u64 = 0;
    var found: i32 = 0;
    var current: Hash = undefined;
    const rc = c.rural_grove_cas_all(s.engine, ops.ptr, ops.len, &mismatch, &found, &current);
    // After attempting publication, only an explicit CAS mismatch is certain.
    if (rc != 0 and rc != 6) return error.RootUnknown;
    try status(rc);
}
fn mapLen(s: *State, root: Hash) !u64 {
    var n: u64 = 0;
    try status(c.rural_grove_map_len(s.engine, &root, &n));
    return n;
}
fn lookup(s: *State, root: Hash, key: []const u8) !?[48]u8 {
    var found: i32 = 0;
    var leaf: [48]u8 = undefined;
    try status(c.rural_grove_map_get_sealed(s.engine, &root, key.ptr, key.len, &found, &leaf));
    return if (found == 0) null else leaf;
}
fn list(s: *State, root: Hash) !c.rural_grove_buf {
    var fork: u64 = 0;
    try status(c.rural_grove_map_fork(s.engine, &root, &fork));
    defer _ = c.rural_grove_map_drop(s.engine, fork);
    var b: c.rural_grove_buf = .{ .ptr = null, .len = 0 };
    errdefer free(b);
    try status(c.rural_grove_map_list(s.engine, fork, null, 0, &b));
    return b;
}
fn makeLeaf(h: Hash, size: usize) [48]u8 {
    var leaf: [48]u8 = @splat(0);
    leaf[1..35].* = h;
    std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    std.mem.writeInt(u64, leaf[40..48], @intCast(size), .little);
    return leaf;
}
fn leafSize(leaf: [48]u8) u64 {
    return std.mem.readInt(u64, leaf[40..48], .little);
}
fn value(s: *State, leaf: [48]u8, allocator: A, budget: u64) !OwnedValue {
    const size = leafSize(leaf);
    if (size < 16 or size - 16 > s.limits.value_bytes) return error.Corrupt;
    if (size - 16 > budget) return error.Budget;
    const b = try get(s, leaf[1..35].*);
    defer free(b);
    const decoded = try decodeValue(buf(b), size);
    return .{ .bytes = try allocator.dupe(u8, decoded.bytes), .revision = decoded.revision, .allocator = allocator };
}
fn validSnapshot(s: *State, snap: Snapshot) !void {
    if (@as(*Handle, @ptrCast(s)) != snap.owner or !same(s.store, snap.store)) return error.InvalidSnapshot;
    // Check token before dereferencing snapshot-owned buffers (stale copies refuse).
    for (s.pins) |p| if (p.token != 0 and p.token == snap.token and same(p.descriptor, snap.descriptor)) {
        var actual: Hash = undefined;
        actual[0..2].* = .{ 0x1e, 0x20 };
        std.crypto.hash.Blake3.hash(snap.backing, actual[2..34], .{});
        if (!same(actual, snap.descriptor)) return error.InvalidSnapshot;
        const d = try decodeDescriptor(snap.backing);
        if (!same(d.store, snap.store) or !same(d.data, snap.data_root) or d.sequence != snap.sequence or
            d.epoch != snap.epoch or d.floor != snap.floor or !std.mem.eql(u8, d.branch, snap.branch)) return error.InvalidSnapshot;
        return;
    };
    return error.InvalidSnapshot;
}
fn checkKey(l: Limits, key: []const u8) !void {
    if (key.len == 0 or key.len > l.key_bytes) return error.InvalidKey;
}
fn overlaps(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b) or (a.len < b.len and std.mem.startsWith(u8, b, a) and b[a.len] == '/') or
        (b.len < a.len and std.mem.startsWith(u8, a, b) and a[b.len] == '/');
}
fn append(a: A, out: *std.ArrayList(u8), bytes: []const u8) !void {
    try out.appendSlice(a, bytes);
}
fn number(a: A, out: *std.ArrayList(u8), n: u64) !void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, n, .little);
    try append(a, out, &b);
}
fn field(a: A, out: *std.ArrayList(u8), bytes: []const u8) !void {
    try number(a, out, bytes.len);
    try append(a, out, bytes);
}
const Decoder = struct {
    bytes: []const u8,
    fn take(d: *Decoder, n: usize) ![]const u8 {
        if (n > d.bytes.len) return error.Corrupt;
        const r = d.bytes[0..n];
        d.bytes = d.bytes[n..];
        return r;
    }
    fn num(d: *Decoder) !u64 {
        const b = try d.take(8);
        return std.mem.readInt(u64, b[0..8], .little);
    }
    fn field(d: *Decoder) ![]const u8 {
        const n = try d.num();
        return d.take(std.math.cast(usize, n) orelse return error.Corrupt);
    }
};
fn encodeDescriptor(a: A, d: Descriptor) !std.ArrayList(u8) {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try append(a, &out, "CELLDES1");
    try append(a, &out, &d.store);
    try field(a, &out, d.branch);
    try append(a, &out, &d.data);
    try append(a, &out, &d.receipts);
    try number(a, &out, d.sequence);
    try number(a, &out, d.epoch);
    try number(a, &out, d.floor);
    return out;
}
fn decodeDescriptor(bytes: []const u8) !Descriptor {
    var d = Decoder{ .bytes = bytes };
    if (!std.mem.eql(u8, try d.take(8), "CELLDES1")) return error.Corrupt;
    const store = (try d.take(32))[0..32].*;
    const branch = try d.field();
    const data = (try d.take(34))[0..34].*;
    const receipts = (try d.take(34))[0..34].*;
    const seq = try d.num();
    const epoch = try d.num();
    const floor = try d.num();
    if (d.bytes.len != 0 or branch.len == 0 or epoch == 0 or floor == 0 or floor > epoch) return error.Corrupt;
    return .{ .store = store, .branch = branch, .data = data, .receipts = receipts, .sequence = seq, .epoch = epoch, .floor = floor };
}
fn encodeCatalog(a: A, store: Identity, count: u64, l: Limits) !std.ArrayList(u8) {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try append(a, &out, "CELLCAT1");
    try append(a, &out, &store);
    try number(a, &out, count);
    inline for (std.meta.fields(Limits)) |f| try number(a, &out, @field(l, f.name));
    return out;
}
const Catalog = struct { store: Identity, count: u64 };
fn catalog(s: *State, bytes: []const u8) !Catalog {
    var d = Decoder{ .bytes = bytes };
    if (!std.mem.eql(u8, try d.take(8), "CELLCAT1")) return error.Corrupt;
    const store = (try d.take(32))[0..32].*;
    const count = try d.num();
    inline for (std.meta.fields(Limits)) |f| if (try d.num() != @field(s.limits, f.name)) return error.LimitsMismatch;
    if (d.bytes.len != 0 or count > s.limits.branches) return error.Corrupt;
    return .{ .store = store, .count = count };
}
fn hex(a: A, bytes: []const u8) ![]u8 {
    const out = try a.alloc(u8, try std.math.mul(usize, bytes.len, 2));
    const alphabet = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[2 * i] = alphabet[b >> 4];
        out[2 * i + 1] = alphabet[b & 15];
    }
    return out;
}
fn unhex(a: A, bytes: []const u8) ![]u8 {
    if (bytes.len % 2 != 0) return error.Corrupt;
    const out = try a.alloc(u8, bytes.len / 2);
    errdefer a.free(out);
    _ = std.fmt.hexToBytes(out, bytes) catch return error.Corrupt;
    return out;
}
fn branchKey(a: A, branch: []const u8) ![]u8 {
    const encoded = try hex(a, branch);
    defer a.free(encoded);
    return std.mem.concat(a, u8, &.{ "cell/v1/branch/", encoded });
}
/// Exact ordered encoding: order is an intent field; permuting mutations conflicts.
pub fn canonicalIntent(a: A, store: Identity, r: Request, mutations: []const Mutation) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try append(a, &out, "CELLINT1");
    try append(a, &out, &store);
    try field(a, &out, r.branch);
    try append(a, &out, &r.principal);
    try number(a, &out, r.epoch);
    try append(a, &out, &r.id);
    try number(a, &out, @intFromBool(r.expected != null));
    if (r.expected) |h| try append(a, &out, &h);
    switch (r.operation) {
        .write => try number(a, &out, 0),
        .bootstrap => |seed| {
            try number(a, &out, 1);
            try number(a, &out, @intFromBool(seed != null));
            if (seed) |v| {
                try append(a, &out, &v.store);
                try append(a, &out, &v.descriptor);
                try append(a, &out, &v.data_root);
            }
        },
        .rotate => |epoch| {
            try number(a, &out, 2);
            try number(a, &out, epoch);
        },
        .retire => |floor| {
            try number(a, &out, 3);
            try number(a, &out, floor);
        },
    }
    try number(a, &out, mutations.len);
    for (mutations) |m| {
        try field(a, &out, m.key);
        try number(a, &out, @intFromBool(m.value != null));
        if (m.value) |v| try field(a, &out, v);
    }
    return out.toOwnedSlice(a);
}
pub fn intentHash(a: A, store: Identity, r: Request, mutations: []const Mutation) !Identity {
    const bytes = try canonicalIntent(a, store, r, mutations);
    defer a.free(bytes);
    var h: Identity = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &h, .{});
    return h;
}
fn receiptKey(a: A, r: Request) ![]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("CELLSCOPE1");
    h.update(r.branch);
    h.update(&r.principal);
    h.update(&r.id);
    var digest: Identity = undefined;
    h.final(&digest);
    var bytes: [40]u8 = undefined;
    std.mem.writeInt(u64, bytes[0..8], r.epoch, .big);
    bytes[8..40].* = digest;
    return hex(a, &bytes);
}
const ListIterator = struct {
    bytes: []const u8,
    const Entry = struct { key: []const u8, leaf: [48]u8 };
    fn next(it: *ListIterator) !?Entry {
        if (it.bytes.len == 0) return null;
        if (it.bytes.len < 4) return error.Corrupt;
        const n = std.mem.readInt(u32, it.bytes[0..4], .little);
        if (n > it.bytes.len - 4 or it.bytes.len - 4 - n < 48) return error.Corrupt;
        const e = Entry{ .key = it.bytes[4..][0..n], .leaf = it.bytes[4 + n ..][0..48].* };
        it.bytes = it.bytes[4 + n + 48 ..];
        return e;
    }
};
fn keyEpoch(key: []const u8) !u64 {
    if (key.len != 80) return error.Corrupt;
    var bytes: [8]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, key[0..16]) catch return error.Corrupt;
    return std.mem.readInt(u64, &bytes, .big);
}
fn commitLocked(s: *State, r: Request, mutations: []const Mutation) !Outcome {
    const a = s.allocator;
    const l = s.limits;
    if (r.branch.len == 0 or r.branch.len > l.branch_bytes or r.epoch == 0) return .{ .refused = .invalid };
    if (mutations.len > l.mutations) return error.Budget;
    if (r.operation != .write and mutations.len != 0) return error.Invalid;
    var intent_size: u64 = 512 + @as(u64, @intCast(r.branch.len));
    for (mutations, 0..) |m, i| {
        try checkKey(l, m.key);
        if (m.value) |v| if (v.len > l.value_bytes) return error.Budget;
        intent_size = try std.math.add(u64, intent_size, 24 + m.key.len + (if (m.value) |v| @as(u64, @intCast(v.len)) else 0));
        for (mutations[0..i]) |previous| if (overlaps(previous.key, m.key)) return error.Invalid;
    }
    if (intent_size > l.receipt_bytes or intent_size > l.output_bytes) return error.Budget;
    const intent = try canonicalIntent(a, s.store, r, mutations);
    defer a.free(intent);
    var digest: Identity = undefined;
    std.crypto.hash.sha2.Sha256.hash(intent, &digest, .{});
    if (!same(digest, r.intent_hash)) return .{ .conflict = .altered_intent };
    const key = try branchKey(a, r.branch);
    defer a.free(key);
    const old_head = try head(s, key);
    const old_buf = if (old_head) |h| try get(s, h) else c.rural_grove_buf{ .ptr = null, .len = 0 };
    defer free(old_buf);
    var empty: Hash = undefined;
    try status(c.rural_grove_map_empty(s.engine, &empty));
    var d: Descriptor = if (old_head != null) try decodeDescriptor(buf(old_buf)) else .{ .store = s.store, .branch = r.branch, .data = empty, .receipts = empty, .sequence = 0, .epoch = r.epoch, .floor = r.epoch };
    if (!same(d.store, s.store) or !std.mem.eql(u8, d.branch, r.branch)) return error.Corrupt;
    const receipt_key = try receiptKey(a, r);
    defer a.free(receipt_key);
    // Retired identities can never be admitted again, even if their receipt was removed.
    if (r.epoch < d.floor) return .{ .refused = .epoch };
    if (try lookup(s, d.receipts, receipt_key)) |leaf| {
        if (leafSize(leaf) > l.receipt_bytes or leafSize(leaf) > l.output_bytes) return error.Corrupt;
        const b = try get(s, leaf[1..35].*);
        defer free(b);
        var decoder = Decoder{ .bytes = buf(b) };
        if (!std.mem.eql(u8, try decoder.take(8), "CELLREC1")) return error.Corrupt;
        const original = try decoder.field();
        if (!std.mem.eql(u8, original, intent)) return .{ .conflict = .altered_intent };
        if (decoder.bytes.len != 58 or b.len != leafSize(leaf)) return error.Corrupt;
        return .{ .replay = .{ .bytes = try a.dupe(u8, buf(b)), .allocator = a } };
    }
    if (r.epoch != d.epoch) return .{ .refused = .epoch };
    if (old_head == null and r.operation != .bootstrap) return .{ .refused = .missing_branch };
    if (old_head != null and r.operation == .bootstrap) return .{ .conflict = .branch_exists };
    if ((old_head == null) != (r.expected == null) or (if (old_head) |h| !same(h, r.expected.?) else false)) return .{ .conflict = .stale_head };
    d.sequence = std.math.add(u64, d.sequence, 1) catch return error.Exhausted;
    const catalog_head = try head(s, catalog_key) orelse return error.Corrupt;
    const cat_buf = try get(s, catalog_head);
    defer free(cat_buf);
    const cat = try catalog(s, buf(cat_buf));
    if (!same(cat.store, s.store)) return error.Corrupt;
    var next_catalog: ?Hash = null;
    switch (r.operation) {
        .bootstrap => |seed| {
            if (cat.count == l.branches) return error.Budget;
            if (seed) |v| {
                if (!same(v.store, s.store)) return .{ .refused = .foreign_store };
                const b = try get(s, v.descriptor);
                defer free(b);
                const source = try decodeDescriptor(buf(b));
                if (!same(source.store, s.store) or !same(source.data, v.data_root)) return .{ .refused = .foreign_store };
                d.data = v.data_root;
                // Preserve monotone record revisions without copying the sealed map.
                d.sequence = std.math.add(u64, source.sequence, 1) catch return error.Exhausted;
            }
        },
        .rotate => |epoch| {
            const next = std.math.add(u64, d.epoch, 1) catch return error.Exhausted;
            if (epoch != next) return .{ .refused = .epoch };
            d.epoch = epoch;
        },
        .retire => |floor| {
            if (floor <= d.floor or floor > d.epoch) return .{ .refused = .epoch };
            d.floor = floor;
        },
        .write => {},
    }
    var count = try mapLen(s, d.data);
    var receipt_count = try mapLen(s, d.receipts);
    if (count > l.map_entries or receipt_count > l.receipts) return error.Budget;
    // Count complete prospective map before creating forks or writing blobs.
    for (mutations) |m| {
        const encoded = try hex(a, m.key);
        defer a.free(encoded);
        const exists = (try lookup(s, d.data, encoded)) != null;
        if (m.value != null and !exists) count += 1;
        if (m.value == null and exists) count -= 1;
    }
    if (count > l.map_entries) return error.Budget;
    const retiring = r.operation == .retire;
    const retired = if (retiring) try list(s, d.receipts) else c.rural_grove_buf{ .ptr = null, .len = 0 };
    defer free(retired);
    if (retiring) {
        if (retired.len > receipt_count * 132) return error.Corrupt;
        var it = ListIterator{ .bytes = buf(retired) };
        var seen: u64 = 0;
        while (try it.next()) |e| {
            seen += 1;
            if (try keyEpoch(e.key) < d.floor) receipt_count -= 1;
        }
        if (seen != try mapLen(s, d.receipts)) return error.Corrupt;
    }
    if (receipt_count >= l.receipts) return error.Budget;
    // All adapter allocations for the returned receipt happen before durable CAS.
    var result: std.ArrayList(u8) = .empty;
    defer result.deinit(a);
    try result.ensureTotalCapacityPrecise(a, intent.len + 74);
    try append(a, &result, "CELLREC1");
    try field(a, &result, intent);
    var data_fork: u64 = 0;
    try status(c.rural_grove_map_fork(s.engine, &d.data, &data_fork));
    defer if (data_fork != 0) {
        _ = c.rural_grove_map_drop(s.engine, data_fork);
    };
    for (mutations) |m| {
        const encoded = try hex(a, m.key);
        defer a.free(encoded);
        var leaf: [48]u8 = @splat(0);
        if (m.value) |v| {
            var record: std.ArrayList(u8) = .empty;
            defer record.deinit(a);
            try append(a, &record, "CELLVAL1");
            try number(a, &record, d.sequence);
            try append(a, &record, v);
            leaf = makeLeaf(try put(s, record.items), record.items.len);
        } else leaf[0] = 2;
        try status(c.rural_grove_map_set(s.engine, data_fork, encoded.ptr, encoded.len, &leaf));
    }
    if (mutations.len != 0) {
        try status(c.rural_grove_map_seal(s.engine, data_fork, &d.data));
        data_fork = 0;
    }
    try append(a, &result, &d.data);
    try number(a, &result, d.sequence);
    try number(a, &result, d.epoch);
    try number(a, &result, d.floor);
    const owned = try result.toOwnedSlice(a);
    errdefer a.free(owned);
    const result_hash = try put(s, owned);
    var receipt_fork: u64 = 0;
    try status(c.rural_grove_map_fork(s.engine, &d.receipts, &receipt_fork));
    defer if (receipt_fork != 0) {
        _ = c.rural_grove_map_drop(s.engine, receipt_fork);
    };
    if (retiring) {
        var it = ListIterator{ .bytes = buf(retired) };
        while (try it.next()) |e| if (try keyEpoch(e.key) < d.floor) {
            var removed: [48]u8 = @splat(0);
            removed[0] = 2;
            try status(c.rural_grove_map_set(s.engine, receipt_fork, e.key.ptr, e.key.len, &removed));
        };
    }
    const leaf = makeLeaf(result_hash, owned.len);
    try status(c.rural_grove_map_set(s.engine, receipt_fork, receipt_key.ptr, receipt_key.len, &leaf));
    try status(c.rural_grove_map_seal(s.engine, receipt_fork, &d.receipts));
    receipt_fork = 0;
    var descriptor = try encodeDescriptor(a, d);
    defer descriptor.deinit(a);
    const next_head = try put(s, descriptor.items);
    if (old_head == null) {
        var cat_bytes = try encodeCatalog(a, s.store, cat.count + 1, l);
        defer cat_bytes.deinit(a);
        next_catalog = try put(s, cat_bytes.items);
    }
    if (fixture) if (s.hook) |hook| if (hook(.before_publish)) return error.RootUnknown;
    var ops = [_]c.rural_grove_cas_op{ casOp(key, old_head, next_head), casOp(catalog_key, catalog_head, next_catalog orelse catalog_head) };
    publish(s, ops[0..if (next_catalog != null) @as(usize, 2) else 1]) catch |err| {
        if (err == error.CasMismatch) {
            a.free(owned);
            return .{ .conflict = .stale_head };
        }
        return err;
    };
    if (fixture) if (s.hook) |hook| if (hook(.after_publish)) return error.RootUnknown;
    return .{ .committed = .{ .bytes = owned, .allocator = a } };
}

// Shared authenticated CELL wire decoding; ownership is supplied by each adapter.
const DecodedValue = struct { bytes: []const u8, revision: u64 };
fn decodeValue(bytes: []const u8, size: u64) !DecodedValue {
    if (size < 16 or bytes.len != size or !std.mem.eql(u8, bytes[0..8], "CELLVAL1")) return error.Corrupt;
    return .{ .bytes = bytes[16..], .revision = std.mem.readInt(u64, bytes[8..16], .little) };
}

/// Internal compile-time integration seam. Only native_grove.zig instantiates
/// this factory; ordinary CELL consumers have no Grove module dependency.
/// Backend is trusted implementation code, not a caller-supplied capability.
pub fn NativeAdapter(comptime Backend: type) type {
    if (!std.mem.eql(u8, @typeName(Backend), "native_grove.Backend"))
        @compileError("CELL native backend is reserved for native_grove.Backend");
    return struct {
        pub const Value = DecodedValue;
        pub const NativeRow = struct { key: []const u8, value: Value };
        pub const Scratch = struct { listing: []u8, work: []u8, output: []u8 };
        pub const Budget = struct { entries: u64 = std.math.maxInt(u64), bytes: u64 = std.math.maxInt(u64) };
        pub const Cancel = struct {
            flag: ?*const std.atomic.Value(bool) = null,
            fn check(self: Cancel) !void {
                if (self.flag) |flag| if (flag.load(.acquire)) return error.Cancelled;
            }
        };
        pub const NativePage = struct { rows: []const NativeRow, more: bool, work_entries: u64, list_bytes: u64, charged_bytes: u64 };
        const ViewHandle = opaque {};
        const Prepared = struct { snapshot: Snapshot, limits: Limits, lease: Backend.Lease };
        pub const View = struct {
            handle: *ViewHandle,
            fn inner(self: *const View) *Prepared {
                return @ptrCast(@alignCast(self.handle));
            }
            pub fn identity(self: *const View) Identity {
                return self.inner().snapshot.store;
            }
            pub fn descriptor(self: *const View) Hash {
                return self.inner().snapshot.descriptor;
            }
            pub fn data_root(self: *const View) Hash {
                return self.inner().snapshot.data_root;
            }
            pub fn sequence(self: *const View) u64 {
                return self.inner().snapshot.sequence;
            }
            pub fn epoch(self: *const View) u64 {
                return self.inner().snapshot.epoch;
            }
            pub fn floor(self: *const View) u64 {
                return self.inner().snapshot.floor;
            }
            pub fn release(self: *View) void {
                const p = self.inner();
                const s: *State = @ptrCast(@alignCast(p.snapshot.owner));
                // Keep CELL's pin until the native owner lease is gone. Close
                // sees the pin and refuses instead of waiting on this lease.
                p.lease.release();
                s.lock();
                defer s.unlock();
                for (s.pins) |*pin| if (pin.token == p.snapshot.token) {
                    pin.token = 0;
                    s.allocator.free(p.snapshot.backing);
                    s.allocator.destroy(p);
                    self.* = undefined;
                    return;
                };
                unreachable;
            }
            pub fn read(self: *const View, key: []const u8, scratch: []u8) !?Value {
                const p = self.inner();
                try checkKey(p.limits, key);
                var encoded: [4096]u8 = undefined;
                var encoder = std.heap.FixedBufferAllocator.init(&encoded);
                const path = try hex(encoder.allocator(), key);
                const leaf = try p.lease.get(scratch, path) orelse return null;
                return try readValue(p, leaf, scratch);
            }
            pub fn scan(self: *const View, prefix: []const u8, after: ?[]const u8, limit: usize, scratch: Scratch, budget: Budget, cancel: Cancel) !NativePage {
                const p = self.inner();
                const l = p.limits;
                try cancel.check();
                if (prefix.len > l.key_bytes or (if (after) |v| v.len > l.key_bytes else false) or limit == 0 or limit > l.map_entries) return error.Budget;
                var charged: u64 = 0;
                // Charge all Root workspace reservations, including listing
                // traversal temporaries that Root does not expose separately.
                try charge(&charged, scratch.listing.len, budget.bytes);
                try charge(&charged, scratch.work.len, budget.bytes);
                const count = try p.lease.len(scratch.work);
                if (count > l.map_entries or count > l.scan_work or count > budget.entries) return error.Budget;
                try cancel.check();
                const listing = try p.lease.list(scratch.listing, "");
                try cancel.check();
                if (listing.entries.len != count) return error.Corrupt;
                var output = std.heap.FixedBufferAllocator.init(scratch.output);
                const a = output.allocator();
                const capacity: usize = @intCast(@min(count, limit));
                var used: u64 = 0;
                const padding = if (capacity == 0) 0 else std.mem.alignForward(usize, @intFromPtr(scratch.output.ptr), @alignOf(NativeRow)) - @intFromPtr(scratch.output.ptr);
                const row_bytes = padding + try std.math.mul(u64, capacity, @sizeOf(NativeRow));
                try charge(&used, row_bytes, l.output_bytes);
                try charge(&charged, row_bytes, budget.bytes);
                const rows = try a.alloc(NativeRow, capacity);
                var n: usize = 0;
                var list_bytes: u64 = 0;
                var more = false;
                for (listing.entries) |entry| {
                    try cancel.check();
                    const leaf = entry.leaf orelse return error.Corrupt;
                    if (entry.name.len == 0 or entry.name.len > 2 * l.key_bytes) return error.Corrupt;
                    try charge(&list_bytes, 52 + entry.name.len, count * (52 + 2 * l.key_bytes));
                    var key_buffer: [2048]u8 = undefined;
                    var decoder = std.heap.FixedBufferAllocator.init(&key_buffer);
                    const key = try unhex(decoder.allocator(), entry.name);
                    try checkKey(l, key);
                    // Decoding skipped keys is work too.
                    try charge(&charged, key.len, budget.bytes);
                    if (!std.mem.startsWith(u8, key, prefix) or (if (after) |v| !std.mem.lessThan(u8, v, key) else false)) continue;
                    if (n == capacity) {
                        more = true;
                        continue;
                    }
                    const size = try valueSize(p, leaf);
                    try charge(&charged, size, budget.bytes);
                    try charge(&used, key.len + size - 16, l.output_bytes);
                    try charge(&charged, key.len + size - 16, budget.bytes);
                    const value_read = try readValue(p, leaf, scratch.work);
                    try cancel.check();
                    rows[n] = .{ .key = try a.dupe(u8, key), .value = .{
                        .bytes = try a.dupe(u8, value_read.bytes),
                        .revision = value_read.revision,
                    } };
                    n += 1;
                }
                try cancel.check();
                return .{ .rows = rows[0..n], .more = more, .work_entries = count, .list_bytes = list_bytes, .charged_bytes = charged };
            }
        };
        fn charge(total: *u64, amount: u64, ceiling: u64) !void {
            total.* = std.math.add(u64, total.*, amount) catch return error.Budget;
            if (total.* > ceiling) return error.Budget;
        }
        fn valueSize(p: *const Prepared, leaf: [48]u8) !u64 {
            const size = leafSize(leaf);
            if (size < 16 or size - 16 > p.limits.value_bytes) return error.Corrupt;
            if (size - 16 > p.limits.output_bytes) return error.Budget;
            return size;
        }
        fn readValue(p: *const Prepared, leaf: [48]u8, scratch: []u8) !Value {
            const size = try valueSize(p, leaf);
            const bytes = try p.lease.blob(scratch, leaf[1..35].*, null);
            return decodeValue(bytes, size);
        }
        pub fn capture(cell: *Cell, snapshot: Snapshot, preparation_scratch: []u8) !View {
            const s = cell.inner();
            s.lock();
            defer s.unlock();
            try validSnapshot(s, snapshot);
            if (s.fenced) return error.Fenced;
            var free_pin: ?*Pin = null;
            for (s.pins) |*pin| if (pin.token == 0) {
                free_pin = pin;
                break;
            };
            const pin = free_pin orelse return error.SnapshotBudget;
            if (s.next_pin == std.math.maxInt(u64)) return error.Exhausted;
            const p = try s.allocator.create(Prepared);
            errdefer s.allocator.destroy(p);
            const backing = try s.allocator.dupe(u8, snapshot.backing);
            errdefer s.allocator.free(backing);
            const d = try decodeDescriptor(backing);
            // Root capture unwinds its lease on authentication/scratch failure.
            var lease = try Backend.capture(s.engine, snapshot.data_root, preparation_scratch);
            errdefer lease.release();
            if (try lease.len(preparation_scratch) > s.limits.map_entries) return error.Budget;
            p.* = .{ .snapshot = snapshot, .limits = s.limits, .lease = lease };
            p.snapshot.backing = backing;
            p.snapshot.branch = d.branch;
            p.snapshot.token = s.next_pin;
            pin.* = .{ .token = s.next_pin, .descriptor = snapshot.descriptor };
            s.next_pin += 1;
            return .{ .handle = @ptrCast(p) };
        }
    };
}
