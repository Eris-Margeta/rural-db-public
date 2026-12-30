//! GROVE C ABI engine and arena, per GROVE SPEC sections 1, 2 and 8.
//! Depends on std and storage APIs; returned buffers belong to the caller.
const std = @import("std");
const grove_v1 = @import("grove_build").grove_v1;
const journal = @import("storage/journal.zig");
const receipt_log = @import("storage/receipt_log.zig");
const arena = @import("storage/arena.zig");
const tree_seal = @import("storage/tree_seal.zig");
const Map = @import("storage/persistent_map.zig").Map;
const Tree = struct { map: Map, sealed: tree_seal.Sealed };
const Io = std.Io;
const gpa = std.heap.smp_allocator;
const Buf = extern struct { ptr: ?[*]u8 = null, len: usize = 0 };
const Engine = struct {
    threaded: Io.Threaded,
    mutex: Io.Mutex = .init,
    root: Io.Dir,
    lock: Io.File = undefined,
    arena: arena.Arena,
    log: receipt_log.ReceiptLog,
    forks: std.AutoHashMap(u64, Map),
    next_fork: u64 = 1,
    trees: std.AutoHashMap([34]u8, Tree),
    empty_tree: [34]u8 = undefined,
    last_error: [512]u8 = undefined,
    last_error_len: usize = 0,

    fn fail(self: *Engine, e: anyerror) i32 {
        const name = @errorName(e);
        self.last_error_len = @min(name.len, self.last_error.len);
        @memcpy(self.last_error[0..self.last_error_len], name[0..self.last_error_len]);
        return code(e);
    }
};
fn code(e: anytype) i32 {
    return switch (@as(anyerror, e)) {
        error.NotFound => 1,
        error.Redacted => if (grove_v1) 9 else 8,
        error.Immutable => 2,
        error.InvalidRecord, error.InvalidPath, error.InvalidNode, error.InvalidKey, error.InvalidLeaf, error.InvalidSealedMeta => 3,
        error.UnknownFork => 4,
        error.ChainBroken => 5,
        error.CasMismatch => 6,
        error.FieldTooLarge, error.BlobTooLarge, error.OutOfMemory, error.NoSpaceLeft, error.SegmentLimitExceeded, error.LogLimitExceeded, error.LimitExceeded => 7,
        else => 8,
    };
}
fn bytes(ptr: ?[*]const u8, len: usize) ![]const u8 {
    if (len == 0) return &.{};
    return (ptr orelse return error.InvalidPath)[0..len];
}
export fn rural_grove_abi_version() callconv(.c) u32 {
    return if (grove_v1) 0x00010003 else 0x00010000;
}
export fn rural_grove_open(dir: ?[*]const u8, dir_len: usize, out: *?*Engine) callconv(.c) i32 {
    out.* = null;
    const e = gpa.create(Engine) catch |err| return code(err);
    e.* = .{ .threaded = Io.Threaded.init(gpa, .{}), .root = undefined, .arena = undefined, .log = undefined, .forks = std.AutoHashMap(u64, Map).init(gpa), .trees = std.AutoHashMap([34]u8, Tree).init(gpa) };
    e.mutex.lockUncancelable(e.threaded.io());
    const result = open(e, dir, dir_len);
    e.mutex.unlock(e.threaded.io());
    if (result) |_| {
        out.* = e;
        return 0;
    } else |err| {
        const status = e.fail(err);
        e.forks.deinit();
        e.trees.deinit();
        e.threaded.deinit();
        gpa.destroy(e);
        return status;
    }
}
fn open(e: *Engine, dir: ?[*]const u8, len: usize) !void {
    if (len == 0 or len > 4096) return error.InvalidPath;
    const path = try bytes(dir, len);
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    const io = e.threaded.io();
    try Io.Dir.cwd().createDirPath(io, path);
    e.root = try Io.Dir.cwd().openDir(io, path, .{});
    errdefer e.root.close(io);
    e.lock = journal.acquireOwnerLock(e.root, io) catch return error.LockUnavailable;
    errdefer e.lock.close(io);
    e.arena = try arena.Arena.open(gpa, io, e.root, "arena", .{ .redaction = grove_v1 });
    errdefer e.arena.close();
    e.log = try receipt_log.ReceiptLog.open(gpa, io, e.root, "log", .{ .chain_v1 = grove_v1 });
    errdefer e.log.close();
    var map = Map.init(gpa);
    errdefer map.deinit();
    var sealed = try tree_seal.seal(gpa, &map);
    errdefer sealed.deinit(gpa);
    const hash = try treeRoot(e, &map, &sealed);
    try e.trees.put(hash, .{ .map = map, .sealed = sealed });
    e.empty_tree = hash;
}
export fn rural_grove_close(e: ?*Engine) callconv(.c) void {
    const engine = e orelse return;
    var forks = engine.forks.valueIterator();
    while (forks.next()) |map| map.deinit();
    engine.forks.deinit();
    var trees = engine.trees.valueIterator();
    while (trees.next()) |tree| {
        tree.sealed.deinit(gpa);
        tree.map.deinit();
    }
    engine.trees.deinit();
    engine.log.close();
    engine.arena.close();
    engine.lock.close(engine.threaded.io());
    engine.root.close(engine.threaded.io());
    engine.threaded.deinit();
    gpa.destroy(engine);
}
export fn rural_grove_last_error(e: *Engine, buf: ?[*]u8, cap: usize) callconv(.c) usize {
    if (buf) |ptr| @memcpy(ptr[0..@min(cap, e.last_error_len)], e.last_error[0..@min(cap, e.last_error_len)]);
    return e.last_error_len;
}
export fn rural_grove_buf_free(buf: Buf) callconv(.c) void {
    if (buf.ptr) |ptr| gpa.free(ptr[0..buf.len]);
}
export fn rural_grove_arena_put(e: *Engine, ptr: ?[*]const u8, len: usize, out: *[34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    if (len > e.arena.options.max_blob_bytes) return e.fail(error.BlobTooLarge);
    const data = bytes(ptr, len) catch |err| return e.fail(err);
    out.* = e.arena.put(data) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_arena_get(e: *Engine, hash: *const [34]u8, whole: i32, start: u64, end: u64, out: *Buf) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = .{};
    const data = e.arena.get(gpa, hash.*, if (whole != 0) null else .{ .start = start, .end = end }) catch |err| {
        if (err == error.InvalidRange) return 0;
        return e.fail(err);
    };
    out.* = .{ .ptr = data.ptr, .len = data.len };
    return 0;
}
export fn rural_grove_arena_has(e: *Engine, hash: *const [34]u8, out: *i32) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = 0;
    out.* = @intFromBool(e.arena.has(hash.*) catch |err| return e.fail(err));
    return 0;
}
export fn rural_grove_arena_put_sealed(e: *Engine, ct: ?[*]const u8, len: usize, key: ?[*]const u8, key_len: usize, size: u64, out: *[34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    if (len > e.arena.options.max_blob_bytes) return e.fail(error.BlobTooLarge);
    if (key_len == 0 or key_len > 255) return e.fail(error.InvalidSealedMeta);
    const data = bytes(ct, len) catch |err| return e.fail(err);
    const key_id = bytes(key, key_len) catch |err| return e.fail(err);
    out.* = e.arena.putSealed(data, .{ .key_id = key_id, .bucketed_size = size }) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_arena_sealed_meta(e: *Engine, hash: *const [34]u8, found: *i32, size: *u64, out: *Buf) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    found.* = 0;
    size.* = 0;
    out.* = .{};
    const meta = (e.arena.sealedMeta(gpa, hash.*) catch |err| return e.fail(err)) orelse return 0;
    found.* = 1;
    size.* = meta.bucketed_size;
    out.* = .{ .ptr = @constCast(meta.key_id.ptr), .len = meta.key_id.len };
    return 0;
}

pub const CasOp = extern struct {
    key: ?[*]const u8,
    key_len: usize,
    has_expected: i32,
    expected: [34]u8,
    has_new: i32,
    new: [34]u8,
};
comptime {
    if (grove_v1) {
        @export(&rural_grove_arena_redact, .{ .name = "rural_grove_arena_redact" });
        @export(&rural_grove_cas_all, .{ .name = "rural_grove_cas_all" });
        @export(&rural_grove_map_list_entries, .{ .name = "rural_grove_map_list_entries" });
    }
}
fn rural_grove_arena_redact(e: *Engine, address: *const [34]u8, ciphertext: *const [34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    e.arena.redact(address.*, ciphertext.*) catch |err| return e.fail(err);
    return 0;
}
fn rural_grove_cas_all(e: *Engine, ops: [*]const CasOp, n: usize, mismatch_index: *u64, has_current: *i32, current: *[34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    mismatch_index.* = 0;
    has_current.* = 0;
    current.* = @splat(0);
    if (n == 0 or n > 16) return e.fail(error.InvalidRecord);
    var batch: [16]receipt_log.ReceiptLog.CasOp = undefined;
    for (ops[0..n], 0..) |op, i| {
        if (op.key_len == 0 or op.key_len > 512) return e.fail(error.InvalidKey);
        batch[i] = .{
            .key = bytes(op.key, op.key_len) catch |err| return e.fail(err),
            .expected = if (op.has_expected != 0) op.expected else null,
            .new = if (op.has_new != 0) op.new else null,
        };
    }
    const result = e.log.casAll(batch[0..n]) catch |err| return e.fail(err);
    switch (result) {
        .swapped => return 0,
        .mismatch => |mismatch| {
            mismatch_index.* = @intCast(mismatch.index);
            if (mismatch.current) |value| {
                has_current.* = 1;
                current.* = value;
            }
            return e.fail(error.CasMismatch);
        },
    }
}

fn mapPath(ptr: ?[*]const u8, len: usize, root: bool) error{InvalidPath}![]const u8 {
    if (len == 0 and root) return "";
    if (len == 0 or len > 4096) return error.InvalidPath;
    const path = try bytes(ptr, len);
    if (!std.unicode.utf8ValidateSlice(path)) return error.InvalidPath;
    var segments = std.mem.splitScalar(u8, path, '/');
    // At most len + 1 segments.
    for (0..len + 1) |_| {
        const segment = segments.next() orelse break;
        if (segment.len == 0 or std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return error.InvalidPath;
    }
    return path;
}
fn mapGet(map: *const Map, path: []const u8, found: *i32, leaf: *[48]u8) void {
    found.* = 0;
    leaf.* = @splat(0);
    if (map.get(path)) |value| {
        leaf.* = value[0..48].*;
        found.* = 1;
    }
}
fn appendName(out: *std.ArrayList(u8), name: []const u8) !void {
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(name.len), .little);
    try out.appendSlice(gpa, &prefix);
    try out.appendSlice(gpa, name);
}
fn ownedBuf(out: *std.ArrayList(u8)) !Buf {
    const data = try out.toOwnedSlice(gpa);
    return .{ .ptr = data.ptr, .len = data.len };
}
export fn rural_grove_map_empty(e: *Engine, out: *[34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = e.empty_tree;
    return 0;
}
export fn rural_grove_map_fork(e: *Engine, base: *const [34]u8, out: *u64) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = 0;
    const tree = loadTree(e, base.*) catch |err| return e.fail(err);
    if (e.next_fork == std.math.maxInt(u64)) return e.fail(error.LimitExceeded);
    var map = tree.map.clone();
    e.forks.put(e.next_fork, map) catch |err| {
        map.deinit();
        return e.fail(err);
    };
    out.* = e.next_fork;
    e.next_fork += 1;
    return 0;
}
export fn rural_grove_map_get(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, found: *i32, leaf: *[48]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    found.* = 0;
    leaf.* = @splat(0);
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const path = mapPath(ptr, len, false) catch |err| return e.fail(err);
    mapGet(map, path, found, leaf);
    return 0;
}
export fn rural_grove_map_get_sealed(e: *Engine, hash: *const [34]u8, ptr: ?[*]const u8, len: usize, found: *i32, leaf: *[48]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    found.* = 0;
    leaf.* = @splat(0);
    const tree = loadTree(e, hash.*) catch |err| return e.fail(err);
    const path = mapPath(ptr, len, false) catch |err| return e.fail(err);
    mapGet(&tree.map, path, found, leaf);
    return 0;
}
const NodeSink = struct {
    engine: *Engine,
    pub fn putNode(self: @This(), node: []const u8) !void {
        _ = try self.engine.arena.put(node);
    }
};
fn treeRoot(e: *Engine, map: *const Map, sealed: *const tree_seal.Sealed) ![34]u8 {
    return if (grove_v1) tree_seal.v1.seal(gpa, map, NodeSink{ .engine = e }) else sealed.root;
}
// Recovery runs under the ABI mutex and publishes only fully verified trees.
fn loadTree(e: *Engine, hash: [34]u8) !*Tree {
    if (e.trees.getPtr(hash)) |tree| return tree;
    if (!grove_v1) return error.NotFound;
    var map = Map.init(gpa);
    errdefer map.deinit();
    var decoder = NodeDecoder{ .engine = e, .map = &map };
    _ = try decoder.read(hash, null);
    // Reject noncanonical partitions as well as malformed node contents.
    const rebuilt = try tree_seal.v1.sealRoot(gpa, &map);
    if (!std.mem.eql(u8, &hash, &rebuilt)) return error.ChainBroken;
    var sealed = try tree_seal.seal(gpa, &map);
    errdefer sealed.deinit(gpa);
    try e.trees.put(hash, .{ .map = map, .sealed = sealed });
    return e.trees.getPtr(hash) orelse return error.NotFound;
}

const NodeDecoder = struct {
    engine: *Engine,
    map: *Map,
    last: [4096]u8 = undefined,
    last_len: usize = 0,

    fn read(self: *@This(), hash: [34]u8, expected_level: ?u8) anyerror!u64 {
        const data = self.engine.arena.get(gpa, hash, null) catch |err| {
            if (err == error.Corrupt) return error.ChainBroken;
            return err;
        };
        defer gpa.free(data);
        if (!std.mem.eql(u8, &hash, &arena.blake3Multihash(data))) return error.ChainBroken;
        if (data.len < 5) return error.ChainBroken;
        const level = data[0];
        if (expected_level) |expected| {
            if (level != expected) return error.ChainBroken;
        }
        const count = std.mem.readInt(u32, data[1..5], .little);
        if (count > tree_seal.v1.max_entries or (count == 0 and (level != 0 or expected_level != null))) return error.ChainBroken;
        var offset: usize = 5;
        var leaves: u64 = 0;
        for (0..count) |_| {
            if (data.len - offset < 2) return error.ChainBroken;
            const len = std.mem.readInt(u16, data[offset..][0..2], .little);
            offset += 2;
            if (data.len - offset < len) return error.ChainBroken;
            const path = data[offset..][0..len];
            _ = mapPath(path.ptr, path.len, false) catch return error.ChainBroken;
            offset += len;
            if (level == 0) {
                if (data.len - offset < 48) return error.ChainBroken;
                const leaf = data[offset..][0..48];
                validateV1Leaf(leaf) catch return error.ChainBroken;
                if (leaf[0] == 2) return error.ChainBroken;
                if (self.last_len != 0 and !std.mem.lessThan(u8, self.last[0..self.last_len], path)) return error.ChainBroken;
                const next = try self.map.put(path, leaf);
                self.map.deinit();
                self.map.* = next;
                @memcpy(self.last[0..len], path);
                self.last_len = len;
                offset += 48;
                leaves += 1;
            } else {
                if (data.len - offset < 42) return error.ChainBroken;
                const child = data[offset..][0..34].*;
                const under = std.mem.readInt(u64, data[offset + 34 ..][0..8], .little);
                offset += 42;
                // Strictly decreasing levels bound recursion and reject cycles.
                const actual = try self.read(child, level - 1);
                if (actual != under or !std.mem.eql(u8, self.last[0..self.last_len], path)) return error.ChainBroken;
                leaves = std.math.add(u64, leaves, actual) catch return error.ChainBroken;
            }
        }
        if (offset != data.len) return error.ChainBroken;
        return leaves;
    }
};

fn validateV1Leaf(leaf: *const [48]u8) !void {
    const mode = std.mem.readInt(u32, leaf[35..39], .little);
    const valid_mode = switch (leaf[0]) {
        0 => mode == 0o100644 or mode == 0o100755,
        1 => mode == 0o120000,
        2 => mode == 0,
        3 => mode == 0o160000,
        else => false,
    };
    if (!valid_mode or leaf[39] > 1 or (leaf[39] != 0 and leaf[0] != 0)) return error.InvalidLeaf;
    if (leaf[0] == 2) {
        if (!std.mem.allEqual(u8, leaf[1..35], 0)) return error.InvalidLeaf;
    } else {
        if ((leaf[1] != 0x1e and leaf[1] != 0x12) or leaf[2] != 0x20) return error.InvalidLeaf;
        if (leaf[0] == 3 and std.mem.readInt(u64, leaf[40..48], .little) != 40) return error.InvalidLeaf;
    }
}
export fn rural_grove_map_set(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, leaf: *const [48]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const path = mapPath(ptr, len, false) catch |err| return e.fail(err);
    if (grove_v1) {
        validateV1Leaf(leaf) catch |err| return e.fail(err);
    } else {
        if (leaf[0] > 2 or leaf[39] > 1) return e.fail(error.InvalidLeaf);
        if (leaf[0] != 2 and !std.mem.allEqual(u8, leaf[1..35], 0) and
            !((leaf[1] == 0x1e or leaf[1] == 0x12) and leaf[2] == 0x20))
            return e.fail(error.InvalidLeaf);
    }
    const next = (if (leaf[0] == 2) map.remove(path) else map.put(path, leaf)) catch |err| return e.fail(err);
    map.deinit();
    map.* = next;
    return 0;
}
export fn rural_grove_map_seal(e: *Engine, fork: u64, out: *[34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    var sealed = tree_seal.seal(gpa, map) catch |err| return e.fail(err);
    const hash = treeRoot(e, map, &sealed) catch |err| {
        sealed.deinit(gpa);
        return e.fail(err);
    };
    if (e.trees.contains(hash)) {
        sealed.deinit(gpa);
        var removed = e.forks.fetchRemove(fork).?.value;
        removed.deinit();
    } else {
        e.trees.put(hash, .{ .map = map.*, .sealed = sealed }) catch |err| {
            sealed.deinit(gpa);
            return e.fail(err);
        };
        _ = e.forks.remove(fork);
    }
    out.* = hash;
    return 0;
}
export fn rural_grove_map_drop(e: *Engine, fork: u64) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    var removed = e.forks.fetchRemove(fork) orelse return e.fail(error.UnknownFork);
    removed.value.deinit();
    return 0;
}
export fn rural_grove_map_len(e: *Engine, hash: *const [34]u8, out: *u64) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = 0;
    const tree = loadTree(e, hash.*) catch |err| return e.fail(err);
    out.* = @intCast(tree.map.count());
    return 0;
}
export fn rural_grove_map_list(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, out: *Buf) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = .{};
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const dir = mapPath(ptr, len, true) catch |err| return e.fail(err);
    var prefix_buf: [4097]u8 = undefined;
    @memcpy(prefix_buf[0..dir.len], dir);
    prefix_buf[dir.len] = '/';
    const prefix = prefix_buf[0..if (dir.len == 0) 0 else dir.len + 1];
    var it = map.iteratorFrom(prefix);
    defer it.deinit();
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    for (0..map.count()) |_| {
        const entry = it.next() orelse break;
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        const name = entry.key[prefix.len..];
        if (std.mem.indexOfScalar(u8, name, '/') != null) continue;
        appendName(&encoded, name) catch |err| return e.fail(err);
        encoded.appendSlice(gpa, entry.value) catch |err| return e.fail(err);
    }
    out.* = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}
const ListEntry = struct {
    name: []const u8,
    leaf: ?[]const u8,

    fn lessThan(_: void, a: ListEntry, b: ListEntry) bool {
        return switch (std.mem.order(u8, a.name, b.name)) {
            .lt => true,
            .gt => false,
            // A direct leaf wins if the map also contains descendants of it.
            .eq => a.leaf != null and b.leaf == null,
        };
    }
};

fn rural_grove_map_list_entries(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, out: *Buf) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = .{};
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const dir = mapPath(ptr, len, true) catch |err| return e.fail(err);
    var prefix_buf: [4097]u8 = undefined;
    @memcpy(prefix_buf[0..dir.len], dir);
    prefix_buf[dir.len] = '/';
    const prefix = prefix_buf[0..if (dir.len == 0) 0 else dir.len + 1];
    var it = map.iteratorFrom(prefix);
    defer it.deinit();
    var children: std.ArrayList(ListEntry) = .empty;
    defer children.deinit(gpa);
    var previous_dir: ?[]const u8 = null;
    for (0..map.count()) |_| {
        const entry = it.next() orelse break;
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        const rest = entry.key[prefix.len..];
        if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
            const name = rest[0..slash];
            if (previous_dir) |previous| {
                if (std.mem.eql(u8, previous, name)) continue;
            }
            children.append(gpa, .{ .name = name, .leaf = null }) catch |err| return e.fail(err);
            previous_dir = name;
        } else {
            children.append(gpa, .{ .name = rest, .leaf = entry.value }) catch |err| return e.fail(err);
        }
    }
    // Full path order differs from child name order around the slash byte.
    std.mem.sort(ListEntry, children.items, {}, ListEntry.lessThan);
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    var previous_name: ?[]const u8 = null;
    for (children.items) |child| {
        if (previous_name) |previous| {
            if (std.mem.eql(u8, previous, child.name)) continue;
        }
        encoded.append(gpa, @intFromBool(child.leaf == null)) catch |err| return e.fail(err);
        appendName(&encoded, child.name) catch |err| return e.fail(err);
        if (child.leaf) |leaf| encoded.appendSlice(gpa, leaf) catch |err| return e.fail(err);
        previous_name = child.name;
    }
    out.* = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}

export fn rural_grove_map_diff(e: *Engine, a: *const [34]u8, b: *const [34]u8, out: *Buf) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = .{};
    _ = loadTree(e, a.*) catch |err| return e.fail(err);
    _ = loadTree(e, b.*) catch |err| return e.fail(err);
    // Loading b may grow the cache and invalidate pointers acquired for a.
    const ta = e.trees.getPtr(a.*) orelse return e.fail(error.NotFound);
    const tb = e.trees.getPtr(b.*) orelse return e.fail(error.NotFound);
    var changes: std.ArrayList(tree_seal.Change) = .empty;
    defer changes.deinit(gpa);
    _ = tree_seal.diff(gpa, &ta.map, &ta.sealed, &tb.map, &tb.sealed, &changes) catch |err| return e.fail(err);
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    const zeros = [_]u8{0} ** 48;
    for (changes.items) |change| {
        appendName(&encoded, change.key) catch |err| return e.fail(err);
        for ([_]?[]const u8{ change.before, change.after }) |value| {
            encoded.append(gpa, @intFromBool(value != null)) catch |err| return e.fail(err);
            encoded.appendSlice(gpa, value orelse &zeros) catch |err| return e.fail(err);
        }
    }
    out.* = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}

export fn rural_grove_log_append(e: *Engine, node: ?[*]const u8, node_len: usize, kind: ?[*]const u8, kind_len: usize, at: ?[*]const u8, at_len: usize, body: ?[*]const u8, body_len: usize, out: *Buf) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = .{};
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    const k = bytes(kind, kind_len) catch |err| return e.fail(err);
    const a = bytes(at, at_len) catch |err| return e.fail(err);
    const b = bytes(body, body_len) catch |err| return e.fail(err);
    const r = e.log.append(n, k, a, b) catch |err| return e.fail(err);
    defer receipt_log.freeReceipt(gpa, r);
    const data = receipt_log.encode(gpa, r) catch |err| return e.fail(err);
    out.* = .{ .ptr = data.ptr, .len = data.len };
    return 0;
}
export fn rural_grove_log_read(e: *Engine, node: ?[*]const u8, node_len: usize, from: u64, limit: u64, out: *Buf) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = .{};
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    const records = e.log.read(gpa, n, from, limit) catch |err| return e.fail(err);
    defer receipt_log.freeReceipts(gpa, records);
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    for (records) |r| {
        const data = receipt_log.encode(gpa, r) catch |err| return e.fail(err);
        defer gpa.free(data);
        encoded.appendSlice(gpa, data) catch |err| return e.fail(err);
    }
    out.* = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_log_head(e: *Engine, node: ?[*]const u8, node_len: usize, out: *u64) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = 0;
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    out.* = e.log.head(n) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_log_import(e: *Engine, node: ?[*]const u8, node_len: usize, ptr: ?[*]const u8, len: usize, out: *u64) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = 0;
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    receipt_log.validateNode(n) catch |err| return e.fail(err);
    const data = bytes(ptr, len) catch |err| return e.fail(err);
    var records: std.ArrayList(receipt_log.Receipt) = .empty;
    defer records.deinit(gpa);
    var offset: usize = 0;
    // Each decode consumes at least 88 bytes; storage is bounded by len / 88.
    while (offset < data.len) {
        const decoded = receipt_log.decode(data[offset..]) catch return e.fail(error.InvalidRecord);
        records.append(gpa, decoded.receipt) catch |err| return e.fail(err);
        offset += decoded.consumed;
    }
    out.* = e.log.importSegment(n, records.items) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_cas(e: *Engine, key: ?[*]const u8, key_len: usize, expected: ?*const [34]u8, new: *const [34]u8, has_current: *i32, current: *[34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    has_current.* = 0;
    current.* = @splat(0);
    const k = bytes(key, key_len) catch |err| return e.fail(err);
    const result = e.log.cas(k, if (expected) |v| v.* else null, new.*) catch |err| return e.fail(err);
    switch (result) {
        .swapped => return 0,
        .mismatch => |value| {
            if (value) |v| {
                has_current.* = 1;
                current.* = v;
            }
            return e.fail(error.CasMismatch);
        },
    }
}
export fn rural_grove_get_key(e: *Engine, key: ?[*]const u8, key_len: usize, found: *i32, out: *[34]u8) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    found.* = 0;
    out.* = @splat(0);
    const k = bytes(key, key_len) catch |err| return e.fail(err);
    if (e.log.getKey(k) catch |err| return e.fail(err)) |v| {
        found.* = 1;
        out.* = v;
    }
    return 0;
}

const MapTest = struct {
    tmp: std.testing.TmpDir,
    e: *Engine,
    empty: [34]u8,
    fn init() !MapTest {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        var path: [4096]u8 = undefined;
        const len = try tmp.dir.realPath(std.testing.io, &path);
        var handle: ?*Engine = null;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
        var result = MapTest{ .tmp = tmp, .e = handle.?, .empty = undefined };
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_empty(result.e, &result.empty));
        return result;
    }
    fn deinit(self: *MapTest) void {
        rural_grove_close(self.e);
        self.tmp.cleanup();
    }
    fn fork(self: *MapTest, hash: *const [34]u8) !u64 {
        var id: u64 = 0;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_fork(self.e, hash, &id));
        return id;
    }
    fn set(self: *MapTest, id: u64, path: []const u8, value: u8) !void {
        const leaf = testLeaf(value);
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_set(self.e, id, path.ptr, path.len, &leaf));
    }
    fn remove(self: *MapTest, id: u64, path: []const u8) !void {
        var leaf = [_]u8{0} ** 48;
        leaf[0] = 2;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_set(self.e, id, path.ptr, path.len, &leaf));
    }
    fn seal(self: *MapTest, id: u64) ![34]u8 {
        var hash: [34]u8 = undefined;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_seal(self.e, id, &hash));
        return hash;
    }
};

fn testLeaf(value: u8) [48]u8 {
    var leaf = [_]u8{value} ** 48;
    leaf[0] = 0;
    @memset(leaf[1..35], 0);
    leaf[39] = 0;
    if (grove_v1) {
        leaf[1] = 0x1e;
        leaf[2] = 0x20;
        std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    }
    return leaf;
}

test "C ABI engine and arena round trip" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const root_len = try tmp.dir.realPath(t.io, &path_buf);
    const path = try std.fmt.allocPrint(t.allocator, "{s}/engine", .{path_buf[0..root_len]});
    defer t.allocator.free(path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(u32, if (grove_v1) 0x00010003 else 0x00010000), rural_grove_abi_version());
    try t.expectEqual(@as(i32, 0), rural_grove_open(path.ptr, path.len, &handle));
    const e = handle.?;
    defer rural_grove_close(e);
    rural_grove_close(null);
    rural_grove_buf_free(.{});
    var data: [10_000]u8 = undefined;
    for (&data, 0..) |*byte, i| byte.* = @truncate(i);
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, &data, data.len, &hash));
    var present: i32 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_has(e, &hash, &present));
    try t.expectEqual(@as(i32, 1), present);
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, 1, 9, 0, &buf));
    try t.expectEqualSlices(u8, &data, buf.ptr.?[0..buf.len]);
    rural_grove_buf_free(buf);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, 0, 9990, 20000, &buf));
    try t.expectEqualSlices(u8, data[9990..], buf.ptr.?[0..buf.len]);
    rural_grove_buf_free(buf);
    var found: i32 = 1;
    var size: u64 = 1;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_sealed_meta(e, &hash, &found, &size, &buf));
    try t.expectEqual(@as(i32, 0), found);
    try t.expectEqual(@as(usize, 0), buf.len);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_sealed(e, &data, data.len, "k1", 2, 16384, &hash));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_sealed_meta(e, &hash, &found, &size, &buf));
    defer rural_grove_buf_free(buf);
    try t.expectEqual(@as(i32, 1), found);
    try t.expectEqual(@as(u64, 16384), size);
    try t.expectEqualStrings("k1", buf.ptr.?[0..buf.len]);
    const missing = arena.blake3Multihash("missing");
    var absent: Buf = .{};
    try t.expectEqual(@as(i32, 1), rural_grove_arena_get(e, &missing, 1, 0, 0, &absent));
    var message: [4]u8 = undefined;
    try t.expectEqual(@as(usize, 8), rural_grove_last_error(e, &message, message.len));
    try t.expectEqualStrings("NotF", &message);
    try t.expectEqual(@as(usize, 8), rural_grove_last_error(e, null, 0));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, null, 0, &hash));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, 1, 0, 0, &absent));
    rural_grove_buf_free(absent);
    var invalid: ?*Engine = e;
    try t.expectEqual(@as(i32, 3), rural_grove_open(null, 0, &invalid));
    try t.expectEqual(null, invalid);
}

test "C ABI map fork isolation and validation" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const a = try f.fork(&f.empty);
    const b = try f.fork(&f.empty);
    try f.set(a, "p", 7);
    var found: i32 = 0;
    var leaf: [48]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_map_get(f.e, b, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 0), found);
    const hash = try f.seal(a);
    try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &hash, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 1), found);
    try t.expectEqual(@as(u8, if (grove_v1) 0xa4 else 7), leaf[35]);
    try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &f.empty, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 0), found);
    for ([_][]const u8{ "", "/a", "a/", "a//b", ".", "a/../b", "a/./b", "\xff" }) |path| {
        try t.expectEqual(@as(i32, 3), rural_grove_map_get(f.e, b, path.ptr, path.len, &found, &leaf));
    }
    leaf = @splat(0);
    leaf[0] = 3;
    try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, b, "p", 1, &leaf));
    try f.remove(b, "absent");
    try t.expectEqual(@as(i32, 0), rural_grove_map_drop(f.e, b));
    try t.expectEqual(@as(i32, 4), rural_grove_map_get(f.e, b, "p", 1, &found, &leaf));
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 4), rural_grove_map_list(f.e, b, null, 0, &buf));
    try t.expectEqual(@as(i32, 4), rural_grove_map_set(f.e, b, "p", 1, &leaf));
    var root: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 4), rural_grove_map_seal(f.e, b, &root));
    try t.expectEqual(@as(i32, 4), rural_grove_map_drop(f.e, b));
    const missing = [_]u8{0} ** 34;
    var id: u64 = 0;
    var len: u64 = 0;
    try t.expectEqual(@as(i32, 1), rural_grove_map_fork(f.e, &missing, &id));
    try t.expectEqual(@as(i32, 1), rural_grove_map_len(f.e, &missing, &len));
    try t.expectEqual(@as(i32, 1), rural_grove_map_get_sealed(f.e, &missing, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 1), rural_grove_map_diff(f.e, &f.empty, &missing, &buf));
}

test "C ABI map history independence" {
    var f = try MapTest.init();
    defer f.deinit();
    const a = try f.fork(&f.empty);
    const b = try f.fork(&f.empty);
    for (0..32) |i| {
        var key: [16]u8 = undefined;
        const path = try std.fmt.bufPrint(&key, "p{d:0>2}", .{i});
        try f.set(a, path, 9);
    }
    for (0..32) |i| {
        var key: [16]u8 = undefined;
        const path = try std.fmt.bufPrint(&key, "p{d:0>2}", .{31 - i});
        try f.set(b, path, 4);
        try f.remove(b, path);
        try f.set(b, path, 8);
        try f.set(b, path, 9);
    }
    const ra = try f.seal(a);
    const rb = try f.seal(b);
    try std.testing.expectEqual(ra, rb);
    var len: u64 = 0;
    try std.testing.expectEqual(@as(i32, 0), rural_grove_map_len(f.e, &ra, &len));
    try std.testing.expectEqual(@as(u64, 32), len);
}

test "C ABI map diff encoding" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const a = try f.fork(&f.empty);
    for ([_][]const u8{ "a.txt", "b/c.txt", "b/d.txt" }) |path| try f.set(a, path, 7);
    const ra = try f.seal(a);
    const b = try f.fork(&ra);
    try f.remove(b, "a.txt");
    try f.set(b, "b/c.txt", 8);
    try f.set(b, "e.txt", 8);
    const rb = try f.seal(b);
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &ra, &rb, &buf));
    defer rural_grove_buf_free(buf);
    const data = buf.ptr.?[0..buf.len];
    var offset: usize = 0;
    for ([_][]const u8{ "a.txt", "b/c.txt", "e.txt" }, 0..) |path, i| {
        const len = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;
        try t.expectEqualStrings(path, data[offset..][0..len]);
        offset += len;
        for (0..2) |side| {
            const present = if (side == 0) i != 2 else i != 0;
            try t.expectEqual(@as(u8, @intFromBool(present)), data[offset]);
            offset += 1;
            const expected = if (present) testLeaf(if (side == 0) 7 else 8) else [_]u8{0} ** 48;
            try t.expectEqualSlices(u8, &expected, data[offset..][0..48]);
            offset += 48;
        }
    }
    try t.expectEqual(data.len, offset);
}

test "C ABI map direct children listing" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for ([_][]const u8{ "x/1", "x/2", "x/y/3", "z" }) |path| try f.set(id, path, 6);
    for ([_][]const u8{ "x", "" }, 0..) |dir, i| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_list(f.e, id, dir.ptr, dir.len, &buf));
        defer rural_grove_buf_free(buf);
        const names: []const []const u8 = if (i == 0) &.{ "1", "2" } else &.{"z"};
        const data = buf.ptr.?[0..buf.len];
        var offset: usize = 0;
        for (names) |name| {
            const len = std.mem.readInt(u32, data[offset..][0..4], .little);
            offset += 4;
            try t.expectEqualStrings(name, data[offset..][0..len]);
            offset += len;
            const expected = testLeaf(6);
            try t.expectEqualSlices(u8, &expected, data[offset..][0..48]);
            offset += 48;
        }
        try t.expectEqual(data.len, offset);
    }
}

test "C ABI log chain import and CAS conformance" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const at = if (grove_v1) "2026-10-24T19:14:07Z" else "at";
    const body = if (grove_v1) "{\"x\":0}" else "body";
    var prev = receipt_log.genesis;
    for (0..5) |i| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_log_append(f.e, "conf-src", 8, "kind", 4, at.ptr, at.len, body.ptr, body.len, &buf));
        defer rural_grove_buf_free(buf);
        const r = try receipt_log.decode(buf.ptr.?[0..buf.len]);
        try t.expectEqual(@as(u64, i + 1), r.receipt.seq);
        try t.expect((if (grove_v1) receipt_log.v1.verifyNext("conf-src", i, prev, r.receipt) else receipt_log.verifyNext(i, prev, r.receipt)));
        prev = r.receipt.hash;
    }
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(f.e, "conf-src", 8, 1, 10, &buf));
    defer rural_grove_buf_free(buf);
    const data = buf.ptr.?[0..buf.len];
    var offset: usize = 0;
    var third: usize = 0;
    prev = receipt_log.genesis;
    for (0..5) |i| {
        if (i == 2) third = offset;
        const r = try receipt_log.decode(data[offset..]);
        try t.expect((if (grove_v1) receipt_log.v1.verifyNext("conf-src", i, prev, r.receipt) else receipt_log.verifyNext(i, prev, r.receipt)));
        prev = r.receipt.hash;
        offset += r.consumed;
    }
    try t.expectEqual(data.len, offset);
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_import(f.e, "conf-src", 8, data.ptr, data.len, &head));
    try t.expectEqual(@as(u64, 5), head);
    try t.expectEqual(@as(i32, 5), rural_grove_log_import(f.e, "conf-gap", 8, data[third..].ptr, data.len - third, &head));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(f.e, "conf-gap", 8, &head));
    try t.expectEqual(@as(u64, 0), head);
    const changed = try t.allocator.dupe(u8, data);
    defer t.allocator.free(changed);
    changed[changed.len - (if (grove_v1) @as(usize, 2) else 1)] ^= 1;
    try t.expectEqual(@as(i32, 5), rural_grove_log_import(f.e, "conf-dst", 8, changed.ptr, changed.len, &head));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(f.e, "conf-dst", 8, &head));
    try t.expectEqual(@as(u64, 0), head);
    try t.expectEqual(@as(i32, 3), rural_grove_log_import(f.e, "conf-dst", 8, data.ptr, data.len - 1, &head));
    var empty: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(f.e, "conf-src", 8, 6, 10, &empty));
    defer rural_grove_buf_free(empty);
    try t.expectEqual(@as(usize, 0), empty.len);
    const r1 = arena.sha256Multihash("r1");
    const r2a = arena.sha256Multihash("r2a");
    const r2b = arena.sha256Multihash("r2b");
    var has: i32 = 9;
    var current: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(f.e, "key", 3, null, &r1, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 0), rural_grove_cas(f.e, "key", 3, &r1, &r2a, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 6), rural_grove_cas(f.e, "key", 3, &r1, &r2b, &has, &current));
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(r2a, current);
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(f.e, "key", 3, &has, &current));
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(r2a, current);
    try t.expectEqual(@as(i32, 6), rural_grove_cas(f.e, "key", 3, null, &r2b, &has, &current));
    try t.expectEqual(r2a, current);
    try t.expectEqual(@as(i32, 6), rural_grove_cas(f.e, "unset", 5, &r1, &r2b, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(f.e, "unset", 5, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 3), rural_grove_get_key(f.e, null, 0, &has, &current));
    try t.expectEqual(@as(i32, 3), rural_grove_cas(f.e, null, 0, null, &r1, &has, &current));
    try t.expectEqual(@as(i32, 3), rural_grove_log_head(f.e, "bad/node", 8, &head));
    var invalid: Buf = .{};
    try t.expectEqual(@as(i32, 3), rural_grove_log_append(f.e, "bad/node", 8, null, 0, null, 0, null, 0, &invalid));
    try t.expectEqual(@as(i32, 3), rural_grove_log_read(f.e, "bad/node", 8, 1, 1, &invalid));
    try t.expectEqual(@as(i32, 3), rural_grove_log_import(f.e, "bad/node", 8, null, 0, &head));
}

test "C ABI review range leaf and receipt limits" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(f.e, "0123456789", 10, &hash));
    for ([_][2]u64{ .{ 50, 60 }, .{ 5, 3 } }) |range| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &hash, 0, range[0], range[1], &buf));
        defer rural_grove_buf_free(buf);
        try t.expectEqual(@as(usize, 0), buf.len);
    }
    const id = try f.fork(&f.empty);
    var leaf = [_]u8{0} ** 48;
    leaf[39] = 7;
    try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
    leaf[39] = 0;
    leaf[1] = 7;
    try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
    if (grove_v1) leaf = @splat(0);
    leaf[0] = 2;
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, "p", 1, &leaf));
    const body = try t.allocator.alloc(u8, 2 * 1024 * 1024);
    defer t.allocator.free(body);
    @memset(body, 'x');
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 7), rural_grove_log_append(f.e, "node", 4, "kind", 4, "at", 2, body.ptr, body.len, &buf));
    try t.expectEqual(@as(usize, 0), buf.len);
}

test "C ABI directory lock lasts until close" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var first: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &first));
    defer rural_grove_close(first);
    var second: ?*Engine = null;
    try t.expectEqual(@as(i32, 8), rural_grove_open(&path, len, &second));
    try t.expectEqual(null, second);
    rural_grove_close(first);
    first = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &second));
    defer rural_grove_close(second);
}

test "C ABI v1 V-3 roots and every node stored in arena" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    try t.expectEqualStrings("1e20cdc96eca844d7912acdbb3dca677757d0db5747a1df61166339cfc7156d4880f", &std.fmt.bytesToHex(f.empty, .lower));
    var empty: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &f.empty, 1, 0, 0, &empty));
    defer rural_grove_buf_free(empty);
    try t.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0 }, empty.ptr.?[0..empty.len]);
    const id = try f.fork(&f.empty);
    for (0..300) |i| {
        var buffer: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&buffer, "d/f{d:0>3}.rs", .{i});
        var leaf = [_]u8{0} ** 48;
        leaf[1..35].* = arena.blake3Multihash(path);
        std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
        std.mem.writeInt(u64, leaf[40..48], @intCast(path.len), .little);
        try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, path.ptr, path.len, &leaf));
    }
    const root = try f.seal(id);
    try t.expectEqualStrings("1e202d6b9c74e2152bb6377e4bf7987bce8f2936db26e5f64ca6c902582518550c07", &std.fmt.bytesToHex(root, .lower));
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &root, 1, 0, 0, &buf));
    defer rural_grove_buf_free(buf);
    const data = buf.ptr.?[0..buf.len];
    try t.expectEqual(root, arena.blake3Multihash(data));
    try t.expectEqual(@as(u8, 1), data[0]);
    try t.expectEqual(@as(u32, 4), std.mem.readInt(u32, data[1..5], .little));
    var offset: usize = 5;
    for ([_]u32{ 256, 28, 14, 2 }) |count| {
        const len = std.mem.readInt(u16, data[offset..][0..2], .little);
        offset += 2 + len;
        const hash = data[offset..][0..34].*;
        offset += 34;
        try t.expectEqual(@as(u64, count), std.mem.readInt(u64, data[offset..][0..8], .little));
        offset += 8;
        var child: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &hash, 1, 0, 0, &child));
        defer rural_grove_buf_free(child);
        const node = child.ptr.?[0..child.len];
        try t.expectEqual(hash, arena.blake3Multihash(node));
        try t.expectEqual(@as(u8, 0), node[0]);
        try t.expectEqual(count, std.mem.readInt(u32, node[1..5], .little));
    }
    try t.expectEqual(data.len, offset);
    const clone = try f.fork(&root);
    try t.expectEqual(root, try f.seal(clone));
}

test "C ABI v1 leaf kinds modes and invalid leaves leave map unchanged" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    const modes = [_]u32{ 0o100644, 0o100755, 0o120000, 0o160000, 0 };
    for (0..5) |kind| {
        for (modes) |mode| {
            var leaf = [_]u8{0} ** 48;
            leaf[0] = @intCast(kind);
            if (kind != 2) leaf[1..35].* = arena.blake3Multihash("blob");
            std.mem.writeInt(u32, leaf[35..39], mode, .little);
            std.mem.writeInt(u64, leaf[40..48], if (kind == 3) 40 else 0, .little);
            const valid = switch (kind) {
                0 => mode == 0o100644 or mode == 0o100755,
                1 => mode == 0o120000,
                2 => mode == 0,
                3 => mode == 0o160000,
                else => false,
            };
            try t.expectEqual(@as(i32, if (valid) 0 else 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
        }
    }
    var sealed = testLeaf(9);
    sealed[39] = 1;
    sealed[1..35].* = arena.sha256Multihash("sealed");
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, "p", 1, &sealed));
    const original = testLeaf(9);
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, "p", 1, &original));
    for (0..7) |case| {
        var leaf = original;
        switch (case) {
            0 => leaf[39] = 2,
            1 => leaf[1] = 7,
            2 => leaf[2] = 0,
            3 => @memset(leaf[1..35], 0),
            4 => {
                leaf[0] = 1;
                leaf[39] = 1;
                std.mem.writeInt(u32, leaf[35..39], 0o120000, .little);
            },
            5 => {
                leaf[0] = 3;
                std.mem.writeInt(u32, leaf[35..39], 0o160000, .little);
                std.mem.writeInt(u64, leaf[40..48], 39, .little);
            },
            6 => {
                leaf[0] = 2;
                std.mem.writeInt(u32, leaf[35..39], 0, .little);
            },
            else => unreachable,
        }
        try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
        var found: i32 = 0;
        var actual: [48]u8 = undefined;
        try t.expectEqual(@as(i32, 0), rural_grove_map_get(f.e, id, "p", 1, &found, &actual));
        try t.expectEqual(@as(i32, 1), found);
        try t.expectEqual(original, actual);
    }
    try f.remove(id, "p");
    try t.expectEqual(f.empty, try f.seal(id));
}

test "C ABI v1 V-4 append read import head and reopen" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const at = "2026-10-24T19:14:07Z";
    const cases = [_]struct { kind: []const u8, body: []const u8, hash: []const u8 }{
        .{ .kind = "view_opened", .body = "{\"view\":\"view:core:H-64:1\"}", .hash = "37383fc66760eeee1cdab5236dd8813c7df37b2d10eb2706617b5ea42c7f043a" },
        .{ .kind = "view_edit", .body = "{\"path\":\"a.txt\",\"view\":\"view:core:H-64:1\"}", .hash = "ac976f38f0d360fa1545055055b9bd313d5da444d991b7d56e68a67144026598" },
        .{ .kind = "checkpoint", .body = "{\"key\":\"km:hub:1\",\"sig\":\"" ++ "0" ** 128 ++ "\"}", .hash = "61fa7df56166f105534afc88859af8da6770de22b7b0ecfb01c5b386f9d78041" },
    };
    var prev = receipt_log.genesis;
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(t.allocator);
    for (cases, 0..) |case, i| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_log_append(f.e, "hub", 3, case.kind.ptr, case.kind.len, at, at.len, case.body.ptr, case.body.len, &buf));
        defer rural_grove_buf_free(buf);
        const data = buf.ptr.?[0..buf.len];
        const decoded = try receipt_log.decode(data);
        try t.expectEqual(data.len, decoded.consumed);
        try t.expectEqual(@as(u64, i + 1), decoded.receipt.seq);
        try t.expectEqual(prev, decoded.receipt.prev);
        try t.expectEqualStrings("1220", &std.fmt.bytesToHex(decoded.receipt.hash[0..2].*, .lower));
        try t.expectEqualStrings(case.hash, &std.fmt.bytesToHex(decoded.receipt.hash[2..].*, .lower));
        prev = decoded.receipt.hash;
        try encoded.appendSlice(t.allocator, data);
    }
    var dst = try MapTest.init();
    var dst_open = true;
    defer {
        if (dst_open) rural_grove_close(dst.e);
        dst.tmp.cleanup();
    }
    var head: u64 = 0;
    for (0..2) |_| {
        try t.expectEqual(@as(i32, 0), rural_grove_log_import(dst.e, "hub", 3, encoded.items.ptr, encoded.items.len, &head));
        try t.expectEqual(@as(u64, 3), head);
    }
    var path: [4096]u8 = undefined;
    const len = try dst.tmp.dir.realPath(t.io, &path);
    rural_grove_close(dst.e);
    dst_open = false;
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    dst.e = handle.?;
    dst_open = true;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(dst.e, "hub", 3, &head));
    try t.expectEqual(@as(u64, 3), head);
    var read: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(dst.e, "hub", 3, 1, 3, &read));
    defer rural_grove_buf_free(read);
    try t.expectEqualSlices(u8, encoded.items, read.ptr.?[0..read.len]);
    try t.expectEqual(@as(i32, 5), rural_grove_log_import(dst.e, "other", 5, encoded.items.ptr, encoded.items.len, &head));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(dst.e, "other", 5, &head));
    try t.expectEqual(@as(u64, 0), head);
}

test "C ABI v1 redact removes plaintext durably and preserves ciphertext" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    defer rural_grove_close(handle);
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    var plain: [34]u8 = undefined;
    var sealed: [34]u8 = undefined;
    const absent = arena.blake3Multihash("absent");
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "rotated plaintext", 17, &plain));
    try t.expectEqual(@as(i32, 1), rural_grove_arena_redact(handle.?, &plain, &absent));
    try t.expectEqual(@as(i32, 3), rural_grove_arena_redact(handle.?, &plain, &plain));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_sealed(handle.?, "ciphertext", 10, "key", 3, 16, &sealed));
    try t.expectEqual(@as(i32, 1), rural_grove_arena_redact(handle.?, &absent, &sealed));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_redact(handle.?, &plain, &sealed));
    for (0..2) |_| {
        try t.expectEqual(@as(i32, 0), rural_grove_arena_redact(handle.?, &plain, &sealed));
        for ([_][3]u64{ .{ 1, 0, 0 }, .{ 0, 0, 1 }, .{ 0, 0, 0 }, .{ 0, 9, 3 } }) |range| {
            var buf: Buf = .{};
            try t.expectEqual(@as(i32, 9), rural_grove_arena_get(handle.?, &plain, @intCast(range[0]), range[1], range[2], &buf));
            try t.expectEqual(null, buf.ptr);
            try t.expectEqual(@as(usize, 0), buf.len);
        }
        var present: i32 = 0;
        try t.expectEqual(@as(i32, 0), rural_grove_arena_has(handle.?, &plain, &present));
        try t.expectEqual(@as(i32, 1), present);
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(handle.?, &sealed, 1, 0, 0, &buf));
        try t.expectEqualStrings("ciphertext", buf.ptr.?[0..buf.len]);
        rural_grove_buf_free(buf);
        // Inspect the old address's file: only the mark/link remains on disk.
        const hex = arena.hexName(plain);
        var blob_path: [71]u8 = undefined;
        blob_path[0..2].* = hex[4..6].*;
        blob_path[2] = '/';
        blob_path[3..].* = hex;
        const file = try handle.?.arena.dir.openFile(handle.?.threaded.io(), &blob_path, .{});
        var record: [76]u8 = undefined;
        try t.expectEqual(@as(u64, 76), (try file.stat(handle.?.threaded.io())).size);
        try t.expectEqual(@as(usize, 76), try file.readPositionalAll(handle.?.threaded.io(), &record, 0));
        file.close(handle.?.threaded.io());
        try t.expectEqualStrings("RGRDACT1", record[0..8]);
        try t.expectEqualSlices(u8, &plain, record[8..42]);
        try t.expectEqualSlices(u8, &sealed, record[42..76]);
        var duplicate: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "rotated plaintext", 17, &duplicate));
        try t.expectEqual(plain, duplicate);
        rural_grove_close(handle);
        handle = null;
        try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    }
}

test "C ABI v1 cas_all validates before reads and swaps sixteen keys durably" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    defer rural_grove_close(handle);
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    const old = arena.blake3Multihash("old");
    const new = arena.blake3Multihash("new");
    var names: [16][2]u8 = undefined;
    var ops: [16]CasOp = undefined;
    for (&ops, 0..) |*op, i| {
        names[i] = .{ 'k', @as(u8, @intCast(i)) + 'a' };
        op.* = .{ .key = &names[i], .key_len = 2, .has_expected = 0, .expected = old, .has_new = 1, .new = old };
    }
    var index: u64 = 99;
    var has: i32 = 99;
    var current: [34]u8 = undefined;
    // Invalid arity must not dereference entries; the pointer covers only sixteen.
    for ([_]usize{ 0, 17 }) |n| try t.expectEqual(@as(i32, 3), rural_grove_cas_all(handle.?, &ops, n, &index, &has, &current));
    try t.expectEqual(@as(i32, 0), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
    for (&ops) |*op| {
        op.has_expected = 1;
        op.new = new;
    }
    ops[1].has_expected = 0;
    try t.expectEqual(@as(i32, 6), rural_grove_cas_all(handle.?, &ops, 3, &index, &has, &current));
    try t.expectEqual(@as(u64, 1), index);
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(old, current);
    // A duplicate after a mismatching entry still refuses usage, even if poisoned.
    ops[2].key = ops[0].key;
    handle.?.log.poisoned = true;
    try t.expectEqual(@as(i32, 3), rural_grove_cas_all(handle.?, &ops, 3, &index, &has, &current));
    handle.?.log.poisoned = false;
    ops[2].key = &names[2];
    ops[1].has_expected = 1;
    for (0..16) |first| {
        ops[first].has_expected = 0;
        try t.expectEqual(@as(i32, 6), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
        try t.expectEqual(@as(u64, first), index);
        ops[first].has_expected = 1;
    }
    for (ops) |op| {
        try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
        try t.expectEqual(@as(i32, 1), has);
        try t.expectEqual(old, current);
    }
    // A crash during a temporary snapshot write leaves every committed key old.
    const pending = try handle.?.log.dir.createFile(handle.?.threaded.io(), "heads.bin.tmp", .{});
    try pending.writePositionalAll(handle.?.threaded.io(), "partial", 0);
    try pending.sync(handle.?.threaded.io());
    pending.close(handle.?.threaded.io());
    rural_grove_close(handle);
    handle = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    for (ops) |op| {
        try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
        try t.expectEqual(old, current);
    }
    for (&ops, 0..) |*op, i| op.has_new = @intFromBool(i % 2 == 0);
    try t.expectEqual(@as(i32, 0), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
    for (0..2) |_| {
        for (ops) |op| {
            try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
            try t.expectEqual(op.has_new, has);
            if (has != 0) try t.expectEqual(new, current);
        }
        rural_grove_close(handle);
        handle = null;
        try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    }
    ops[1].has_expected = 1;
    try t.expectEqual(@as(i32, 6), rural_grove_cas_all(handle.?, ops[1..].ptr, 1, &index, &has, &current));
    try t.expectEqual(@as(u64, 0), index);
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual([_]u8{0} ** 34, current);
    // Removing the remaining keys commits an empty snapshot, including on reopen.
    for (&ops) |*op| {
        op.has_expected = op.has_new;
        op.expected = new;
        op.has_new = 0;
    }
    try t.expectEqual(@as(i32, 0), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
    rural_grove_close(handle);
    handle = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    for (ops) |op| {
        try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
        try t.expectEqual(@as(i32, 0), has);
    }
}

fn expectListEntries(f: *MapTest, id: u64, dir: []const u8, names: []const []const u8, kinds: []const u8, value: u8) !void {
    const t = std.testing;
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_list_entries(f.e, id, dir.ptr, dir.len, &buf));
    defer rural_grove_buf_free(buf);
    const data = if (buf.ptr) |ptr| ptr[0..buf.len] else &.{};
    var offset: usize = 0;
    for (names, kinds) |name, kind| {
        try t.expect(data.len - offset >= 5);
        try t.expectEqual(kind, data[offset]);
        offset += 1;
        const len = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;
        try t.expect(data.len - offset >= len);
        try t.expectEqualStrings(name, data[offset..][0..len]);
        offset += len;
        if (kind == 0) {
            try t.expect(data.len - offset >= 48);
            const expected = testLeaf(value);
            try t.expectEqualSlices(u8, &expected, data[offset..][0..48]);
            offset += 48;
        }
    }
    try t.expectEqual(data.len, offset);
}

test "C ABI v1 directory entries encoding and fork isolation" {
    if (!grove_v1) return;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    try expectListEntries(&f, id, "", &.{}, &.{}, 6);
    for ([_][]const u8{ "a/b", "a/c/d", "a/c/e", "e" }) |path| try f.set(id, path, 6);
    try expectListEntries(&f, id, "", &.{ "a", "e" }, &.{ 1, 0 }, 6);
    try expectListEntries(&f, id, "a", &.{ "b", "c" }, &.{ 0, 1 }, 6);
    try expectListEntries(&f, id, "a/c", &.{ "d", "e" }, &.{ 0, 0 }, 6);
    try expectListEntries(&f, id, "absent", &.{}, &.{}, 6);
    try expectListEntries(&f, id, "a/b", &.{}, &.{}, 6);
    const hash = try f.seal(id);
    const first = try f.fork(&hash);
    const second = try f.fork(&hash);
    try f.remove(second, "a/c/d");
    try f.remove(second, "a/c/e");
    try f.set(second, "a/f/g", 6);
    try expectListEntries(&f, first, "a", &.{ "b", "c" }, &.{ 0, 1 }, 6);
    try expectListEntries(&f, second, "a", &.{ "b", "f" }, &.{ 0, 1 }, 6);
    var buf: Buf = .{};
    try std.testing.expectEqual(@as(i32, 4), rural_grove_map_list_entries(f.e, id, null, 0, &buf));
    try std.testing.expectEqual(null, buf.ptr);
    try std.testing.expectEqual(@as(usize, 0), buf.len);
    for ([_][]const u8{ "/a", "a/", "a//b", ".", "a/../b", "\xff" }) |path| {
        try std.testing.expectEqual(@as(i32, 3), rural_grove_map_list_entries(f.e, first, path.ptr, path.len, &buf));
        try std.testing.expectEqual(null, buf.ptr);
        try std.testing.expectEqual(@as(usize, 0), buf.len);
    }
    try std.testing.expectEqual(@as(i32, 3), rural_grove_map_list_entries(f.e, first, null, 1, &buf));
}

test "C ABI v1 child byte order and direct leaf precedence" {
    if (!grove_v1) return;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for ([_][]const u8{ "a/x", "a/y", "a-", "a.", "a0", "z/x", "z" }) |path| try f.set(id, path, 7);
    try expectListEntries(&f, id, "", &.{ "a", "a-", "a.", "a0", "z" }, &.{ 1, 0, 0, 0, 0 }, 7);
}

fn reopenMapTest(f: *MapTest) !void {
    var path: [4096]u8 = undefined;
    const len = try f.tmp.dir.realPath(std.testing.io, &path);
    var handle: ?*Engine = null;
    rural_grove_close(f.e);
    const status = rural_grove_open(&path, len, &handle);
    f.e = handle orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 0), status);
}

test "C ABI v1 recovers 1000 entries through every sealed root consumer" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for (0..1000) |i| {
        var key: [32]u8 = undefined;
        try f.set(id, try std.fmt.bufPrint(&key, "d/f{d:0>4}", .{i}), @truncate(i));
    }
    const root = try f.seal(id);
    const changed = try f.fork(&root);
    try f.set(changed, "d/f0000", 99);
    const other = try f.seal(changed);
    var expected_diff: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &root, &other, &expected_diff));
    defer rural_grove_buf_free(expected_diff);
    const before = try f.fork(&root);
    var expected_list: Buf = .{};
    var expected_entries: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_list(f.e, before, "d", 1, &expected_list));
    defer rural_grove_buf_free(expected_list);
    try t.expectEqual(@as(i32, 0), rural_grove_map_list_entries(f.e, before, "d", 1, &expected_entries));
    defer rural_grove_buf_free(expected_entries);
    // Each consumer must independently recover on a cold cache.
    for (0..4) |first| {
        try reopenMapTest(&f);
        try t.expect(!f.e.trees.contains(root));
        var count: u64 = 0;
        var found: i32 = 0;
        var leaf: [48]u8 = undefined;
        var cold_diff: Buf = .{};
        defer rural_grove_buf_free(cold_diff);
        switch (first) {
            0 => _ = try f.fork(&root),
            1 => try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &root, "d/f0000", 7, &found, &leaf)),
            2 => try t.expectEqual(@as(i32, 0), rural_grove_map_len(f.e, &root, &count)),
            3 => try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &root, &other, &cold_diff)),
            else => unreachable,
        }
        try t.expect(f.e.trees.contains(root));
        try t.expectEqual(@as(i32, 0), rural_grove_map_len(f.e, &root, &count));
        try t.expectEqual(@as(u64, 1000), count);
        const fork = try f.fork(&root);
        for (0..1000) |i| {
            var key: [32]u8 = undefined;
            const path = try std.fmt.bufPrint(&key, "d/f{d:0>4}", .{i});
            try t.expectEqual(@as(i32, 0), rural_grove_map_get(f.e, fork, path.ptr, path.len, &found, &leaf));
            try t.expectEqual(@as(i32, 1), found);
            try t.expectEqual(testLeaf(@truncate(i)), leaf);
            try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &root, path.ptr, path.len, &found, &leaf));
            try t.expectEqual(@as(i32, 1), found);
            try t.expectEqual(testLeaf(@truncate(i)), leaf);
        }
        var list: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_list(f.e, fork, "d", 1, &list));
        defer rural_grove_buf_free(list);
        try t.expectEqualSlices(u8, expected_list.ptr.?[0..expected_list.len], list.ptr.?[0..list.len]);
        var entries: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_list_entries(f.e, fork, "d", 1, &entries));
        defer rural_grove_buf_free(entries);
        try t.expectEqualSlices(u8, expected_entries.ptr.?[0..expected_entries.len], entries.ptr.?[0..entries.len]);
        var diff: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &root, &other, &diff));
        defer rural_grove_buf_free(diff);
        try t.expectEqualSlices(u8, expected_diff.ptr.?[0..expected_diff.len], diff.ptr.?[0..diff.len]);
        try t.expectEqual(root, try f.seal(fork));
    }
}

fn nodeBlobPath(hash: [34]u8) [71]u8 {
    const hex = arena.hexName(hash);
    var path: [71]u8 = undefined;
    path[0..2].* = hex[4..6].*;
    path[2] = '/';
    path[3..].* = hex;
    return path;
}

test "C ABI v1 missing and corrupt node recovery never caches a partial tree" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for (0..1000) |i| {
        var key: [32]u8 = undefined;
        try f.set(id, try std.fmt.bufPrint(&key, "d/f{d:0>4}", .{i}), 6);
    }
    const root = try f.seal(id);
    const data = try f.e.arena.get(gpa, root, null);
    defer gpa.free(data);
    try t.expect(data[0] > 0);
    const len = std.mem.readInt(u16, data[5..7], .little);
    const child = data[7 + len ..][0..34].*;
    const saved = try f.e.arena.get(gpa, child, null);
    defer gpa.free(saved);
    const path = nodeBlobPath(child);
    try f.e.arena.dir.deleteFile(f.e.threaded.io(), &path);
    try reopenMapTest(&f);
    var count: u64 = 99;
    try t.expectEqual(@as(i32, 1), rural_grove_map_len(f.e, &root, &count));
    try t.expectEqual(@as(u64, 0), count);
    try t.expect(!f.e.trees.contains(root));
    try t.expectEqual(child, try f.e.arena.put(saved));
    // Tamper with the node at its original content address.
    const file = try f.e.arena.dir.createFile(f.e.threaded.io(), &path, .{});
    try file.writePositionalAll(f.e.threaded.io(), "bad", 0);
    file.close(f.e.threaded.io());
    try reopenMapTest(&f);
    const corrupt_status = rural_grove_map_len(f.e, &root, &count);
    try t.expectEqual(@as(i32, 5), corrupt_status);
    try t.expect(!f.e.trees.contains(root));
}

test "C ABI v1 malformed hash-valid node is corrupt" {
    if (!grove_v1) return;
    var f = try MapTest.init();
    defer f.deinit();
    for ([_][]const u8{ &.{}, &.{ 0, 1, 0, 0, 0 }, &.{ 1, 0, 0, 0, 0 }, &.{ 0, 0, 0, 0, 0, 1 } }) |data| {
        const hash = try f.e.arena.put(data);
        var count: u64 = 0;
        try std.testing.expectEqual(@as(i32, 5), rural_grove_map_len(f.e, &hash, &count));
        try std.testing.expect(!f.e.trees.contains(hash));
    }
}
