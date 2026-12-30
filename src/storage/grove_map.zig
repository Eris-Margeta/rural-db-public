//! Lazy GROVE 1.0.0 §2.3 Map with incremental canonical seal and hash-skipping diff.
//! Source is an Arena-shaped object: get(allocator, hash, null) returns owned
//! whole-blob bytes. Reads verify the BLAKE3 address again and validate every
//! visited node/edge. Unvisited subtrees are not an exhaustive integrity scan.
//! A Tree is a borrowed source + root handle; forks own only volatile edits.
const std = @import("std");
const A = std.mem.Allocator;
pub const Hash = [34]u8;
pub const Leaf = [48]u8;
pub const max_entries = 256;
pub const max_node_bytes = 5 + max_entries * (2 + 4096 + 48);

pub fn address(bytes: []const u8) Hash {
    var h: Hash = .{ 0x1e, 0x20 } ++ .{0} ** 32;
    std.crypto.hash.Blake3.hash(bytes, h[2..], .{});
    return h;
}
pub fn boundary(level: u8, path: []const u8) bool {
    var h = std.crypto.hash.Blake3.init(.{});
    h.update(&.{level});
    h.update(path);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    return std.mem.readInt(u32, digest[0..4], .little) < (1 << 26);
}
pub fn validatePath(path: []const u8, root: bool) error{InvalidPath}!void {
    if (root and path.len == 0) return;
    if (path.len == 0 or path.len > 4096 or !std.unicode.utf8ValidateSlice(path) or
        std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |p| if (p.len == 0 or std.mem.eql(u8, p, ".") or std.mem.eql(u8, p, "..")) return error.InvalidPath;
}
pub fn validateLeaf(leaf: Leaf) error{BadLeaf}!void {
    const mode = std.mem.readInt(u32, leaf[35..39], .little);
    const valid = switch (leaf[0]) {
        0 => mode == 0o100644 or mode == 0o100755,
        1 => mode == 0o120000,
        3 => mode == 0o160000 and std.mem.readInt(u64, leaf[40..48], .little) == 40,
        else => false,
    };
    if (!valid or (leaf[1] != 0x1e and leaf[1] != 0x12) or leaf[2] != 0x20 or
        leaf[39] > 1 or (leaf[39] != 0 and leaf[0] != 0)) return error.BadLeaf;
}

pub const Entry = struct {
    path: []const u8,
    value: union(enum) { leaf: Leaf, child: Hash },
    leaves: u64,
};
/// Owns bytes and entry descriptors. Paths borrow bytes until deinit.
pub const Node = struct {
    bytes: []u8,
    entries: []Entry,
    level: u8,
    leaves: u64,

    pub fn deinit(self: Node, a: A) void {
        a.free(self.entries);
        a.free(self.bytes);
    }
    pub fn clone(self: Node, a: A) !Node {
        const bytes = try a.dupe(u8, self.bytes);
        errdefer a.free(bytes);
        const entries = try a.alloc(Entry, self.entries.len);
        const base = @intFromPtr(self.bytes.ptr);
        for (self.entries, entries) |src, *dst| {
            const off = @intFromPtr(src.path.ptr) - base;
            dst.* = .{ .path = bytes[off..][0..src.path.len], .value = src.value, .leaves = src.leaves };
        }
        return .{ .bytes = bytes, .entries = entries, .level = self.level, .leaves = self.leaves };
    }
    pub fn last(self: Node) []const u8 {
        return if (self.entries.len == 0) "" else self.entries[self.entries.len - 1].path;
    }
    pub fn decode(a: A, hash: Hash, input: []const u8) !Node {
        if (input.len < 5 or input.len > max_node_bytes or !std.mem.eql(u8, &hash, &address(input))) return error.Corrupt;
        const level = input[0];
        const count = std.mem.readInt(u32, input[1..5], .little);
        if (count > max_entries or (count == 0 and level != 0)) return error.Corrupt;
        const bytes = try a.dupe(u8, input);
        errdefer a.free(bytes);
        const entries = try a.alloc(Entry, count);
        errdefer a.free(entries);
        var pos: usize = 5;
        var leaves: u64 = 0;
        var previous: []const u8 = "";
        for (entries, 0..) |*e, i| {
            if (bytes.len - pos < 2) return error.Corrupt;
            const n = std.mem.readInt(u16, bytes[pos..][0..2], .little);
            pos += 2;
            if (n > bytes.len - pos) return error.Corrupt;
            const path = bytes[pos..][0..n];
            validatePath(path, false) catch return error.Corrupt;
            if (i != 0 and !std.mem.lessThan(u8, previous, path)) return error.Corrupt;
            if (i + 1 < count and boundary(level, path)) return error.Corrupt;
            previous = path;
            pos += n;
            const size: usize = if (level == 0) 48 else 42;
            if (bytes.len - pos < size) return error.Corrupt;
            if (level == 0) {
                const leaf = bytes[pos..][0..48].*;
                validateLeaf(leaf) catch return error.Corrupt;
                e.* = .{ .path = path, .value = .{ .leaf = leaf }, .leaves = 1 };
            } else {
                const child = bytes[pos..][0..34].*;
                const under = std.mem.readInt(u64, bytes[pos + 34 ..][0..8], .little);
                if (child[0] != 0x1e or child[1] != 0x20 or under == 0) return error.Corrupt;
                e.* = .{ .path = path, .value = .{ .child = child }, .leaves = under };
            }
            leaves = std.math.add(u64, leaves, e.leaves) catch return error.Corrupt;
            pos += size;
        }
        if (pos != bytes.len) return error.Corrupt;
        return .{ .bytes = bytes, .entries = entries, .level = level, .leaves = leaves };
    }
};

pub const ListEntry = struct { name: []const u8, leaf: ?Leaf };
pub const Listing = struct {
    entries: []ListEntry,
    pub fn deinit(self: Listing, a: A) void {
        for (self.entries) |e| a.free(e.name);
        a.free(self.entries);
    }
};
const Fence = struct { level: u8, leaves: u64, lower: []const u8, upper: []const u8, rightmost: bool };

pub const Change = struct { path: []const u8, before: ?Leaf, after: ?Leaf };
pub const Changes = struct {
    entries: []Change,
    pub fn deinit(self: Changes, a: A) void {
        for (self.entries) |e| a.free(e.path);
        a.free(self.entries);
    }
};

/// Bounded LRU cache of verified, content-addressed decoded `Node`s (and optional
/// verified immutable blobs) keyed by BLAKE3 `Hash`.
/// Resident-bytes accounting covers every owned byte (`EntryNode` + payload +
/// map slot). Readers receive a refcounted handle so an evicted entry is never
/// freed while in use. `max_bytes == 0` disables caching.
pub const NodeCache = struct {
    pub const max_cached_blob_bytes: usize = 64 * 1024;

    pub const CachedValue = union(enum) {
        node: Node,
        blob: []u8,

        fn deinit(self: CachedValue, a: A) void {
            switch (self) {
                .node => |n| n.deinit(a),
                .blob => |b| a.free(b),
            }
        }
    };

    pub const EntryNode = struct {
        hash: Hash,
        value: CachedValue,
        bytes_used: usize,
        refs: usize,
        prev: ?*EntryNode = null,
        next: ?*EntryNode = null,
        in_cache: bool = true,
    };

    allocator: A,
    max_bytes: usize,
    resident_bytes: usize = 0,
    map: std.AutoHashMapUnmanaged(Hash, *EntryNode) = .empty,
    head: ?*EntryNode = null,
    tail: ?*EntryNode = null,
    lock_state: std.atomic.Value(bool) = .init(false),
    hits: u64 = 0,
    misses: u64 = 0,
    evictions: u64 = 0,

    pub fn init(allocator: A, max_bytes: usize) NodeCache {
        return .{ .allocator = allocator, .max_bytes = max_bytes };
    }

    pub fn deinit(self: *NodeCache) void {
        self.acquireLock();
        var cur = self.head;
        self.head = null;
        self.tail = null;
        self.resident_bytes = 0;
        self.map.deinit(self.allocator);
        self.releaseLock();
        while (cur) |e| {
            const next = e.next;
            e.prev = null;
            e.next = null;
            e.in_cache = false;
            e.refs -= 1;
            if (e.refs == 0) {
                e.value.deinit(self.allocator);
                self.allocator.destroy(e);
            }
            cur = next;
        }
        self.* = undefined;
    }

    pub fn entryBytes(node: Node) usize {
        return @sizeOf(EntryNode) + node.bytes.len + node.entries.len * @sizeOf(Entry) + @sizeOf(Hash) + @sizeOf(*EntryNode) + 1;
    }

    pub fn blobEntryBytes(len: usize) usize {
        return @sizeOf(EntryNode) + len + @sizeOf(Hash) + @sizeOf(*EntryNode) + 1;
    }

    pub fn residentBytes(self: *NodeCache) usize {
        self.acquireLock();
        defer self.releaseLock();
        return self.resident_bytes;
    }

    pub fn entryCount(self: *NodeCache) usize {
        self.acquireLock();
        defer self.releaseLock();
        return self.map.count();
    }

    fn acquireLock(self: *NodeCache) void {
        while (self.lock_state.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn releaseLock(self: *NodeCache) void {
        self.lock_state.store(false, .release);
    }

    fn unlink(self: *NodeCache, e: *EntryNode) void {
        if (e.prev) |p| p.next = e.next else self.head = e.next;
        if (e.next) |n| n.prev = e.prev else self.tail = e.prev;
        e.prev = null;
        e.next = null;
    }

    fn pushFront(self: *NodeCache, e: *EntryNode) void {
        e.prev = null;
        e.next = self.head;
        if (self.head) |h| h.prev = e else self.tail = e;
        self.head = e;
    }

    fn moveToFront(self: *NodeCache, e: *EntryNode) void {
        if (self.head == e) return;
        self.unlink(e);
        self.pushFront(e);
    }

    pub fn acquire(self: *NodeCache, hash: Hash) ?*EntryNode {
        if (self.max_bytes == 0) return null;
        self.acquireLock();
        defer self.releaseLock();
        if (self.map.get(hash)) |e| {
            if (e.value == .node) {
                self.moveToFront(e);
                e.refs += 1;
                self.hits +|= 1;
                return e;
            }
        }
        self.misses +|= 1;
        return null;
    }

    pub fn acquireBlob(self: *NodeCache, hash: Hash) ?*EntryNode {
        if (self.max_bytes == 0) return null;
        self.acquireLock();
        defer self.releaseLock();
        if (self.map.get(hash)) |e| {
            if (e.value == .blob) {
                self.moveToFront(e);
                e.refs += 1;
                self.hits +|= 1;
                return e;
            }
        }
        self.misses +|= 1;
        return null;
    }

    /// Takes ownership of `node` (allocated with `self.allocator`) on non-null return.
    /// Returns null without freeing `node` if disabled, larger than `max_bytes`, or on OOM.
    pub fn insertOwned(self: *NodeCache, hash: Hash, node: Node) ?*EntryNode {
        const cost = entryBytes(node);
        if (self.max_bytes == 0 or cost > self.max_bytes) return null;
        self.acquireLock();
        if (self.map.get(hash)) |existing| {
            if (existing.value == .node) {
                self.moveToFront(existing);
                existing.refs += 1;
                self.releaseLock();
                node.deinit(self.allocator);
                return existing;
            }
            self.releaseLock();
            return null;
        }
        const entry = self.allocator.create(EntryNode) catch {
            self.releaseLock();
            return null;
        };
        self.map.ensureUnusedCapacity(self.allocator, 1) catch {
            self.releaseLock();
            self.allocator.destroy(entry);
            return null;
        };
        var to_free: ?*EntryNode = null;
        while (self.resident_bytes + cost > self.max_bytes) {
            const victim = self.tail orelse break;
            self.unlink(victim);
            _ = self.map.remove(victim.hash);
            victim.in_cache = false;
            self.resident_bytes -= victim.bytes_used;
            self.evictions +|= 1;
            victim.refs -= 1;
            if (victim.refs == 0) {
                victim.next = to_free;
                to_free = victim;
            }
        }
        entry.* = .{ .hash = hash, .value = .{ .node = node }, .bytes_used = cost, .refs = 2, .in_cache = true };
        self.map.putAssumeCapacityNoClobber(hash, entry);
        self.pushFront(entry);
        self.resident_bytes += cost;
        self.releaseLock();
        while (to_free) |v| {
            const next = v.next;
            v.value.deinit(self.allocator);
            self.allocator.destroy(v);
            to_free = next;
        }
        return entry;
    }

    /// Takes ownership of `node` (allocated with `self.allocator`) and inserts it into the cache
    /// without retaining a caller reference. Frees `node` if caching is disabled, full, or OOM.
    pub fn insertNode(self: *NodeCache, hash: Hash, node: Node) void {
        if (self.insertOwned(hash, node)) |entry| {
            self.release(entry);
        } else {
            node.deinit(self.allocator);
        }
    }

    /// Copies and caches a verified immutable blob (bounded by `max_cached_blob_bytes` and `max_bytes`).
    /// Never fails: allocation failures or oversized blobs are silently skipped.
    pub fn insertBlobCopy(self: *NodeCache, hash: Hash, bytes: []const u8) void {
        if (self.max_bytes == 0 or bytes.len > max_cached_blob_bytes) return;
        const cost = blobEntryBytes(bytes.len);
        if (cost > self.max_bytes) return;
        const copy = self.allocator.dupe(u8, bytes) catch return;
        self.acquireLock();
        if (self.map.get(hash)) |existing| {
            if (existing.value == .blob) self.moveToFront(existing);
            self.releaseLock();
            self.allocator.free(copy);
            return;
        }
        const entry = self.allocator.create(EntryNode) catch {
            self.releaseLock();
            self.allocator.free(copy);
            return;
        };
        self.map.ensureUnusedCapacity(self.allocator, 1) catch {
            self.releaseLock();
            self.allocator.destroy(entry);
            self.allocator.free(copy);
            return;
        };
        var to_free: ?*EntryNode = null;
        while (self.resident_bytes + cost > self.max_bytes) {
            const victim = self.tail orelse break;
            self.unlink(victim);
            _ = self.map.remove(victim.hash);
            victim.in_cache = false;
            self.resident_bytes -= victim.bytes_used;
            self.evictions +|= 1;
            victim.refs -= 1;
            if (victim.refs == 0) {
                victim.next = to_free;
                to_free = victim;
            }
        }
        entry.* = .{ .hash = hash, .value = .{ .blob = copy }, .bytes_used = cost, .refs = 1, .in_cache = true };
        self.map.putAssumeCapacityNoClobber(hash, entry);
        self.pushFront(entry);
        self.resident_bytes += cost;
        self.releaseLock();
        while (to_free) |v| {
            const next = v.next;
            v.value.deinit(self.allocator);
            self.allocator.destroy(v);
            to_free = next;
        }
    }

    pub fn release(self: *NodeCache, entry: *EntryNode) void {
        self.acquireLock();
        entry.refs -= 1;
        const free_now = entry.refs == 0;
        self.releaseLock();
        if (free_now) {
            entry.value.deinit(self.allocator);
            self.allocator.destroy(entry);
        }
    }
};

pub const NodeRef = struct {
    node: Node,
    cache: ?*NodeCache = null,
    entry: ?*NodeCache.EntryNode = null,

    pub fn deinit(self: NodeRef, a: A) void {
        if (self.cache) |c| {
            c.release(self.entry.?);
        } else {
            self.node.deinit(a);
        }
    }
};

pub const PublishedNode = struct { hash: Hash, node: Node };

pub fn Tree(comptime Source: type) type {
    return struct {
        const Self = @This();
        allocator: A,
        source: *Source,
        root: Hash,
        cache: ?*NodeCache = null,

        fn read(self: Self, hash: Hash, fence: ?Fence) !NodeRef {
            if (self.cache) |c| {
                if (c.acquire(hash)) |entry| {
                    errdefer c.release(entry);
                    try checkFence(entry.value.node, fence);
                    return .{ .node = entry.value.node, .cache = c, .entry = entry };
                }
            }
            const bytes = self.source.get(self.allocator, hash, null) catch |err| switch (err) {
                error.NotFound => return if (fence == null) error.NotFound else error.Corrupt,
                else => return err,
            };
            defer self.allocator.free(bytes);
            if (self.cache) |c| {
                if (c.max_bytes > 0) {
                    if (Node.decode(c.allocator, hash, bytes)) |decoded| {
                        var owned = true;
                        errdefer if (owned) decoded.deinit(c.allocator);
                        try checkFence(decoded, fence);
                        if (c.insertOwned(hash, decoded)) |entry| {
                            owned = false;
                            return .{ .node = entry.value.node, .cache = c, .entry = entry };
                        }
                        decoded.deinit(c.allocator);
                        owned = false;
                    } else |err| switch (err) {
                        error.OutOfMemory => {}, // Fall back to uncached decode below (DATASAFE P2).
                        else => return err,
                    }
                }
            }
            const node = try Node.decode(self.allocator, hash, bytes);
            errdefer node.deinit(self.allocator);
            try checkFence(node, fence);
            return .{ .node = node };
        }
        fn checkFence(node: Node, fence: ?Fence) !void {
            if (fence) |f| {
                if (node.level != f.level or node.leaves != f.leaves or node.entries.len == 0 or
                    !std.mem.eql(u8, node.last(), f.upper) or
                    !std.mem.lessThan(u8, f.lower, node.entries[0].path)) return error.Corrupt;
                if (!f.rightmost and node.entries.len != max_entries and !boundary(node.level, node.last())) return error.Corrupt;
            } else if (node.level != 0 and node.entries.len < 2) return error.Corrupt;
        }
        fn childFence(node: Node, index: usize, parent: ?Fence) Fence {
            return .{ .level = node.level - 1, .leaves = node.entries[index].leaves, .lower = if (index > 0) node.entries[index - 1].path else if (parent) |p| p.lower else "", .upper = node.entries[index].path, .rightmost = index + 1 == node.entries.len and (if (parent) |p| p.rightmost else true) };
        }
        pub fn get(self: Self, path: []const u8) !?Leaf {
            try validatePath(path, false);
            return self.find(self.root, null, path);
        }
        fn find(self: Self, hash: Hash, fence: ?Fence, path: []const u8) anyerror!?Leaf {
            const ref = try self.read(hash, fence);
            defer ref.deinit(self.allocator);
            const node = ref.node;
            var lo: usize = 0;
            var hi: usize = node.entries.len;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                if (std.mem.order(u8, path, node.entries[mid].path) == .gt) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if (lo == node.entries.len) return null;
            const e = node.entries[lo];
            if (node.level == 0) return if (std.mem.eql(u8, path, e.path)) e.value.leaf else null;
            return self.find(e.value.child, childFence(node, lo, fence), path);
        }
        /// Root counts are authenticated summaries; descendants are checked when
        /// visited, as with get. This is not a substitute for offline tree fsck.
        pub fn len(self: Self) !u64 {
            const ref = try self.read(self.root, null);
            defer ref.deinit(self.allocator);
            return ref.node.leaves;
        }
        /// Exactly one root read, no descendant reads or base-sized allocation.
        /// Source must outlive this fork. Different forks never share edits.
        pub fn fork(self: Self) !Fork {
            _ = try self.len();
            return .{ .tree = self };
        }
        fn collect(self: Self, hash: Hash, fence: ?Fence, prefix: []const u8, out: *std.StringHashMapUnmanaged(Leaf)) anyerror!void {
            const ref = try self.read(hash, fence);
            defer ref.deinit(self.allocator);
            const node = ref.node;
            for (node.entries, 0..) |e, i| {
                if (node.level == 0) {
                    if (!std.mem.startsWith(u8, e.path, prefix)) continue;
                    const key = try self.allocator.dupe(u8, e.path);
                    errdefer self.allocator.free(key);
                    try out.put(self.allocator, key, e.value.leaf);
                } else {
                    const f = childFence(node, i, fence);
                    // Child interval is (lower, upper]; only intersecting ranges.
                    if (std.mem.lessThan(u8, f.upper, prefix)) continue;
                    if (std.mem.order(u8, f.lower, prefix) != .lt and !std.mem.startsWith(u8, f.lower, prefix)) continue;
                    try self.collect(e.value.child, f, prefix, out);
                }
            }
        }
        pub fn list(self: Self, dir: []const u8) !Listing {
            var f = Fork{ .tree = self };
            defer f.deinit();
            return f.list(dir);
        }
        /// Streams leaves in ascending path order within `(after, end)` and starting with `prefix`.
        /// `visit(ctx, path, leaf)` returns `true` to continue or `false` to stop early.
        pub fn scanRange(
            self: Self,
            after: ?[]const u8,
            end: ?[]const u8,
            prefix: []const u8,
            ctx: anytype,
            comptime visit: fn (@TypeOf(ctx), []const u8, Leaf) anyerror!bool,
        ) !void {
            _ = try self.walkRange(self.root, null, after, end, prefix, ctx, visit);
        }
        fn walkRange(
            self: Self,
            hash: Hash,
            fence: ?Fence,
            after: ?[]const u8,
            end: ?[]const u8,
            prefix: []const u8,
            ctx: anytype,
            comptime visit: fn (@TypeOf(ctx), []const u8, Leaf) anyerror!bool,
        ) anyerror!bool {
            const ref = try self.read(hash, fence);
            defer ref.deinit(self.allocator);
            const node = ref.node;
            if (node.level == 0) {
                var start: usize = 0;
                if (after) |a| {
                    var lo: usize = 0;
                    var hi: usize = node.entries.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        if (std.mem.order(u8, node.entries[mid].path, a) != .gt) {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    start = lo;
                }
                for (node.entries[start..]) |e| {
                    if (end) |u| if (std.mem.order(u8, e.path, u) != .lt) return false;
                    if (prefix.len > 0) {
                        if (std.mem.lessThan(u8, e.path, prefix)) continue;
                        if (!std.mem.startsWith(u8, e.path, prefix)) return false;
                    }
                    if (!try visit(ctx, e.path, e.value.leaf)) return false;
                }
                return true;
            }
            var start: usize = 0;
            if (after) |a| {
                var lo: usize = 0;
                var hi: usize = node.entries.len;
                while (lo < hi) {
                    const mid = lo + (hi - lo) / 2;
                    if (std.mem.order(u8, node.entries[mid].path, a) != .gt) {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                start = lo;
            }
            for (node.entries[start..], start..) |e, i| {
                const f = childFence(node, i, fence);
                if (end) |u| if (f.lower.len > 0 and std.mem.order(u8, f.lower, u) != .lt) return false;
                if (prefix.len > 0) {
                    if (std.mem.lessThan(u8, f.upper, prefix)) continue;
                    if (f.lower.len > 0 and std.mem.order(u8, f.lower, prefix) != .lt and !std.mem.startsWith(u8, f.lower, prefix)) return false;
                }
                if (!try self.walkRange(e.value.child, f, after, end, prefix, ctx, visit)) return false;
            }
            return true;
        }
        const Ref = struct { hash: Hash, fence: ?Fence, level: u8 };
        const Item = union(enum) { node: Ref, leaf: Entry };
        fn expand(self: Self, stack: *std.ArrayList(Item), refs: *std.ArrayList(NodeRef), item: Item, a: A) !void {
            const ref = item.node;
            const node_ref = try self.read(ref.hash, ref.fence);
            errdefer node_ref.deinit(self.allocator);
            try refs.append(a, node_ref);
            const node = node_ref.node;
            // self uses a scratch allocator; descriptors borrow these bytes.
            var i = node.entries.len;
            while (i > 0) {
                i -= 1;
                const e = node.entries[i];
                try stack.append(a, if (node.level == 0) .{ .leaf = e } else .{ .node = .{
                    .hash = e.value.child,
                    .level = node.level - 1,
                    .fence = childFence(node, i, ref.fence),
                } });
            }
        }
        /// Ordered merge of lazy subtree frontiers. Equal hashes are compared
        /// before either node is fetched, including roots and shifted siblings.
        /// The returned paths/values are owned and independent of both sources.
        pub fn diff(self: Self, other: Self) !Changes {
            const a = self.allocator;
            if (std.mem.eql(u8, &self.root, &other.root)) return .{ .entries = try a.alloc(Change, 0) };
            var scratch = std.heap.ArenaAllocator.init(a);
            defer scratch.deinit();
            const temp = scratch.allocator();
            var refs: std.ArrayList(NodeRef) = .empty;
            defer for (refs.items) |r| r.deinit(temp);
            var left = self;
            left.allocator = temp;
            var right = other;
            right.allocator = temp;
            var xs: std.ArrayList(Item) = .empty;
            var ys: std.ArrayList(Item) = .empty;
            try xs.append(temp, .{ .node = .{ .hash = self.root, .fence = null, .level = 255 } });
            try ys.append(temp, .{ .node = .{ .hash = other.root, .fence = null, .level = 255 } });
            var out: std.ArrayList(Change) = .empty;
            errdefer {
                for (out.items) |e| a.free(e.path);
                out.deinit(a);
            }
            while (xs.items.len != 0 or ys.items.len != 0) {
                const x: ?Item = if (xs.items.len > 0) xs.items[xs.items.len - 1] else null;
                const y: ?Item = if (ys.items.len > 0) ys.items[ys.items.len - 1] else null;
                if (x != null and y != null and x.? == .node and y.? == .node and
                    std.mem.eql(u8, &x.?.node.hash, &y.?.node.hash))
                {
                    const xf = x.?.node.fence;
                    const yf = y.?.node.fence;
                    if (xf != null and yf != null and (xf.?.level != yf.?.level or xf.?.leaves != yf.?.leaves or
                        !std.mem.eql(u8, xf.?.upper, yf.?.upper))) return error.Corrupt;
                    _ = xs.pop();
                    _ = ys.pop();
                    continue;
                }
                // Retain the later subtree while draining a disjoint earlier
                // interval. This preserves hash skips after partition shifts.
                const x_upper: ?[]const u8 = if (x) |v| if (v == .leaf) v.leaf.path else if (v.node.fence) |f| f.upper else null else null;
                const y_upper: ?[]const u8 = if (y) |v| if (v == .leaf) v.leaf.path else if (v.node.fence) |f| f.upper else null else null;
                const x_first = x_upper != null and y != null and y.? == .node and y.?.node.fence != null and
                    std.mem.order(u8, x_upper.?, y.?.node.fence.?.lower) != .gt;
                const y_first = y_upper != null and x != null and x.? == .node and x.?.node.fence != null and
                    std.mem.order(u8, y_upper.?, x.?.node.fence.?.lower) != .gt;
                if (x != null and x.? == .node and !y_first and
                    (x_first or y == null or y.? == .leaf or x.?.node.level >= y.?.node.level))
                {
                    _ = xs.pop();
                    try left.expand(&xs, &refs, x.?, temp);
                    continue;
                }
                if (y != null and y.? == .node and !x_first) {
                    _ = ys.pop();
                    try right.expand(&ys, &refs, y.?, temp);
                    continue;
                }
                const order: std.math.Order = if (x == null or (x.? == .node)) .gt else if (y == null or y.? == .node) .lt else std.mem.order(u8, x.?.leaf.path, y.?.leaf.path);
                const before: ?Leaf = if (order == .gt) null else x.?.leaf.value.leaf;
                const after: ?Leaf = if (order == .lt) null else y.?.leaf.value.leaf;
                if (!std.meta.eql(before, after)) {
                    const key = try a.dupe(u8, if (order == .gt) y.?.leaf.path else x.?.leaf.path);
                    errdefer a.free(key);
                    try out.append(a, .{ .path = key, .before = before, .after = after });
                }
                if (order != .gt) _ = xs.pop();
                if (order != .lt) _ = ys.pop();
            }
            return .{ .entries = try out.toOwnedSlice(a) };
        }

        const Edit = struct { path: []const u8, value: ?Entry };
        const Located = struct { node: Node, hash: Hash, fence: ?Fence };
        /// Operation-local cache: only the edited spines and rechunk frontier.
        /// Staged encodings are published after all reads/validation succeed;
        /// unreachable unary intermediate roots never issue physical puts.
        const Sealer = struct {
            tree: Self,
            a: A,
            old: std.AutoHashMapUnmanaged(Hash, NodeRef) = .empty,
            staged: std.AutoHashMapUnmanaged(Hash, Node) = .empty,

            fn deinit(c: *Sealer) void {
                var it = c.old.valueIterator();
                while (it.next()) |r| r.deinit(c.a);
            }
            fn read(c: *Sealer, hash: Hash, fence: ?Fence) !Node {
                if (c.old.get(hash)) |r| {
                    try checkFence(r.node, fence);
                    return r.node;
                }
                const r = try c.tree.read(hash, fence);
                errdefer r.deinit(c.a);
                try c.old.put(c.a, hash, r);
                return r.node;
            }
            fn locate(c: *Sealer, level: u8, key: []const u8, exclusive: bool, append: bool) !?Located {
                var hash = c.tree.root;
                var fence: ?Fence = null;
                while (true) {
                    const n = try c.read(hash, fence);
                    if (n.level == level) return .{ .node = n, .hash = hash, .fence = fence };
                    var lo: usize = 0;
                    var hi: usize = n.entries.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        const order = std.mem.order(u8, n.entries[mid].path, key);
                        if (order == .lt or (exclusive and order == .eq)) {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    var i = lo;
                    if (i == n.entries.len) {
                        if (!append) return null;
                        i -= 1;
                    }
                    fence = childFence(n, i, fence);
                    hash = n.entries[i].value.child;
                }
            }
            fn encode(c: *Sealer, level: u8, rows: []const Entry) !Entry {
                if (rows.len > max_entries or (rows.len == 0 and level != 0)) return error.Corrupt;
                const val_size: usize = if (level == 0) 48 else 42;
                var total_len: usize = 5;
                for (rows) |row| total_len += 2 + row.path.len + val_size;
                if (total_len > max_node_bytes) return error.Corrupt;
                const bytes = try c.a.alloc(u8, total_len);
                bytes[0] = level;
                std.mem.writeInt(u32, bytes[1..5], @intCast(rows.len), .little);
                var pos: usize = 5;
                var count: u64 = 0;
                for (rows) |row| {
                    std.mem.writeInt(u16, bytes[pos..][0..2], @intCast(row.path.len), .little);
                    pos += 2;
                    @memcpy(bytes[pos..][0..row.path.len], row.path);
                    pos += row.path.len;
                    if (level == 0) {
                        bytes[pos..][0..48].* = row.value.leaf;
                        pos += 48;
                    } else {
                        bytes[pos..][0..34].* = row.value.child;
                        std.mem.writeInt(u64, bytes[pos + 34 ..][0..8], row.leaves, .little);
                        pos += 42;
                    }
                    count = std.math.add(u64, count, row.leaves) catch return error.Corrupt;
                }
                std.debug.assert(pos == total_len);
                const hash = address(bytes);
                if (!c.old.contains(hash) and !c.staged.contains(hash)) {
                    const entries = try c.a.alloc(Entry, rows.len);
                    var epos: usize = 5;
                    for (rows, entries) |row, *dst| {
                        epos += 2;
                        const path = bytes[epos..][0..row.path.len];
                        epos += row.path.len + val_size;
                        dst.* = .{ .path = path, .value = row.value, .leaves = row.leaves };
                    }
                    try c.staged.put(c.a, hash, .{ .bytes = bytes, .entries = entries, .level = level, .leaves = count });
                }
                return .{ .path = if (rows.len == 0) "" else rows[rows.len - 1].path, .value = .{ .child = hash }, .leaves = count };
            }
            fn emit(c: *Sealer, level: u8, row: Entry, buffer: *std.ArrayList(Entry), out: *std.StringHashMapUnmanaged(?Entry)) !void {
                try buffer.append(c.a, row);
                if (buffer.items.len == max_entries or boundary(level, row.path)) try c.flush(level, buffer, out);
            }
            /// Emits an interior entry from an existing validated node at `level`:
            /// `Node.decode` guarantees `boundary(level, row.path)` is false for every non-final entry.
            fn emitNonBoundary(c: *Sealer, level: u8, row: Entry, buffer: *std.ArrayList(Entry), out: *std.StringHashMapUnmanaged(?Entry)) !void {
                try buffer.append(c.a, row);
                if (buffer.items.len == max_entries) try c.flush(level, buffer, out);
            }
            fn flush(c: *Sealer, level: u8, buffer: *std.ArrayList(Entry), out: *std.StringHashMapUnmanaged(?Entry)) !void {
                if (buffer.items.len == 0) return;
                const row = try c.encode(level, buffer.items);
                try out.put(c.a, row.path, row);
                buffer.clearRetainingCapacity();
            }
            fn sorted(c: *Sealer, map: std.StringHashMapUnmanaged(?Entry)) ![]Edit {
                const result = try c.a.alloc(Edit, map.count());
                var it = map.iterator();
                var i: usize = 0;
                while (it.next()) |e| : (i += 1) result[i] = .{ .path = e.key_ptr.*, .value = e.value_ptr.* };
                if (result.len <= 1) return result;
                const less = struct {
                    fn f(_: void, x: Edit, y: Edit) bool {
                        return std.mem.lessThan(u8, x.path, y.path);
                    }
                }.f;
                if (result.len <= 32) {
                    std.sort.insertion(Edit, result, {}, less);
                } else {
                    std.mem.sort(Edit, result, {}, less);
                }
                return result;
            }
            fn run(c: *Sealer, level: u8, edits: []const Edit) !std.StringHashMapUnmanaged(?Entry) {
                var out: std.StringHashMapUnmanaged(?Entry) = .empty;
                var buffer: std.ArrayList(Entry) = .empty;
                var ei: usize = 0;
                while (ei < edits.len) {
                    var loc = (try c.locate(level, edits[ei].path, false, true)).?;
                    while (true) {
                        const n = loc.node;
                        // Remove the old descriptor before inserting its replacement.
                        // An earlier emitted chunk can end at this same key.
                        if (!out.contains(n.last())) try out.put(c.a, n.last(), null);
                        const final = if (loc.fence) |f| f.rightmost else true;
                        var ri: usize = 0;
                        while (ri < n.entries.len or (ei < edits.len and (final or std.mem.order(u8, edits[ei].path, n.last()) != .gt))) {
                            const use_edit = ei < edits.len and (final or std.mem.order(u8, edits[ei].path, n.last()) != .gt);
                            const order: std.math.Order = if (ri == n.entries.len) .gt else if (!use_edit) .lt else std.mem.order(u8, n.entries[ri].path, edits[ei].path);
                            if (order == .lt) {
                                if (ri + 1 < n.entries.len) {
                                    try c.emitNonBoundary(level, n.entries[ri], &buffer, &out);
                                } else {
                                    try c.emit(level, n.entries[ri], &buffer, &out);
                                }
                            } else if (edits[ei].value) |v| try c.emit(level, v, &buffer, &out);
                            if (order != .gt) ri += 1;
                            if (order != .lt) ei += 1;
                        }
                        if (final) {
                            try c.flush(level, &buffer, &out);
                            break;
                        }
                        // A zero pending tail at an OLD boundary is precisely
                        // canonical realignment. Skip directly to the next edit.
                        if (buffer.items.len == 0) break;
                        loc = (try c.locate(level, n.last(), true, false)) orelse return error.Corrupt;
                    }
                }
                return out;
            }
            fn publish(c: *Sealer, hash: Hash, cache_alloc: ?A, out_nodes: ?*std.ArrayList(PublishedNode)) anyerror!void {
                const n = c.staged.get(hash) orelse return;
                if (n.level != 0) for (n.entries) |e| try c.publish(e.value.child, cache_alloc, out_nodes);
                const actual = try c.tree.source.put(n.bytes);
                if (!std.mem.eql(u8, &hash, &actual)) return error.Corrupt;
                if (cache_alloc) |ca| if (out_nodes) |out| {
                    if (n.clone(ca)) |cloned| {
                        out.append(ca, .{ .hash = hash, .node = cloned }) catch cloned.deinit(ca);
                    } else |_| {}
                };
            }
            fn seal(c: *Sealer, initial: []const Edit, cache_alloc: ?A, out_nodes: ?*std.ArrayList(PublishedNode)) !Hash {
                const root = try c.read(c.tree.root, null);
                var edits = initial;
                var level: u8 = 0;
                while (true) {
                    const changes = try c.run(level, edits);
                    edits = try c.sorted(changes);
                    if (level == root.level) break;
                    level += 1;
                }
                var rows: std.ArrayList(Entry) = .empty;
                for (edits) |e| if (e.value) |v| {
                    try rows.append(c.a, v);
                };
                if (rows.items.len == 0) {
                    const empty = try c.encode(0, &.{});
                    try c.publish(empty.value.child, cache_alloc, out_nodes);
                    return empty.value.child;
                }
                while (rows.items.len > 1) {
                    level = std.math.add(u8, level, 1) catch return error.Corrupt;
                    var next: std.StringHashMapUnmanaged(?Entry) = .empty;
                    var buffer: std.ArrayList(Entry) = .empty;
                    for (rows.items) |row| try c.emit(level, row, &buffer, &next);
                    try c.flush(level, &buffer, &next);
                    rows.clearRetainingCapacity();
                    for (try c.sorted(next)) |e| try rows.append(c.a, e.value.?);
                }
                var summary = rows.items[0];
                var hash = summary.value.child;
                var height = level;
                while (height > 0) : (height -= 1) {
                    // A retained, previously nonroot node can itself be unary.
                    // Inspect it before promoting it, using its inherited edge
                    // summary so a valid unary child is not rejected as a root.
                    const n = c.staged.get(hash) orelse if (c.old.get(hash)) |r| r.node else blk: {
                        // Validate the ORIGINAL edge, including its nonfinal
                        // closure, before reparenting an untouched old node.
                        const loc = (try c.locate(height, summary.path, false, false)) orelse return error.Corrupt;
                        if (!std.mem.eql(u8, &loc.hash, &hash)) return error.Corrupt;
                        break :blk loc.node;
                    };
                    if (n.entries.len != 1) break;
                    summary = n.entries[0];
                    hash = summary.value.child;
                }
                try c.publish(hash, cache_alloc, out_nodes);
                return hash;
            }
        };

        pub const Fork = struct {
            tree: Self,
            edits: std.StringHashMapUnmanaged(?Leaf) = .empty,

            pub fn deinit(self: *Fork) void {
                var it = self.edits.keyIterator();
                while (it.next()) |key| self.tree.allocator.free(key.*);
                self.edits.deinit(self.tree.allocator);
                self.* = undefined;
            }
            pub fn set(self: *Fork, path: []const u8, leaf: ?Leaf) !void {
                try validatePath(path, false);
                if (leaf) |v| try validateLeaf(v);
                if (self.edits.getPtr(path)) |v| {
                    v.* = leaf;
                    return;
                }
                const key = try self.tree.allocator.dupe(u8, path);
                errdefer self.tree.allocator.free(key);
                try self.edits.put(self.tree.allocator, key, leaf);
            }
            /// Returns a persisted root without consuming or changing the fork.
            /// Failed reads, allocation or puts leave the base/overlay retryable;
            /// successful partial puts are unreachable immutable Arena objects.
            pub fn seal(self: *const Fork) !Hash {
                return self.sealInternal(null, null);
            }
            /// Like `seal`, also cloning each newly published node into `out_nodes` (using
            /// `cache_alloc`) so the caller can populate `NodeCache` only after its own durability
            /// barrier (`commitGroup` + publish) succeeds.
            pub fn sealCapturing(self: *const Fork, cache_alloc: A, out_nodes: *std.ArrayList(PublishedNode)) !Hash {
                return self.sealInternal(cache_alloc, out_nodes);
            }
            fn sealInternal(self: *const Fork, cache_alloc: ?A, out_nodes: ?*std.ArrayList(PublishedNode)) !Hash {
                if (self.edits.count() == 0) return self.tree.root;
                var scratch = std.heap.ArenaAllocator.init(self.tree.allocator);
                defer scratch.deinit();
                const a = scratch.allocator();
                var tree = self.tree;
                tree.allocator = a;
                var c = Sealer{ .tree = tree, .a = a };
                defer c.deinit();
                var map: std.StringHashMapUnmanaged(?Entry) = .empty;
                var it = self.edits.iterator();
                while (it.next()) |e| {
                    try map.put(a, e.key_ptr.*, if (e.value_ptr.*) |v| .{ .path = e.key_ptr.*, .value = .{ .leaf = v }, .leaves = 1 } else null);
                }
                return c.seal(try c.sorted(map), cache_alloc, out_nodes);
            }
            pub fn get(self: *const Fork, path: []const u8) !?Leaf {
                try validatePath(path, false);
                if (self.edits.get(path)) |v| return v;
                return self.tree.get(path);
            }
            pub fn len(self: *const Fork) !u64 {
                var n = try self.tree.len();
                var it = self.edits.iterator();
                while (it.next()) |e| {
                    const before = try self.tree.get(e.key_ptr.*);
                    if (before == null and e.value_ptr.* != null) n = std.math.add(u64, n, 1) catch return error.Corrupt;
                    if (before != null and e.value_ptr.* == null) n = std.math.sub(u64, n, 1) catch return error.Corrupt;
                }
                return n;
            }
            pub fn list(self: *const Fork, dir: []const u8) !Listing {
                try validatePath(dir, true);
                const a = self.tree.allocator;
                const prefix = if (dir.len == 0) try a.dupe(u8, "") else try std.mem.concat(a, u8, &.{ dir, "/" });
                defer a.free(prefix);
                var rows: std.StringHashMapUnmanaged(Leaf) = .empty;
                defer {
                    var it = rows.keyIterator();
                    while (it.next()) |key| a.free(key.*);
                    rows.deinit(a);
                }
                try self.tree.collect(self.tree.root, null, prefix, &rows);
                var edits = self.edits.iterator();
                while (edits.next()) |e| {
                    const path = e.key_ptr.*;
                    if (!std.mem.startsWith(u8, path, prefix)) continue;
                    if (e.value_ptr.*) |v| {
                        if (rows.getPtr(path)) |old| old.* = v else {
                            const key = try a.dupe(u8, path);
                            errdefer a.free(key);
                            try rows.put(a, key, v);
                        }
                    } else if (rows.fetchRemove(path)) |old| a.free(old.key);
                }
                var names: std.StringHashMapUnmanaged(?Leaf) = .empty;
                defer names.deinit(a); // keys borrow rows until output is copied
                var it = rows.iterator();
                while (it.next()) |e| {
                    const rest = e.key_ptr.*[prefix.len..];
                    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
                        try names.put(a, rest[0..slash], null);
                    } else if (!names.contains(rest)) try names.put(a, rest, e.value_ptr.*); // §2.3: directory wins
                }
                var result: std.ArrayList(ListEntry) = .empty;
                errdefer {
                    for (result.items) |e| a.free(e.name);
                    result.deinit(a);
                }
                var ni = names.iterator();
                while (ni.next()) |e| {
                    const name = try a.dupe(u8, e.key_ptr.*);
                    errdefer a.free(name);
                    try result.append(a, .{ .name = name, .leaf = e.value_ptr.* });
                }
                std.mem.sort(ListEntry, result.items, {}, struct {
                    fn less(_: void, x: ListEntry, y: ListEntry) bool {
                        return std.mem.lessThan(u8, x.name, y.name);
                    }
                }.less);
                return .{ .entries = try result.toOwnedSlice(a) };
            }
        };
    };
}

/// Concrete production Arena specialization; callers retain Arena serialization.
pub const Arena = @import("arena.zig").Arena;
pub const ArenaTree = Tree(Arena);

test "validatePath: empty root allowed" {
    try validatePath("", true);
}

test "validatePath: empty non-root refused" {
    try std.testing.expectError(error.InvalidPath, validatePath("", false));
}

test "validatePath: dot segments refused" {
    try std.testing.expectError(error.InvalidPath, validatePath(".", false));
    try std.testing.expectError(error.InvalidPath, validatePath("a/./b", false));
}

test "validatePath: dot-dot segments refused" {
    try std.testing.expectError(error.InvalidPath, validatePath("..", false));
    try std.testing.expectError(error.InvalidPath, validatePath("a/../b", false));
}

test "validatePath: empty segments refused" {
    try std.testing.expectError(error.InvalidPath, validatePath("a//b", false));
    try std.testing.expectError(error.InvalidPath, validatePath("/a", false));
    try std.testing.expectError(error.InvalidPath, validatePath("a/", false));
}

test "validatePath: NUL byte refused" {
    try std.testing.expectError(error.InvalidPath, validatePath("a\x00b", false));
}

test "validatePath: max byte length" {
    var buf: [4097]u8 = undefined;
    @memset(&buf, 'a');
    try validatePath(buf[0..4096], false);
    try std.testing.expectError(error.InvalidPath, validatePath(buf[0..4097], false));
}

test "validatePath: ordinary paths allowed" {
    try validatePath("a", false);
    try validatePath("a/b/c", false);
}

fn makeLeaf(kind: u8, mode: u32, sealed: u8, size: u64) Leaf {
    var leaf: Leaf = [_]u8{0} ** 48;
    leaf[0] = kind;
    leaf[1] = 0x1e;
    leaf[2] = 0x20;
    std.mem.writeInt(u32, leaf[35..39], mode, .little);
    leaf[39] = sealed;
    std.mem.writeInt(u64, leaf[40..48], size, .little);
    return leaf;
}

test "validateLeaf: regular file modes accepted" {
    try validateLeaf(makeLeaf(0, 0o100644, 0, 0));
    try validateLeaf(makeLeaf(0, 0o100755, 0, 0));
}

test "validateLeaf: symlink mode accepted" {
    try validateLeaf(makeLeaf(1, 0o120000, 0, 0));
}

test "validateLeaf: directory mode with size 40 accepted" {
    try validateLeaf(makeLeaf(3, 0o160000, 0, 40));
}

test "validateLeaf: both hash codes accepted" {
    var blake3 = makeLeaf(0, 0o100644, 0, 0);
    blake3[1] = 0x1e;
    try validateLeaf(blake3);
    var sha256 = makeLeaf(0, 0o100644, 0, 0);
    sha256[1] = 0x12;
    try validateLeaf(sha256);
}

test "validateLeaf: sealed flag on kind 0 accepted" {
    try validateLeaf(makeLeaf(0, 0o100644, 1, 0));
}

test "validateLeaf: wrong mode for kind refused" {
    try std.testing.expectError(error.BadLeaf, validateLeaf(makeLeaf(0, 0o120000, 0, 0)));
    try std.testing.expectError(error.BadLeaf, validateLeaf(makeLeaf(1, 0o100644, 0, 0)));
    try std.testing.expectError(error.BadLeaf, validateLeaf(makeLeaf(3, 0o100644, 0, 40)));
}

test "validateLeaf: unknown kind refused" {
    try std.testing.expectError(error.BadLeaf, validateLeaf(makeLeaf(2, 0o100644, 0, 0)));
}

test "validateLeaf: bad multihash code refused" {
    var leaf = makeLeaf(0, 0o100644, 0, 0);
    leaf[1] = 0x99;
    try std.testing.expectError(error.BadLeaf, validateLeaf(leaf));
}

test "validateLeaf: bad multihash length refused" {
    var leaf = makeLeaf(0, 0o100644, 0, 0);
    leaf[2] = 0x21;
    try std.testing.expectError(error.BadLeaf, validateLeaf(leaf));
}

test "validateLeaf: sealed flag on non-file refused" {
    try std.testing.expectError(error.BadLeaf, validateLeaf(makeLeaf(1, 0o120000, 1, 0)));
    try std.testing.expectError(error.BadLeaf, validateLeaf(makeLeaf(3, 0o160000, 1, 40)));
}

test "Node.clone: preserves bytes and rebased path slices independently" {
    const a = std.testing.allocator;
    const empty_bytes = [_]u8{ 0, 0, 0, 0, 0 };
    const empty_node = try Node.decode(a, address(&empty_bytes), &empty_bytes);
    const empty_clone = try empty_node.clone(a);
    empty_node.deinit(a);
    defer empty_clone.deinit(a);
    try std.testing.expectEqual(@as(u8, 0), empty_clone.level);
    try std.testing.expectEqual(@as(usize, 0), empty_clone.entries.len);
    try std.testing.expectEqualSlices(u8, &empty_bytes, empty_clone.bytes);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(a);
    try raw.append(a, 0);
    var u32b: [4]u8 = undefined;
    std.mem.writeInt(u32, &u32b, 2, .little);
    try raw.appendSlice(a, &u32b);
    const paths = [_][]const u8{ "a/b", "c/d" };
    const leaf = makeLeaf(0, 0o100644, 0, 7);
    for (paths) |p| {
        var u16b: [2]u8 = undefined;
        std.mem.writeInt(u16, &u16b, @intCast(p.len), .little);
        try raw.appendSlice(a, &u16b);
        try raw.appendSlice(a, p);
        try raw.appendSlice(a, &leaf);
    }
    const n = try Node.decode(a, address(raw.items), raw.items);
    const cloned = try n.clone(a);
    n.deinit(a);
    defer cloned.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), cloned.entries.len);
    try std.testing.expectEqualStrings("a/b", cloned.entries[0].path);
    try std.testing.expectEqualStrings("c/d", cloned.entries[1].path);
    try std.testing.expectEqual(@as(u64, 2), cloned.leaves);
}
