//! KV read path (design note KV-0 sections 3, 4.1, 4.2, 5 K6): get, scan, get at a version, snapshot.
//! Reads only: a view is one sealed map root, and a sealed root never changes, so a view is a snapshot.
//! Generic over the blob/node `Source` (anything with `get(allocator, hash, range) ![]u8`, e.g. the
//! kernel's `Arena` or `ReadSource`); the kernel verifies every blob against its hash, so a damaged
//! leaf, node or value blob is an error and never a wrong value.
const std = @import("std");
const codec = @import("codec.zig");

/// The kernel's persistent map module and blob arena (plain relative imports inside the one root module).
pub const gmap = @import("../storage/grove_map.zig");
pub const garena = @import("../storage/arena.zig");
pub const Hash = codec.Hash;

pub const max_scan_limit: u32 = 1024;

pub const ReadError = error{
    /// A leaf, envelope or length disagrees with the KV layout (never returned as a value).
    Corrupt,
    /// The requested version is older than the oldest retained commit (spec section 3, `RETIRED`).
    Retired,
    InvalidLimit,
    InvalidKey,
};

/// Key of the namespace head CAS entry (spec section 2): `kv/<ns>/head`.
pub fn headKey(out: []u8, ns: []const u8) error{BufferTooSmall}![]u8 {
    return std.fmt.bufPrint(out, "kv/{s}/head", .{ns}) catch error.BufferTooSmall;
}

/// The sealed root named by a `kvcommit` receipt body `{"base":..,"root":"<hex>","ops":[..]}` (section 4.3 step 4).
pub fn rootFromReceiptBody(a: std.mem.Allocator, body: []const u8) !Hash {
    const Body = struct { root: []const u8 };
    const parsed = std.json.parseFromSlice(Body, a, body, .{ .ignore_unknown_fields = true }) catch return error.Corrupt;
    defer parsed.deinit();
    var h: Hash = undefined;
    if (parsed.value.root.len != h.len * 2) return error.Corrupt;
    _ = std.fmt.hexToBytes(&h, parsed.value.root) catch return error.Corrupt;
    return h;
}

pub const Value = struct {
    payload: []u8,
    key_version: u64,
    pub fn deinit(self: Value, a: std.mem.Allocator) void {
        a.free(self.payload);
    }
};

pub const Row = struct { key: []u8, value_hash: Hash, value_len: u64, key_version: u64 };

pub const Page = struct {
    rows: []Row,
    /// True when at least one more row follows the last returned one.
    more: bool,
    pub fn deinit(self: Page, a: std.mem.Allocator) void {
        for (self.rows) |r| a.free(r.key);
        a.free(self.rows);
    }
};

pub const ScanOptions = struct {
    /// Exclusive lower bound (the last key of the previous page); null = from the start.
    after: ?[]const u8 = null,
    /// Exclusive upper bound; null = unbounded.
    end: ?[]const u8 = null,
    /// Only keys that start with these bytes.
    prefix: []const u8 = "",
    limit: u32 = max_scan_limit,
};

pub fn View(comptime Source: type) type {
    const Tree = gmap.Tree(Source);
    return struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        source: *Source,
        /// null = empty namespace (head unset, version 0).
        root: ?Hash,
        version: u64,
        cache: ?*gmap.NodeCache = null,

        /// A view of the namespace as the head names it now. Later commits do not change it.
        pub fn open(a: std.mem.Allocator, source: *Source, head: ?Hash, version: u64) Self {
            return .{ .allocator = a, .source = source, .root = head, .version = version };
        }

        /// A view sharing a store-owned decoded-node cache (null = uncached).
        pub fn openCached(a: std.mem.Allocator, source: *Source, head: ?Hash, version: u64, cache: ?*gmap.NodeCache) Self {
            return .{ .allocator = a, .source = source, .root = head, .version = version, .cache = cache };
        }

        /// The view at `version`. `resolver.rootAt(version) !?Hash` maps a version to its commit root
        /// (e.g. from `rootFromReceiptBody` of receipt seq `version`); null = no longer retained.
        /// Version 0 is the empty namespace.
        pub fn openAt(a: std.mem.Allocator, source: *Source, resolver: anytype, version: u64) !Self {
            if (version == 0) return open(a, source, null, 0);
            const root = (try resolver.rootAt(version)) orelse return error.Retired;
            return open(a, source, root, version);
        }

        /// A snapshot is the view itself: the root is immutable, so a copy keeps seeing the same commit.
        pub fn snapshot(self: Self) Self {
            return self;
        }

        fn tree(self: Self) ?Tree {
            const r = self.root orelse return null;
            return .{ .allocator = self.allocator, .source = self.source, .root = r, .cache = self.cache };
        }

        const Resolved = struct { hash: Hash, len: u64 };

        fn leafOf(leaf: codec.Leaf) !Resolved {
            const d = codec.decodeLeaf(leaf) catch return error.Corrupt;
            return .{ .hash = d.hash, .len = d.value_len };
        }

        fn envelopeHeader(self: Self, hash: Hash) !codec.Envelope {
            if (self.cache) |c| {
                if (c.acquireBlob(hash)) |entry| {
                    defer c.release(entry);
                    const e = codec.decodeEnvelope(entry.value.blob) catch return error.Corrupt;
                    return .{ .key_version = e.key_version, .payload = &.{} };
                }
            }
            const head = try self.source.get(self.allocator, hash, .{ .start = 0, .end = codec.envelope_header_len });
            defer self.allocator.free(head);
            const e = codec.decodeEnvelope(head) catch return error.Corrupt;
            return .{ .key_version = e.key_version, .payload = &.{} };
        }

        pub fn get(self: Self, key: []const u8) !?Value {
            var pbuf: [codec.pathLen(codec.max_key_bytes)]u8 = undefined;
            const path = codec.encodePath(&pbuf, key) catch return error.InvalidKey;
            const t = self.tree() orelse return null;
            const leaf = (try t.get(path)) orelse return null;
            const r = try leafOf(leaf);
            if (self.cache) |c| {
                if (c.acquireBlob(r.hash)) |entry| {
                    defer c.release(entry);
                    const e = codec.decodeEnvelope(entry.value.blob) catch return error.Corrupt;
                    if (e.payload.len != r.len) return error.Corrupt;
                    return .{ .payload = try self.allocator.dupe(u8, e.payload), .key_version = e.key_version };
                }
            }
            const blob = try self.source.get(self.allocator, r.hash, null);
            defer self.allocator.free(blob);
            const e = codec.decodeEnvelope(blob) catch return error.Corrupt;
            if (e.payload.len != r.len) return error.Corrupt;
            if (self.cache) |c| c.insertBlobCopy(r.hash, blob);
            return .{ .payload = try self.allocator.dupe(u8, e.payload), .key_version = e.key_version };
        }

        const Walk = struct {
            self: Self,
            o: ScanOptions,
            rows: std.ArrayList(Row) = .empty,
            more: bool = false,
            key: [codec.max_key_bytes]u8 = undefined,

            fn wantRow(w: *Walk, k: []const u8) bool {
                if (!std.mem.startsWith(u8, k, w.o.prefix)) return false;
                if (w.o.after) |a| if (std.mem.order(u8, k, a) != .gt) return false;
                if (w.o.end) |e| if (std.mem.order(u8, k, e) != .lt) return false;
                return true;
            }

            fn onLeaf(w: *Walk, path: []const u8, leaf: codec.Leaf) !bool {
                const k = codec.decodePath(&w.key, path) catch return error.Corrupt;
                if (w.o.end) |e| if (std.mem.order(u8, k, e) != .lt) return false;
                if (!w.wantRow(k)) return true;
                if (w.rows.items.len == w.o.limit) {
                    w.more = true;
                    return false;
                }
                const r = try leafOf(leaf);
                const h = try w.self.envelopeHeader(r.hash);
                const key = try w.self.allocator.dupe(u8, k);
                errdefer w.self.allocator.free(key);
                try w.rows.append(w.self.allocator, .{ .key = key, .value_hash = r.hash, .value_len = r.len, .key_version = h.key_version });
                return true;
            }
        };

        /// Rows in ascending unsigned-key-byte order from one commit (K6). `more` tells whether a next page exists.
        pub fn scan(self: Self, o: ScanOptions) !Page {
            if (o.limit < 1 or o.limit > max_scan_limit) return error.InvalidLimit;
            const t = self.tree() orelse return .{ .rows = try self.allocator.alloc(Row, 0), .more = false };
            if (o.prefix.len > codec.max_key_bytes) return .{ .rows = try self.allocator.alloc(Row, 0), .more = false };
            if (o.end) |e| if (e.len == 0) return .{ .rows = try self.allocator.alloc(Row, 0), .more = false };
            if (o.end) |e| if (o.after) |a| if (std.mem.order(u8, a, e) != .lt) {
                return .{ .rows = try self.allocator.alloc(Row, 0), .more = false };
            };
            var after_buf: [codec.pathLen(codec.max_key_bytes)]u8 = undefined;
            const after_path: ?[]const u8 = if (o.after) |a| blk: {
                if (a.len == 0) break :blk null;
                const clamped = a[0..@min(a.len, codec.max_key_bytes)];
                break :blk codec.encodePath(&after_buf, clamped) catch unreachable;
            } else null;
            var end_buf: [codec.pathLen(codec.max_key_bytes)]u8 = undefined;
            const end_path: ?[]const u8 = if (o.end) |e| blk: {
                if (e.len > codec.max_key_bytes) break :blk null;
                break :blk codec.encodePath(&end_buf, e) catch unreachable;
            } else null;
            var prefix_buf: [codec.pathLen(codec.max_key_bytes)]u8 = undefined;
            const prefix_path: []const u8 = if (o.prefix.len == 0) "" else codec.encodePath(&prefix_buf, o.prefix) catch unreachable;
            var w = try self.allocator.create(Walk);
            defer self.allocator.destroy(w);
            w.* = .{ .self = self, .o = o };
            errdefer {
                for (w.rows.items) |r| self.allocator.free(r.key);
                w.rows.deinit(self.allocator);
            }
            try t.scanRange(after_path, end_path, prefix_path, w, Walk.onLeaf);
            return .{ .rows = try w.rows.toOwnedSlice(self.allocator), .more = w.more };
        }
    };
}
