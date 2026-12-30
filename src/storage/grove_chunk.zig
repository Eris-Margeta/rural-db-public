//! Format 2.1 §4. Bao outboard: u64 LE length, then preorder CV pairs,
//! omitting nodes below the 4 MiB group level. Group counters are BLAKE3
//! 1024-byte chunk counters, never independent whole-file group hashes.
const std = @import("std");
const meta = @import("grove_arena_meta.zig");
const A = std.mem.Allocator;
const Io = std.Io;
const faultio = @import("grove_fault_io.zig");
pub const Hash = [34]u8;
pub const Range = struct { start: u64, end: u64 };
pub const group_log2 = 22;
pub const group_size = 1 << group_log2;
pub const kind: u16 = 12; // next to the kinds of grove_format.zig
pub const inline_limit = 65536 - 67;
pub const Root = struct { total_len: u64, mode: u8, outboard_len: u32, outboard: []const u8 };

pub fn address(bytes: []const u8) Hash {
    var h: Hash = undefined;
    h[0..2].* = .{ 0x1e, 0x20 };
    std.crypto.hash.Blake3.hash(bytes, h[2..], .{});
    return h;
}
pub fn path(hash: Hash) [76]u8 {
    return std.fmt.bytesToHex(hash, .lower) ++ ".chunked".*;
}
pub fn groupName(index: u64) ![8]u8 {
    if (index > 99_999_999) return error.BlobTooLarge;
    var buf: [8]u8 = undefined;
    _ = try std.fmt.bufPrint(&buf, "{d:0>8}", .{index});
    return buf;
}
fn groups(len: u64) u64 {
    return if (len == 0) 1 else (len - 1) / group_size + 1;
}
pub fn outboardLen(len: u64) !u32 {
    const n = groups(len);
    if (n > 100_000_000 or n > (std.math.maxInt(u32) - 8) / 64 + 1) return error.BlobTooLarge;
    return @intCast(8 + (n - 1) * 64);
}
fn split(n: u64) u64 {
    return @as(u64, 1) << @intCast(63 - @clz(n - 1));
}

// BLAKE3's compression function, first 32 output bytes (CV or root digest).
// https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf
const iv = [8]u32{ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
fn g(v: *[16]u32, a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) void {
    v[a] +%= v[b] +% x;
    v[d] = std.math.rotr(u32, v[d] ^ v[a], 16);
    v[c] +%= v[d];
    v[b] = std.math.rotr(u32, v[b] ^ v[c], 12);
    v[a] +%= v[b] +% y;
    v[d] = std.math.rotr(u32, v[d] ^ v[a], 8);
    v[c] +%= v[d];
    v[b] = std.math.rotr(u32, v[b] ^ v[c], 7);
}
fn compress(cv: [8]u32, block: [64]u8, len: u32, counter: u64, flags: u32) [32]u8 {
    var v = [16]u32{ cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3], @truncate(counter), @truncate(counter >> 32), len, flags };
    var m: [16]u32 = undefined;
    for (0..16) |i| m[i] = std.mem.readInt(u32, block[i * 4 ..][0..4], .little);
    for (0..7) |_| {
        g(&v, 0, 4, 8, 12, m[0], m[1]);
        g(&v, 1, 5, 9, 13, m[2], m[3]);
        g(&v, 2, 6, 10, 14, m[4], m[5]);
        g(&v, 3, 7, 11, 15, m[6], m[7]);
        g(&v, 0, 5, 10, 15, m[8], m[9]);
        g(&v, 1, 6, 11, 12, m[10], m[11]);
        g(&v, 2, 7, 8, 13, m[12], m[13]);
        g(&v, 3, 4, 9, 14, m[14], m[15]);
        const p = [16]usize{ 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 };
        const old = m;
        for (p, 0..) |j, i| m[i] = old[j];
    }
    var out: [32]u8 = undefined;
    for (0..8) |i| std.mem.writeInt(u32, out[i * 4 ..][0..4], v[i] ^ v[i + 8], .little);
    return out;
}
fn parent(pair: [64]u8, root: bool) [32]u8 {
    return compress(iv, pair, 64, 0, 4 | if (root) @as(u32, 8) else 0);
}
fn cvBytes(cv: [8]u32) [32]u8 {
    var out: [32]u8 = undefined;
    for (0..8) |i| std.mem.writeInt(u32, out[i * 4 ..][0..4], cv[i], .little);
    return out;
}
/// Uses Zig's accelerated BLAKE3 update, then performs non-ROOT finalization
/// in-tree. The pinned Zig 0.16 state fields are used, no private methods.
/// Dummy stack entries represent preceding aligned groups and are never folded.
fn subtree(bytes: []const u8, chunk_counter: u64, root: bool) [32]u8 {
    var h = std.crypto.hash.Blake3.init(.{});
    const base: u8 = @intCast(@popCount(chunk_counter));
    h.cv_stack_len = base;
    @memset(h.cv_stack[0..base], .{0} ** 8);
    h.chunk.chunk_counter = chunk_counter;
    h.update(bytes);
    var cv: [32]u8 = undefined;
    if (root) {
        h.final(&cv);
        return cv;
    }
    var remaining: usize = h.cv_stack_len;
    if (h.chunk.buf_len != 0 or h.chunk.blocks_compressed != 0 or remaining == base) {
        cv = compress(h.chunk.cv, h.chunk.buf, h.chunk.buf_len, h.chunk.chunk_counter, 2 | if (h.chunk.blocks_compressed == 0) @as(u32, 1) else 0);
    } else {
        remaining -= 1;
        cv = cvBytes(h.cv_stack[remaining]);
    }
    while (remaining > base) {
        remaining -= 1;
        cv = parent(cvBytes(h.cv_stack[remaining]) ++ cv, false);
    }
    return cv;
}
fn buildTree(bytes: []const u8, start: u64, n: u64, out: []u8, root: bool) [32]u8 {
    if (n == 1) return subtree(bytes, start * (group_size / 1024), root);
    const left = split(n);
    const cut: usize = @intCast(left * group_size);
    const left_len: usize = @intCast((left - 1) * 64);
    const l = buildTree(bytes[0..cut], start, left, out[64..][0..left_len], false);
    const r = buildTree(bytes[cut..], start + left, n - left, out[64 + left_len ..], false);
    out[0..64].* = l ++ r;
    return parent(l ++ r, root);
}
pub const Built = struct { hash: Hash, outboard: []u8 };
pub fn build(a: A, bytes: []const u8) !Built {
    const out = try a.alloc(u8, try outboardLen(bytes.len));
    std.mem.writeInt(u64, out[0..8], bytes.len, .little);
    const digest = buildTree(bytes, 0, groups(bytes.len), out[8..], true);
    return .{ .hash = .{ 0x1e, 0x20 } ++ digest, .outboard = out };
}

fn slot(hash: Hash) [36]u8 {
    return hash ++ .{ 0, 0 };
}
fn slotHash(bytes: []const u8) !Hash {
    if (bytes.len != 36 or bytes[0] != 0x1e or bytes[1] != 0x20 or bytes[34] != 0 or bytes[35] != 0) return error.Corrupt;
    return bytes[0..34].*;
}
pub fn encodeRoot(a: A, uuid: [16]u8, hash: Hash, total: u64, mode: u8, out: []const u8) ![]u8 {
    const len = try outboardLen(total);
    if (std.mem.allEqual(u8, &uuid, 0) or mode > 1) return error.Corrupt;
    _ = try slotHash(&slot(hash));
    if (mode == 0) {
        if (len > inline_limit or out.len != len or std.mem.readInt(u64, out[0..8], .little) != total) return error.Corrupt;
    } else {
        if (len <= inline_limit) return error.Corrupt;
        _ = try slotHash(out);
    }
    const bytes = try a.alloc(u8, 48 + 67 + out.len);
    @memcpy(bytes[0..8], "RGRV0002");
    std.mem.writeInt(u16, bytes[8..10], 2, .little);
    std.mem.writeInt(u16, bytes[10..12], kind, .little);
    std.mem.writeInt(u32, bytes[12..16], @intCast(67 + out.len), .little);
    @memcpy(bytes[16..32], &uuid);
    bytes[32] = 1;
    std.mem.writeInt(u64, bytes[33..41], total, .little);
    bytes[41] = group_log2;
    bytes[42..78].* = slot(hash);
    bytes[78] = mode;
    std.mem.writeInt(u32, bytes[79..83], len, .little);
    @memcpy(bytes[83..][0..out.len], out);
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
    return bytes;
}
pub fn decodeRoot(bytes: []const u8, uuid: [16]u8, hash: Hash) !Root {
    if (bytes.len < 115 or bytes.len > 65584 or !std.mem.eql(u8, bytes[0..8], "RGRV0002") or
        std.mem.readInt(u16, bytes[8..10], .little) != 2 or std.mem.readInt(u16, bytes[10..12], .little) != kind or
        std.mem.readInt(u32, bytes[12..16], .little) != bytes.len - 48) return error.Corrupt;
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], &sum, .{});
    if (!std.mem.eql(u8, &sum, bytes[bytes.len - 32 ..]) or std.mem.allEqual(u8, &uuid, 0) or
        !std.mem.eql(u8, bytes[16..32], &uuid) or bytes[32] != 1 or bytes[41] != group_log2 or
        !std.mem.eql(u8, &(try slotHash(bytes[42..78])), &hash)) return error.Corrupt;
    const total = std.mem.readInt(u64, bytes[33..41], .little);
    const len = outboardLen(total) catch return error.Corrupt;
    if (std.mem.readInt(u32, bytes[79..83], .little) != len) return error.Corrupt;
    const out = bytes[83 .. bytes.len - 32];
    switch (bytes[78]) {
        0 => if (len > inline_limit or out.len != len or std.mem.readInt(u64, out[0..8], .little) != total) return error.Corrupt,
        1 => {
            if (len <= inline_limit) return error.Corrupt;
            _ = try slotHash(out);
        },
        else => return error.Corrupt,
    }
    return .{ .total_len = total, .mode = bytes[78], .outboard_len = len, .outboard = out };
}
fn syncDir(dir: Io.Dir, io: Io) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}
fn write(fault: faultio.Link, dir: Io.Dir, io: Io, name: []const u8, bytes: []const u8, sync: bool) !void {
    const file = try dir.createFile(io, name, .{ .exclusive = true });
    defer file.close(io);
    try faultio.write(fault, io, file, .frame_write, bytes, 0);
    if (sync) try faultio.sync(fault, io, file, .file_sync);
}
// The outboard itself is an ordinary whole-file blob using arena's shard law.
fn blobPath(hash: Hash) [71]u8 {
    const hex = std.fmt.bytesToHex(hash, .lower);
    return hex[4..6].* ++ "/".* ++ hex;
}
pub const Store = struct {
    allocator: A,
    io: Io,
    dir: Io.Dir,
    uuid: [16]u8,
    sync: bool = true,
    fault: faultio.Link = faultio.none,
    max_blob_bytes: u64 = std.math.maxInt(u64),

    pub fn has(self: Store, hash: Hash) !bool {
        const d = self.dir.openDir(self.io, &path(hash), .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        defer d.close(self.io);
        const f = d.openFile(self.io, "root", .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        f.close(self.io);
        return true;
    }
    pub fn put(self: Store, bytes: []const u8) !Hash {
        if (bytes.len > self.max_blob_bytes) return error.BlobTooLarge;
        if (std.mem.allEqual(u8, &self.uuid, 0)) return error.InvalidStoreId;
        try faultio.reserve(self.fault);
        const b = try build(self.allocator, bytes);
        defer self.allocator.free(b.outboard);
        if (try self.has(b.hash)) {
            const got = try self.get(self.allocator, b.hash, null);
            defer self.allocator.free(got);
            try self.syncPublished(b.hash);
            return b.hash;
        }
        const name = path(b.hash);
        try faultio.boundary(self.fault, .parent_create);
        try self.dir.createDir(self.io, &name, .default_dir);
        const d = try self.dir.openDir(self.io, &name, .{});
        defer d.close(self.io);
        // Before root exists this directory is private staging. On failure it
        // remains for locked open cleanup. Published corrupt roots are retained.
        for (0..@as(usize, @intCast(groups(bytes.len)))) |i| {
            const start = @min(i * group_size, bytes.len);
            try write(self.fault, d, self.io, &(try groupName(i)), bytes[start..@min(start + group_size, bytes.len)], self.sync);
        }
        var ref: [36]u8 = undefined;
        const external = b.outboard.len > inline_limit;
        if (external) ref = slot(try self.publishOutboard(b.outboard));
        const root = try encodeRoot(self.allocator, self.uuid, b.hash, bytes.len, @intFromBool(external), if (external) &ref else b.outboard);
        defer self.allocator.free(root);
        // A crash before this rename leaves no root. The synced root file is
        // published only after every synced group is present.
        try write(self.fault, d, self.io, "root.tmp", root, self.sync);
        try faultio.rename(self.fault, self.io, d, "root.tmp", "root", false);
        if (self.sync) {
            try faultio.syncDir(self.fault, self.io, d, .directory_sync);
            try faultio.syncDir(self.fault, self.io, self.dir, .directory_sync);
        }
        return b.hash;
    }
    // Separately testable because canonical external roots require >4 GiB.
    // The same publisher is used by put; no reduced codec limits in tests.
    pub fn publishOutboard(self: Store, bytes: []const u8) !Hash {
        try faultio.reserve(self.fault);
        const h = address(bytes);
        const p = blobPath(h);
        try faultio.boundary(self.fault, .parent_create);
        try self.dir.createDirPath(self.io, p[0..2]);
        const shard = try self.dir.openDir(self.io, p[0..2], .{});
        defer shard.close(self.io);
        if (self.dir.openFile(self.io, &p, .{})) |f| {
            defer f.close(self.io);
            const old = try self.dir.readFileAlloc(self.io, &p, self.allocator, .limited(bytes.len + 1));
            defer self.allocator.free(old);
            if (!std.mem.eql(u8, old, bytes)) return error.Corrupt;
            if (self.sync) try faultio.sync(self.fault, self.io, f, .file_sync);
        } else |err| switch (err) {
            error.FileNotFound => {
                // A failed write must not install a partial ordinary blob at
                // the outboard address. Publish only complete synced bytes.
                var random: [8]u8 = undefined;
                self.io.random(&random);
                const temp = "tmp-".* ++ std.fmt.bytesToHex(random, .lower);
                defer self.dir.deleteFile(self.io, &temp) catch {};
                try write(self.fault, self.dir, self.io, &temp, bytes, self.sync);
                try faultio.rename(self.fault, self.io, self.dir, &temp, &p, true);
            },
            else => return err,
        }
        if (self.sync) {
            try faultio.syncDir(self.fault, self.io, shard, .directory_sync);
            try faultio.syncDir(self.fault, self.io, self.dir, .directory_sync);
        }
        return h;
    }
    pub fn syncPublished(self: Store, hash: Hash) !void {
        if (!self.sync) return;
        const d = try self.dir.openDir(self.io, &path(hash), .{});
        defer d.close(self.io);
        const root = try d.readFileAlloc(self.io, "root", self.allocator, .limited(65585));
        defer self.allocator.free(root);
        const r = try decodeRoot(root, self.uuid, hash);
        for (0..@as(usize, @intCast(groups(r.total_len)))) |i| {
            const f = try d.openFile(self.io, &(try groupName(i)), .{});
            defer f.close(self.io);
            try faultio.sync(self.fault, self.io, f, .file_sync);
        }
        if (r.mode == 1) {
            const h = try slotHash(r.outboard);
            const p = blobPath(h);
            const f = try self.dir.openFile(self.io, &p, .{});
            defer f.close(self.io);
            try faultio.sync(self.fault, self.io, f, .file_sync);
            const shard = try self.dir.openDir(self.io, p[0..2], .{});
            defer shard.close(self.io);
            try faultio.syncDir(self.fault, self.io, shard, .directory_sync);
        }
        const f = try d.openFile(self.io, "root", .{});
        defer f.close(self.io);
        try faultio.sync(self.fault, self.io, f, .file_sync);
        try faultio.syncDir(self.fault, self.io, d, .directory_sync);
        try faultio.syncDir(self.fault, self.io, self.dir, .directory_sync);
    }
    pub fn get(self: Store, a: A, hash: Hash, range: ?Range) ![]u8 {
        const d = self.dir.openDir(self.io, &path(hash), .{}) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return err,
        };
        defer d.close(self.io);
        const raw = d.readFileAlloc(self.io, "root", a, .limited(65585)) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            error.StreamTooLong => return error.Corrupt,
            else => return err,
        };
        defer a.free(raw);
        const r = try decodeRoot(raw, self.uuid, hash);
        if (r.total_len > self.max_blob_bytes) return error.Corrupt;
        var out = r.outboard;
        var owned: ?[]u8 = null;
        defer if (owned) |v| a.free(v);
        if (r.mode == 1) {
            const h = try slotHash(out);
            owned = self.dir.readFileAlloc(self.io, &blobPath(h), a, .limited(@as(usize, r.outboard_len) + 1)) catch |err| switch (err) {
                error.FileNotFound, error.StreamTooLong => return error.Corrupt,
                else => return err,
            };
            out = owned.?;
            if (out.len != r.outboard_len or !std.mem.eql(u8, &address(out), &h)) return error.Corrupt;
        }
        if (out.len != r.outboard_len or std.mem.readInt(u64, out[0..8], .little) != r.total_len) return error.Corrupt;
        const selected = range orelse Range{ .start = 0, .end = r.total_len };
        const end = @min(selected.end, r.total_len);
        // Authenticate EOF before clamping/rejecting based on untrusted length.
        if (selected.end >= r.total_len or selected.start >= r.total_len)
            try self.verifyGroup(a, d, r, out, hash, groups(r.total_len) - 1, null, 0);
        if (selected.start > end) return error.InvalidRange;
        if (end - selected.start > std.math.maxInt(usize)) return error.BlobTooLarge;
        const result = try a.alloc(u8, @intCast(end - selected.start));
        errdefer a.free(result);
        const first = @min(selected.start / group_size, groups(r.total_len) - 1);
        const last = if (end > selected.start) (end - 1) / group_size else first;
        for (@as(usize, @intCast(first))..@as(usize, @intCast(last + 1))) |i|
            try self.verifyGroup(a, d, r, out, hash, i, result, selected.start);
        return result;
    }
    fn verifyGroup(self: Store, a: A, d: Io.Dir, r: Root, out: []const u8, hash: Hash, index: u64, result: ?[]u8, start: u64) !void {
        var expected = hash[2..34].*;
        var node_start: u64 = 0;
        var n = groups(r.total_len);
        var pos: usize = 8;
        var is_root = true;
        while (n > 1) {
            const pair = out[pos..][0..64].*;
            if (!std.mem.eql(u8, &parent(pair, is_root), &expected)) return error.Corrupt;
            const left = split(n);
            pos += 64;
            if (index < node_start + left) {
                expected = pair[0..32].*;
                n = left;
            } else {
                expected = pair[32..64].*;
                pos += @intCast((left - 1) * 64);
                node_start += left;
                n -= left;
            }
            is_root = false;
        }
        const size: usize = @intCast(@min(group_size, r.total_len - index * group_size));
        const bytes = d.readFileAlloc(self.io, &(try groupName(index)), a, .limited(@max(size, meta.redaction_bytes) + 1)) catch |err| switch (err) {
            error.FileNotFound, error.StreamTooLong => return error.Corrupt,
            else => return err,
        };
        defer a.free(bytes);
        if (bytes.len != size or !std.mem.eql(u8, &subtree(bytes, index * (group_size / 1024), is_root), &expected)) {
            // Same kind-8 stub as whole-file redaction, bound to this blob's
            // trusted address. Its location determines the redacted group.
            if (bytes.len == meta.redaction_bytes) {
                _ = meta.decodeRedaction(bytes, hash) catch return error.Corrupt;
                return error.Redacted;
            }
            return error.Corrupt;
        }
        if (result) |dest| {
            const group_start = index * group_size;
            const lo = @max(start, group_start);
            const hi = @min(start + dest.len, group_start + size);
            if (hi > lo) @memcpy(dest[@intCast(lo - start)..@intCast(hi - start)], bytes[@intCast(lo - group_start)..@intCast(hi - group_start)]);
        }
    }
    /// Caller validates the sealed ciphertext target as in Arena.redact.
    /// A kind-8 stub replaces only the selected group; root stays byte-identical.
    pub fn redactGroup(self: Store, hash: Hash, index: u64, ciphertext: Hash) !void {
        const name = try groupName(index);
        if (std.mem.eql(u8, &hash, &ciphertext)) return error.InvalidRecord;
        const start = index * group_size;
        const original = self.get(self.allocator, hash, .{ .start = start, .end = start + 1 }) catch |err| switch (err) {
            error.Redacted => {
                const d = try self.dir.openDir(self.io, &path(hash), .{});
                defer d.close(self.io);
                const old = try d.readFileAlloc(self.io, &name, self.allocator, .limited(meta.redaction_bytes + 1));
                defer self.allocator.free(old);
                const stub = meta.decodeRedaction(old, hash) catch return error.Corrupt;
                if (!std.mem.eql(u8, &stub.ciphertext, &ciphertext)) return error.Immutable;
                try faultio.syncDir(self.fault, self.io, d, .directory_sync);
                return;
            },
            else => return err,
        };
        self.allocator.free(original);
        const bytes = try meta.encodeRedaction(self.allocator, .{ .address = hash, .ciphertext = ciphertext });
        defer self.allocator.free(bytes);
        const d = try self.dir.openDir(self.io, &path(hash), .{});
        defer d.close(self.io);
        const temp = name ++ ".redact.tmp".*;
        // Redaction, like the existing whole-file API, always syncs.
        const f = try d.createFile(self.io, &temp, .{ .permissions = .fromMode(0o600) });
        defer f.close(self.io);
        defer d.deleteFile(self.io, &temp) catch {};
        try faultio.write(self.fault, self.io, f, .metadata_write, bytes, 0);
        try faultio.sync(self.fault, self.io, f, .file_sync);
        try faultio.rename(self.fault, self.io, d, &temp, &name, false);
        try faultio.syncDir(self.fault, self.io, d, .directory_sync);
    }
    pub fn redact(self: Store, hash: Hash, ciphertext: Hash) !void {
        const d = try self.dir.openDir(self.io, &path(hash), .{});
        defer d.close(self.io);
        const bytes = try d.readFileAlloc(self.io, "root", self.allocator, .limited(65585));
        defer self.allocator.free(bytes);
        const r = try decodeRoot(bytes, self.uuid, hash);
        for (0..@as(usize, @intCast(groups(r.total_len)))) |i| try self.redactGroup(hash, i, ciphertext);
    }
    /// Caller holds the owner lock, as for Arena.removeOrphanTemps.
    pub fn removeOrphans(self: Store) !usize {
        const root = try self.dir.openDir(self.io, ".", .{ .iterate = true });
        defer root.close(self.io);
        var it = root.iterate();
        var count: usize = 0;
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .directory or entry.name.len != 76 or !std.mem.endsWith(u8, entry.name, ".chunked")) continue;
            var h: Hash = undefined;
            _ = std.fmt.hexToBytes(&h, entry.name[0..68]) catch continue;
            if (h[0] != 0x1e or h[1] != 0x20 or !std.mem.eql(u8, &path(h), entry.name)) continue;
            const d = try root.openDir(self.io, entry.name, .{});
            const f = d.openFile(self.io, "root", .{}) catch |err| switch (err) {
                error.FileNotFound => {
                    d.close(self.io);
                    try root.deleteTree(self.io, entry.name);
                    // each removal is made durable before the next one; a failed sync is returned.
                    if (self.sync) try faultio.syncDir(self.fault, self.io, self.dir, .directory_sync);
                    count += 1;
                    continue;
                },
                else => {
                    d.close(self.io);
                    return err;
                },
            };
            f.close(self.io);
            d.close(self.io);
        }
        return count;
    }
};

test "outboardLen: minimal, one group, and per-group growth" {
    try std.testing.expectEqual(@as(u32, 8), try outboardLen(0));
    try std.testing.expectEqual(@as(u32, 8), try outboardLen(1));
    try std.testing.expectEqual(@as(u32, 8), try outboardLen(group_size));
    try std.testing.expectEqual(@as(u32, 72), try outboardLen(group_size + 1));
    try std.testing.expectEqual(@as(u32, 72), try outboardLen(2 * group_size));
    try std.testing.expectEqual(@as(u32, 136), try outboardLen(2 * group_size + 1));
    try std.testing.expectEqual(@as(u32, 8 + 9 * 64), try outboardLen(10 * group_size));
}
