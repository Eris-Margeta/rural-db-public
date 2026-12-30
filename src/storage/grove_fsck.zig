//! Offline format-2/2.1 metadata, receipt and chunk inspection. Never opens a normal engine.
//! Borrowed store directory; existing LOCK only. No repair or older-root fallback.
const std = @import("std");
pub const receipts = @import("receipt_log.zig");
pub const frames = @import("frame.zig");
pub const pages = @import("grove_receipt_index.zig");
pub const chunk = @import("grove_chunk.zig");
pub const arena_meta = @import("grove_arena_meta.zig");
pub const trees = @import("grove_map.zig");
pub const recovery = @import("grove_recovery.zig");
pub const substrate_probe = @import("substrate_probe.zig");
const publication = @import("grove_commit.zig");
const bootstrap = @import("grove_bootstrap.zig");
const A = std.mem.Allocator;
const Io = std.Io;

pub const Category = enum { corruption, io_failure, unacknowledged, unmarked, unsupported, lock_unavailable, warning };
pub const Verdict = enum { clean, incomplete, corrupt, io_error, unacknowledged, unmarked, unsupported, refused };
pub const Coverage = struct {
    format: bool = false,
    heads: bool = false,
    commits: bool = false,
    index: bool = false,
    receipts: bool = false,
    blobs: bool = false,
    chunked_blobs: bool = false,
    format_objects: bool = false,
    sealed_redaction_relations: bool = false,
    supplied_tree_roots: bool = false,
    recovery_proof_anchoring: bool = false,
};
pub const Counts = struct {
    findings: u64 = 0,
    warnings: u64 = 0,
    corruptions: u64 = 0,
    io_failures: u64 = 0,
    nodes: u64 = 0,
    segments: u64 = 0,
    committed_frames: u64 = 0,
    index_pages: u64 = 0,
    index_page_reads: u64 = 0,
    index_rows: u64 = 0,
    unacknowledged: u64 = 0,
    orphan_temps: u64 = 0,
    commit_slots: u64 = 0,
    chunked_blobs: u64 = 0,
    chunk_groups: u64 = 0,
    redacted_groups: u64 = 0,
    format_objects: u64 = 0,
    blobs: u64 = 0,
    sealed: u64 = 0,
    redactions: u64 = 0,
    tree_nodes: u64 = 0,
    recovery_intents: u64 = 0,
    cas_keys: u64 = 0,
    orphan_index_pages: u64 = 0,
};
pub const Scratch = struct {
    frame_bytes: usize = 0,
    traversal_bytes: usize = 0,
    inventory_depth_limit: usize = 64,
    canonical_depth_limit: usize = 64,
    cache_bytes: usize = 0,
    heads_bytes: usize = 0,
    report_capacity: usize = 0,
    resident_history_rows: usize = 0,
};
pub const Finding = struct { path: []const u8, offset: ?u64, category: Category, severity: enum { @"error", warning } = .@"error", invariant: []const u8 };
pub const SlotState = enum { absent, invalid, valid, io_error };
pub const Slot = struct { path: []const u8, state: SlotState = .absent, generation: ?u64 = null, selected: bool = false };
pub const Report = struct {
    schema_version: u32 = 1,
    format_version: ?u16 = null,
    complete: bool = false,
    clean: bool = false,
    verdict: Verdict = .incomplete,
    embedder_namespace: ?[]const u8 = null,
    coverage: Coverage = .{},
    counts: Counts = .{},
    scratch: Scratch = .{},
    first_failure: ?Finding = null,
    findings: std.ArrayList(Finding) = .empty,
    slots: std.ArrayList(Slot) = .empty,
    allocator: A,
    limit: usize,
    // An unknown namespace or an interrupted traversal prevents completeness.
    unverified: bool = false,
    reject_redactions: bool = false,

    pub fn deinit(r: *Report) void {
        if (r.first_failure) |v| r.allocator.free(v.path);
        for (r.findings.items) |v| r.allocator.free(v.path);
        r.findings.deinit(r.allocator);
        for (r.slots.items) |v| r.allocator.free(v.path);
        r.slots.deinit(r.allocator);
        r.* = undefined;
    }
    /// Stable JSON surface excludes allocator and implementation container fields.
    pub fn json(r: *const Report, a: A) ![]u8 {
        return std.json.Stringify.valueAlloc(a, .{
            .schema_version = r.schema_version,
            .format_version = r.format_version,
            .complete = r.complete,
            .clean = r.clean,
            .verdict = r.verdict,
            .embedder_namespace = r.embedder_namespace,
            .coverage = r.coverage,
            .counts = r.counts,
            .scratch = r.scratch,
            .first_failure = r.first_failure,
            .commit_slots = r.slots.items,
            .commit_slots_truncated = r.counts.commit_slots > r.slots.items.len,
            .findings = r.findings.items,
            .findings_truncated = r.counts.findings > r.findings.items.len,
        }, .{});
    }
    fn add(r: *Report, path: []const u8, offset: ?u64, category: Category, invariant: []const u8) !void {
        if (category == .unsupported or category == .io_failure or category == .lock_unavailable or category == .unmarked) r.unverified = true;
        r.counts.findings += 1;
        switch (category) {
            .warning => r.counts.warnings += 1,
            .corruption => r.counts.corruptions += 1,
            .io_failure => r.counts.io_failures += 1,
            .unacknowledged => r.counts.unacknowledged += 1,
            else => {},
        }
        // Severity does not depend on how many findings the caller retains.
        if (category == .io_failure) r.verdict = .io_error else if (r.verdict != .io_error) switch (category) {
            .corruption => r.verdict = .corrupt,
            .lock_unavailable => r.verdict = .refused,
            .unmarked => r.verdict = .unmarked,
            .unsupported => r.verdict = .unsupported,
            .unacknowledged => if (r.verdict == .incomplete) {
                r.verdict = .unacknowledged;
            },
            else => {},
        };
        if (r.first_failure == null and category != .warning) {
            const first_path = try r.allocator.dupe(u8, path);
            r.first_failure = .{ .path = first_path, .offset = offset, .category = category, .invariant = invariant };
        }
        if (r.findings.items.len < r.limit) {
            const owned = try r.allocator.dupe(u8, path);
            errdefer r.allocator.free(owned);
            try r.findings.append(r.allocator, .{ .path = owned, .offset = offset, .category = category, .severity = if (category == .warning) .warning else .@"error", .invariant = invariant });
        }
    }
    fn failure(r: *Report, path: []const u8, offset: ?u64, err: anyerror, invariant: []const u8) !void {
        if (err == error.OutOfMemory) return err;
        const cat: Category = switch (err) {
            error.Corrupt, error.FileNotFound, error.NotFound, error.SymLinkLoop, error.NotDir, error.IsDir, error.IdentityMismatch, error.InvalidNode, error.UnsupportedVersion, error.LengthOverflow, error.StreamTooLong, error.BlobTooLarge => .corruption,
            else => .io_failure,
        };
        try r.add(path, offset, cat, invariant);
    }
};
/// Grove supplies typed tree roots. Arbitrary blobs/CAS digests are never
/// guessed to be trees or application-level supersession edges.
pub const Options = struct {
    report_limit: usize = 128,
    tree_roots: []const chunk.Hash = &.{},
    /// ABI 1.7 RS-09: the caller already holds the store's exclusive LOCK on this
    /// file (upgrade-copy keeps it across check and copy); fsck neither opens,
    /// locks nor closes LOCK then.
    held_lock: ?Io.File = null,
};

/// Strict GROVE §1.3 JSON validator: bounded recursion, no allocation/re-encoding.
/// Receipt helpers deliberately trust their caller's canonical body; fsck must not.
pub fn canonicalBody(bytes: []const u8) bool {
    if (bytes.len < 2 or bytes[0] != '{' or !std.unicode.utf8ValidateSlice(bytes)) return false;
    var p = Canon{ .bytes = bytes };
    p.value(0) catch return false;
    return p.pos == bytes.len;
}
const Canon = struct {
    bytes: []const u8,
    pos: usize = 0,
    fn eat(p: *Canon, c: u8) bool {
        if (p.pos < p.bytes.len and p.bytes[p.pos] == c) {
            p.pos += 1;
            return true;
        }
        return false;
    }
    fn string(p: *Canon, key: bool) error{Corrupt}![]const u8 {
        if (!p.eat('"')) return error.Corrupt;
        const start = p.pos;
        while (p.pos < p.bytes.len) {
            const c = p.bytes[p.pos];
            p.pos += 1;
            if (c == '"') {
                const out = p.bytes[start .. p.pos - 1];
                if (key and (out.len == 0 or !std.ascii.isLower(out[0]))) return error.Corrupt;
                return out;
            }
            if (key) {
                if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '_') return error.Corrupt;
            } else if (c < 0x20) return error.Corrupt else if (c == '\\') {
                if (p.pos == p.bytes.len) return error.Corrupt;
                const e = p.bytes[p.pos];
                p.pos += 1;
                switch (e) {
                    '"', '\\', 'b', 't', 'n', 'f', 'r' => {},
                    'u' => {
                        if (p.bytes.len - p.pos < 4) return error.Corrupt;
                        const h = p.bytes[p.pos..][0..4];
                        if (h[0] != '0' or h[1] != '0' or (h[2] != '0' and h[2] != '1')) return error.Corrupt;
                        for (h[2..]) |x| if (!std.ascii.isDigit(x) and !(x >= 'a' and x <= 'f')) return error.Corrupt;
                        const n = std.fmt.parseInt(u8, h, 16) catch return error.Corrupt;
                        if (n == 8 or n == 9 or n == 10 or n == 12 or n == 13) return error.Corrupt;
                        p.pos += 4;
                    },
                    else => return error.Corrupt,
                }
            }
        }
        return error.Corrupt;
    }
    fn value(p: *Canon, depth: usize) error{Corrupt}!void {
        if (p.pos == p.bytes.len) return error.Corrupt;
        const c = p.bytes[p.pos];
        if (c == '{' or c == '[') {
            if (depth == 64) return error.Corrupt;
            p.pos += 1;
            const close: u8 = if (c == '{') '}' else ']';
            if (p.eat(close)) return;
            var previous: ?[]const u8 = null;
            while (true) {
                if (c == '{') {
                    const key = try p.string(true);
                    if (previous) |old| if (std.mem.order(u8, old, key) != .lt) return error.Corrupt;
                    previous = key;
                    if (!p.eat(':')) return error.Corrupt;
                }
                try p.value(depth + 1);
                if (p.eat(close)) return;
                if (!p.eat(',')) return error.Corrupt;
            }
        } else if (c == '"') {
            _ = try p.string(false);
        } else if (c == 't' or c == 'f' or c == 'n') {
            const word: []const u8 = switch (c) {
                't' => "true",
                'f' => "false",
                else => "null",
            };
            if (!std.mem.startsWith(u8, p.bytes[p.pos..], word)) return error.Corrupt;
            p.pos += word.len;
        } else {
            const start = p.pos;
            const negative = p.eat('-');
            const digits = p.pos;
            while (p.pos < p.bytes.len and std.ascii.isDigit(p.bytes[p.pos])) p.pos += 1;
            const n = p.bytes[digits..p.pos];
            if (n.len == 0 or (n.len > 1 and n[0] == '0') or (negative and n.len == 1 and n[0] == '0')) return error.Corrupt;
            const number = std.fmt.parseInt(i64, p.bytes[start..p.pos], 10) catch return error.Corrupt;
            if (number < -9007199254740991 or number > 9007199254740991) return error.Corrupt;
        }
    }
};

// Bao's group compression is private in grove_chunk. This read-only verifier
// uses the same frozen BLAKE3 CV rules, but seeks 64-byte proof pairs instead
// of allocating an external outboard proportional to the object size.
const Bao = struct {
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
    fn expected(io: Io, external: ?Io.File, root: chunk.Root, hash: chunk.Hash, index: u64) ![32]u8 {
        var digest = hash[2..].*;
        var n = if (root.total_len == 0) 1 else (root.total_len - 1) / chunk.group_size + 1;
        var start: u64 = 0;
        var pos: u64 = 8;
        var is_root = true;
        while (n > 1) {
            var pair: [64]u8 = undefined;
            if (external) |file| {
                if (try file.readPositionalAll(io, &pair, pos) != pair.len) return error.Corrupt;
            } else @memcpy(&pair, root.outboard[@intCast(pos)..][0..64]);
            if (!std.mem.eql(u8, &digest, &parent(pair, is_root))) return error.Corrupt;
            const left = @as(u64, 1) << @intCast(63 - @clz(n - 1));
            pos += 64;
            if (index < start + left) {
                digest = pair[0..32].*;
                n = left;
            } else {
                digest = pair[32..64].*;
                pos += (left - 1) * 64;
                start += left;
                n -= left;
            }
            is_root = false;
        }
        return digest;
    }
};

pub fn Codec(comptime f: type) type {
    return struct {
        const ix = pages.Codec(f);
        pub const meta = publication.Codec(f);
        pub const index = ix;
        const FrameBuffer = [frames.header_size + f.max_receipt]u8;
        const Walk = struct {
            reader: ix.Reader,
            identity: f.Format,
            root: f.IndexRoot,
            stack: [16]ix.Page = undefined,
            cursor: [16]usize = .{0} ** 16,
            depth: usize = 0,
            started: bool = false,
            rows: u64 = 0,
            report: *Report,
            last_digest: ix.Digest = .{0} ** 32,
            fn push(w: *Walk, digest: ix.Digest, level: u8, first: u64, last: u64) !void {
                if (w.depth == 16) return error.Corrupt;
                w.last_digest = digest;
                var buffer: [f.index_page_bytes]u8 = undefined;
                w.report.counts.index_page_reads += 1;
                const n = try w.reader.read(w.reader.context, digest, &buffer);
                if (n > buffer.len) return error.Corrupt;
                const page = try ix.decode(buffer[0..n], digest, w.identity);
                if (page.level != level or page.first() != first or page.last() != last) return error.Corrupt;
                w.report.counts.index_pages += 1;
                w.stack[w.depth] = page;
                w.cursor[w.depth] = 0;
                w.depth += 1;
            }
            fn next(w: *Walk) !?ix.Location {
                if (!w.started) {
                    w.started = true;
                    if (w.root.height == 0) return null;
                    try w.push(w.root.digest, w.root.height, 1, w.root.boundary.seq);
                }
                while (w.depth > 0) {
                    const d = w.depth - 1;
                    const page = &w.stack[d];
                    const pos = w.cursor[d];
                    if (pos == page.count) {
                        w.depth -= 1;
                        continue;
                    }
                    w.cursor[d] += 1;
                    if (page.level == 1) {
                        const row = page.leaves()[pos];
                        if (row.seq != w.rows + 1) return error.Corrupt;
                        w.rows = row.seq;
                        if (row.seq == w.root.boundary.seq and !f.sameBoundary(try row.boundary(), w.root.boundary)) return error.Corrupt;
                        w.report.counts.index_rows += 1;
                        return row;
                    }
                    const child = page.children()[pos];
                    if ((pos == 0 and child.first_seq != page.first()) or (pos > 0 and child.first_seq != page.children()[pos - 1].last_seq + 1)) return error.Corrupt;
                    try w.push(child.digest, page.level - 1, child.first_seq, child.last_seq);
                }
                if (w.rows != w.root.boundary.seq) return error.Corrupt;
                return null;
            }
        };
        fn openDir(io: Io, dir: Io.Dir, name: []const u8) !Io.Dir {
            return dir.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
        }
        fn regular(io: Io, dir: Io.Dir, name: []const u8) !Io.File {
            const stat = try dir.statFile(io, name, .{ .follow_symlinks = false });
            if (stat.kind != .file) return error.Corrupt;
            const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
            errdefer file.close(io);
            if ((try file.stat(io)).kind != .file) return error.Corrupt;
            return file;
        }
        fn readFrame(io: Io, file: Io.File, offset: u64, end: u64, buffer: *FrameBuffer) ![]const u8 {
            if (end - offset < 16) return error.Corrupt;
            if (try file.readPositionalAll(io, buffer[0..16], offset) != 16) return error.Corrupt;
            if (isMetadata(buffer[0..16])) {
                const payload = std.mem.readInt(u32, buffer[12..16], .little);
                const len = 48 + @as(usize, payload);
                if (payload > 199 or len > end - offset) return error.Corrupt;
                if (try file.readPositionalAll(io, buffer[16..len], offset + 16) != len - 16) return error.Corrupt;
                return buffer[0..len];
            }
            if (end - offset < frames.header_size) return error.Corrupt;
            if (try file.readPositionalAll(io, buffer[0..64], offset) != 64) return error.Corrupt;
            const h = frames.inspectHeader(buffer[0..64], f.max_receipt) catch return error.Corrupt;
            const len = 64 + h.payload_length;
            if (len > end - offset) return error.Corrupt;
            if (try file.readPositionalAll(io, buffer[64..len], offset + 64) != len - 64) return error.Corrupt;
            return buffer[0..len];
        }
        fn isMetadata(bytes: []const u8) bool {
            return bytes.len >= 8 and std.mem.eql(u8, bytes[0..8], "RGRV0002");
        }
        fn metadata(a: A, bytes: []const u8, identity: f.Format, boundary: f.Boundary, generation: u64) !void {
            const value = try f.decodeCommitSlot(a, bytes);
            defer value.deinit(a);
            try f.requireIdentity(value.store_id, value.node, identity);
            if (!f.sameBoundary(value.head, boundary) or value.generation > generation) return error.Corrupt;
        }
        // A selected head may carry its publication and checkpoint trailers.
        // Only a trailer matching the selected generation closes this boundary.
        fn physicalEnd(a: A, io: Io, file: Io.File, size: u64, commit: f.Commit) !u64 {
            var end = commit.head.end;
            if (size < end) return end;
            var buffer: FrameBuffer = undefined;
            for (0..2) |_| {
                if (end == size) break;
                const bytes = readFrame(io, file, end, size, &buffer) catch break;
                if (!isMetadata(bytes)) break;
                const value = f.decodeCommitSlot(a, bytes) catch |err| {
                    if (err == error.OutOfMemory) return err;
                    break;
                };
                defer value.deinit(a);
                try f.requireIdentity(value.store_id, value.node, .{ .store_id = commit.store_id, .node = commit.node });
                if (!f.sameBoundary(value.head, commit.head) or value.generation > commit.generation) break;
                if (value.generation == commit.generation and !std.meta.eql(value.index, commit.index)) return error.Corrupt;
                end += bytes.len;
                if (value.generation == commit.generation) return end;
            }
            return commit.head.end;
        }
        fn inspectSlots(a: A, io: Io, dir: Io.Dir, prefix: []const u8, identity: f.Format, r: *Report) !void {
            var invalid = false;
            // An empty or all-zero slot is an interrupted slot write (create/truncate before the
            // write, or a zero-extended size after a power cut). The kernel skips it when the other
            // slot is valid; report it as unacknowledged then, as corruption otherwise (RS-01).
            var torn = false;
            var valid = false;
            for (meta.slots) |name| {
                var buf: [160]u8 = undefined;
                const path = try std.fmt.bufPrint(&buf, "{s}/{s}", .{ prefix, name });
                var slot = Slot{ .path = path };
                if (dir.statFile(io, name, .{ .follow_symlinks = false })) |stat| {
                    slot.state = .invalid;
                    if (stat.kind == .file and stat.nlink == 1 and stat.size <= 247) {
                        const bytes = meta.read(a, io, dir, name) catch |err| {
                            try r.failure(path, null, err, "COMMIT slot read");
                            slot.state = .io_error;
                            try retainSlot(r, slot);
                            continue;
                        };
                        defer a.free(bytes);
                        if (std.mem.allEqual(u8, bytes, 0)) {
                            torn = true;
                            try retainSlot(r, slot);
                            continue;
                        }
                        if (f.decodeCommitSlot(a, bytes)) |value| {
                            defer value.deinit(a);
                            slot.generation = value.generation;
                            if (f.requireIdentity(value.store_id, value.node, identity)) |_| {
                                slot.state = .valid;
                            } else |_| {}
                        } else |err| if (err == error.OutOfMemory) return err;
                    }
                    invalid = invalid or slot.state == .invalid;
                    valid = valid or slot.state == .valid;
                } else |err| {
                    if (err != error.FileNotFound) {
                        slot.state = .io_error;
                        try r.failure(path, null, err, "COMMIT slot stat");
                    }
                }
                try retainSlot(r, slot);
            }
            // One pair-level finding, while individual states remain visible.
            if (invalid or (torn and !valid)) try r.add(prefix, null, .corruption, "invalid COMMIT slot(s)");
            if (torn and valid and !invalid) try r.add(prefix, null, .unacknowledged, "interrupted COMMIT slot write (empty or zero-filled)");
        }
        fn retainSlot(r: *Report, slot: Slot) !void {
            r.counts.commit_slots += 1;
            if (r.slots.items.len >= 2 * r.limit) return;
            const path = try r.allocator.dupe(u8, slot.path);
            errdefer r.allocator.free(path);
            var owned = slot;
            owned.path = path;
            try r.slots.append(r.allocator, owned);
        }
        fn readRegular(a: A, io: Io, dir: Io.Dir, name: []const u8, limit: u64) ![]u8 {
            const file = try regular(io, dir, name);
            defer file.close(io);
            const size = (try file.stat(io)).size;
            if (size > limit or size > std.math.maxInt(usize)) return error.Corrupt;
            const bytes = try a.alloc(u8, @intCast(size));
            errdefer a.free(bytes);
            if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.Corrupt;
            return bytes;
        }
        fn blobPath(hash: chunk.Hash) [71]u8 {
            const hex = std.fmt.bytesToHex(hash, .lower);
            return hex[4..6].* ++ "/".* ++ hex;
        }
        fn hashFile(io: Io, file: Io.File, code: u8) ![32]u8 {
            if (code != f.blake3_code and code != f.sha256_code) return error.UnsupportedVersion;
            var blake = std.crypto.hash.Blake3.init(.{});
            var sha = std.crypto.hash.sha2.Sha256.init(.{});
            var buf: [65536]u8 = undefined;
            const size = (try file.stat(io)).size;
            var offset: u64 = 0;
            while (offset < size) {
                const n: usize = @intCast(@min(buf.len, size - offset));
                if (try file.readPositionalAll(io, buf[0..n], offset) != n) return error.Corrupt;
                if (code == f.blake3_code) blake.update(buf[0..n]) else sha.update(buf[0..n]);
                offset += n;
            }
            var digest: [32]u8 = undefined;
            if (code == f.blake3_code) blake.final(&digest) else sha.final(&digest);
            return digest;
        }
        fn inspectChunk(a: A, io: Io, arena: Io.Dir, name: []const u8, path: []const u8, hash: chunk.Hash, uuid: [16]u8, r: *Report) anyerror!void {
            const dir = openDir(io, arena, name) catch |err| return r.failure(path, null, err, "chunk directory");
            defer dir.close(io);
            var buf: [512]u8 = undefined;
            const root_path = try std.fmt.bufPrint(&buf, "{s}/root", .{path});
            const raw = readRegular(a, io, dir, "root", 65584) catch |err| return r.failure(root_path, null, err, "chunk root missing/invalid");
            defer a.free(raw);
            const root = chunk.decodeRoot(raw, uuid, hash) catch |err| return r.failure(root_path, null, err, "chunk root envelope/identity/address");
            const n = if (root.total_len == 0) 1 else (root.total_len - 1) / chunk.group_size + 1;
            // Check the directory grammar before the reader. No extra file,
            // symlink, staging temp or special inode is silently ignored.
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                var valid = std.mem.eql(u8, entry.name, "root");
                if (entry.name.len == 8) {
                    const ordinal = std.fmt.parseInt(u64, entry.name, 10) catch n;
                    valid = ordinal < n and std.mem.eql(u8, &(try chunk.groupName(ordinal)), entry.name);
                }
                if (!valid or entry.kind != .file) {
                    const extra = try std.fmt.bufPrint(&buf, "{s}/{s}", .{ path, entry.name });
                    return r.add(extra, null, .corruption, "chunk extra/unknown file or type");
                }
            }
            // External outboards are streamed for the address check, then
            // sought one CV pair at a time. No history-sized proof allocation.
            var external: ?Io.File = null;
            defer if (external) |file| file.close(io);
            if (root.mode == 1) {
                const out_hash: chunk.Hash = root.outboard[0..34].*;
                const out_path = blobPath(out_hash);
                const shard = openDir(io, arena, out_path[0..2]) catch |err| return r.failure(root_path, null, err, "chunk external outboard");
                defer shard.close(io);
                const file = regular(io, shard, out_path[3..]) catch |err| return r.failure(root_path, null, err, "chunk external outboard");
                external = file;
                if ((try file.stat(io)).size != root.outboard_len or !std.mem.eql(u8, &(try hashFile(io, file, out_hash[0])), out_hash[2..]))
                    return r.add(root_path, null, .corruption, "chunk external outboard length/hash");
                var length: [8]u8 = undefined;
                if (try file.readPositionalAll(io, &length, 0) != 8 or std.mem.readInt(u64, &length, .little) != root.total_len)
                    return r.add(root_path, null, .corruption, "chunk external outboard length/hash");
            }
            var whole = std.crypto.hash.Blake3.init(.{});
            var redacted = false;
            for (0..@as(usize, @intCast(n))) |i| {
                const group = try chunk.groupName(i);
                const group_path = try std.fmt.bufPrint(&buf, "{s}/{s}", .{ path, group });
                const start: u64 = @as(u64, @intCast(i)) * chunk.group_size;
                const size: usize = @intCast(@min(chunk.group_size, root.total_len - start));
                const bytes = readRegular(a, io, dir, &group, @max(size, arena_meta.redaction_bytes)) catch |err|
                    return r.failure(group_path, null, err, "chunk group length/hash or Bao outboard");
                defer a.free(bytes);
                const expected = Bao.expected(io, external, root, hash, i) catch |err|
                    return r.failure(group_path, null, err, "chunk group length/hash or Bao outboard");
                if (bytes.len != size or !std.mem.eql(u8, &Bao.subtree(bytes, start / 1024, n == 1), &expected)) {
                    const stub = arena_meta.decodeRedaction(bytes, hash) catch |err|
                        return r.failure(group_path, null, err, "chunk group length/hash or Bao outboard");
                    if (r.reject_redactions) return r.add(group_path, null, .corruption, "ciphertext is redacted");
                    ciphertext(a, io, arena, hash, stub.ciphertext, uuid) catch |err|
                        return r.failure(group_path, null, err, "redaction ciphertext missing/unsealed/unreadable");
                    redacted = true;
                    r.counts.redacted_groups += 1;
                    continue;
                }
                whole.update(bytes);
                r.counts.chunk_groups += 1;
            }
            if (!redacted) {
                var digest: [32]u8 = undefined;
                whole.final(&digest);
                if (!std.mem.eql(u8, &digest, hash[2..])) return r.add(path, null, .corruption, "chunk whole-blob address");
            }
            if (redacted) {
                const ordinary_path = blobPath(hash);
                if (arena.statFile(io, &ordinary_path, .{ .follow_symlinks = false })) |_| {
                    const shard = try openDir(io, arena, ordinary_path[0..2]);
                    defer shard.close(io);
                    if (try ordinary(io, shard, ordinary_path[3..], hash) == null)
                        return r.add(path, null, .corruption, "redaction supersession exposes plaintext");
                } else |err| if (err != error.FileNotFound) return err;
            }
            r.counts.chunked_blobs += 1;
        }
        fn parseHash(name: []const u8) !chunk.Hash {
            if (name.len != 68) return error.Corrupt;
            var hash: chunk.Hash = undefined;
            _ = std.fmt.hexToBytes(&hash, name) catch return error.Corrupt;
            if (hash[1] != 32 or !std.mem.eql(u8, &std.fmt.bytesToHex(hash, .lower), name)) return error.Corrupt;
            if (hash[0] != f.blake3_code and hash[0] != f.sha256_code) return error.UnsupportedVersion;
            return hash;
        }
        // A content-address match wins over an envelope-looking prefix, exactly
        // as in Arena. Only non-content bytes may be interpreted as a stub.
        fn ordinary(io: Io, dir: Io.Dir, name: []const u8, hash: chunk.Hash) !?chunk.Hash {
            const file = try regular(io, dir, name);
            defer file.close(io);
            if (std.mem.eql(u8, &(try hashFile(io, file, hash[0])), hash[2..])) return null;
            var stub: [arena_meta.redaction_bytes]u8 = undefined;
            if ((try file.stat(io)).size != stub.len or try file.readPositionalAll(io, &stub, 0) != stub.len) return error.Corrupt;
            return (try arena_meta.decodeRedaction(&stub, hash)).ciphertext;
        }
        fn objectExists(io: Io, arena: Io.Dir, hash: chunk.Hash) !void {
            const path = blobPath(hash);
            if (arena.statFile(io, &path, .{ .follow_symlinks = false })) |st| {
                if (st.kind != .file) return error.Corrupt;
            } else |err| {
                if (err != error.FileNotFound) return err;
                const dir = try openDir(io, arena, &chunk.path(hash));
                defer dir.close(io);
                const file = try regular(io, dir, "root");
                file.close(io);
            }
        }
        fn ciphertext(a: A, io: Io, arena: Io.Dir, source: chunk.Hash, target: chunk.Hash, uuid: [16]u8) anyerror!void {
            if (std.mem.eql(u8, &source, &target)) return error.Corrupt;
            const path = blobPath(target);
            const shard = try openDir(io, arena, path[0..2]);
            defer shard.close(io);
            const sidecar = path[3..].* ++ ".sealed".*;
            const raw = try readRegular(a, io, shard, &sidecar, arena_meta.max_sealed_bytes);
            defer a.free(raw);
            const sealed = try arena_meta.decodeSealed(a, raw, target);
            defer sealed.deinit(a);
            // Do not recurse through redactions: the immediate ciphertext must
            // remain readable. Cycles and redacted targets therefore refuse.
            if (shard.statFile(io, path[3..], .{ .follow_symlinks = false })) |_| {
                if (try ordinary(io, shard, path[3..], target) != null) return error.Corrupt;
            } else |err| {
                if (err != error.FileNotFound) return err;
                var probe = Report{ .allocator = a, .limit = 0, .reject_redactions = true };
                defer probe.deinit();
                try inspectChunk(a, io, arena, &chunk.path(target), "ciphertext", target, uuid, &probe);
                if (probe.counts.findings != 0 or probe.counts.redacted_groups != 0) return error.Corrupt;
            }
        }
        fn isOutboard(a: A, io: Io, arena: Io.Dir, hash: chunk.Hash, uuid: [16]u8) !bool {
            var it = arena.iterate();
            while (try it.next(io)) |entry| {
                if (entry.kind != .directory or entry.name.len != 76 or !std.mem.endsWith(u8, entry.name, ".chunked")) continue;
                const owner = parseHash(entry.name[0..68]) catch continue;
                const dir = openDir(io, arena, entry.name) catch continue;
                defer dir.close(io);
                const raw = readRegular(a, io, dir, "root", 65584) catch |err| {
                    if (err == error.OutOfMemory) return err;
                    continue;
                };
                defer a.free(raw);
                const root = chunk.decodeRoot(raw, uuid, owner) catch continue;
                if (root.mode == 1 and std.mem.eql(u8, root.outboard[0..34], &hash)) return true;
            }
            return false;
        }
        fn arenaFile(a: A, io: Io, store: Io.Dir, dir: Io.Dir, prefix: []const u8, name: []const u8, path: []const u8, marker: f.Format, r: *Report) !void {
            const sealed = std.mem.endsWith(u8, name, ".sealed");
            const base = if (sealed) name[0 .. name.len - 7] else name;
            const hash = parseHash(base) catch |err| {
                if (err == error.UnsupportedVersion) return r.add(path, null, .unsupported, "blob hash algorithm unsupported");
                return r.add(path, null, .corruption, "blob address/name");
            };
            if (!std.mem.eql(u8, prefix[6..], base[4..6])) return r.add(path, null, .corruption, "blob shard/address mismatch");
            const arena = try openDir(io, store, "arena");
            defer arena.close(io);
            if (sealed) {
                const raw = readRegular(a, io, dir, name, arena_meta.max_sealed_bytes) catch |err| return r.failure(path, null, err, "sealed envelope/address/key");
                defer a.free(raw);
                const value = arena_meta.decodeSealed(a, raw, hash) catch |err| return r.failure(path, null, err, "sealed envelope/address/key");
                defer value.deinit(a);
                objectExists(io, arena, hash) catch |err| return r.failure(path, null, err, "sealed object missing/type");
                r.counts.sealed += 1;
            } else {
                // Pins already have a precise FORMAT finding; do not duplicate it.
                if (isPinned(marker, hash) or try isOutboard(a, io, arena, hash, marker.store_id)) return;
                const target = ordinary(io, dir, name, hash) catch |err| return r.failure(path, null, err, "blob content hash/redaction envelope");
                if (target) |dest| {
                    ciphertext(a, io, arena, hash, dest, marker.store_id) catch |err| return r.failure(path, null, err, "redaction ciphertext missing/unsealed/unreadable");
                    r.counts.redactions += 1;
                    // An ordinary stub supersedes the plaintext, including a
                    // second chunked representation. A readable duplicate is
                    // evidence of resurrection, never a reason to ignore it.
                    if (arena.statFile(io, &chunk.path(hash), .{ .follow_symlinks = false })) |_| {
                        const d = try openDir(io, arena, &chunk.path(hash));
                        defer d.close(io);
                        var it = d.iterate();
                        while (try it.next(io)) |entry| {
                            if (entry.name.len != 8) continue;
                            const bytes = readRegular(a, io, d, entry.name, arena_meta.redaction_bytes) catch |err| {
                                if (err == error.OutOfMemory) return err;
                                return r.add(path, null, .corruption, "redaction supersession exposes plaintext");
                            };
                            defer a.free(bytes);
                            const stub = arena_meta.decodeRedaction(bytes, hash) catch return r.add(path, null, .corruption, "redaction supersession exposes plaintext");
                            if (!std.mem.eql(u8, &stub.ciphertext, &dest)) return r.add(path, null, .corruption, "redaction supersession target mismatch");
                        }
                    } else |err| if (err != error.FileNotFound) return err;
                }
                r.counts.blobs += 1;
            }
        }
        fn smallObject(a: A, io: Io, store: Io.Dir, hash: chunk.Hash, uuid: [16]u8, limit: usize) ![]u8 {
            const arena = try openDir(io, store, "arena");
            defer arena.close(io);
            const path = blobPath(hash);
            if (arena.statFile(io, &path, .{ .follow_symlinks = false })) |_| {
                const shard = try openDir(io, arena, path[0..2]);
                defer shard.close(io);
                return readRegular(a, io, shard, path[3..], limit);
            } else |err| if (err != error.FileNotFound) return err;
            const dir = try openDir(io, arena, &chunk.path(hash));
            defer dir.close(io);
            const raw = try readRegular(a, io, dir, "root", 65584);
            defer a.free(raw);
            const root = try chunk.decodeRoot(raw, uuid, hash);
            if (root.total_len > limit or root.total_len > chunk.group_size) return error.Corrupt;
            const bytes = try readRegular(a, io, dir, "00000000", limit);
            errdefer a.free(bytes);
            if (bytes.len != root.total_len or !std.mem.eql(u8, &(try contentHash(bytes, hash[0])), hash[2..])) return error.Corrupt;
            return bytes;
        }
        fn contentHash(bytes: []const u8, code: u8) ![32]u8 {
            var digest: [32]u8 = undefined;
            if (code == f.blake3_code) std.crypto.hash.Blake3.hash(bytes, &digest, .{}) else if (code == f.sha256_code) std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{}) else return error.UnsupportedVersion;
            return digest;
        }
        fn pinEnvelope(a: A, raw: []const u8, rosetta: bool) !void {
            if (rosetta) {
                const text = try f.decodeRosetta(a, raw);
                a.free(text);
            } else _ = try f.decodeDecoderEnvelope(raw);
        }
        fn tree(a: A, io: Io, store: Io.Dir, hash: chunk.Hash, uuid: [16]u8, depth: usize, expected_level: ?u8, leaves: u64, lower: []const u8, upper: []const u8, rightmost: bool, r: *Report) anyerror!void {
            if (depth == 64) return error.Corrupt;
            const raw = try smallObject(a, io, store, hash, uuid, trees.max_node_bytes);
            defer a.free(raw);
            const node_value = try trees.Node.decode(a, hash, raw);
            defer node_value.deinit(a);
            if (expected_level) |level| {
                if (node_value.level != level or node_value.leaves != leaves or node_value.entries.len == 0 or
                    !std.mem.eql(u8, node_value.last(), upper) or !std.mem.lessThan(u8, lower, node_value.entries[0].path) or
                    (!rightmost and node_value.entries.len != trees.max_entries and !trees.boundary(level, node_value.last()))) return error.Corrupt;
            } else if (node_value.level > 0 and node_value.entries.len < 2) return error.Corrupt;
            r.counts.tree_nodes += 1;
            if (node_value.level != 0) for (node_value.entries, 0..) |entry, i| {
                try tree(a, io, store, entry.value.child, uuid, depth + 1, node_value.level - 1, entry.leaves, if (i == 0) lower else node_value.entries[i - 1].path, entry.path, rightmost and i + 1 == node_value.entries.len, r);
            };
        }
        fn boundaryPresent(a: A, io: Io, store: Io.Dir, marker: f.Format, node_name: []const u8, boundary: f.Boundary) !void {
            const log = try openDir(io, store, "log");
            defer log.close(io);
            const dir = try openDir(io, log, node_name);
            defer dir.close(io);
            const commit = try meta.load(a, io, dir, .{ .store_id = marker.store_id, .node = node_name });
            defer commit.deinit(a);
            if (boundary.seq > commit.head.seq or boundary.segment > commit.head.segment or
                (boundary.segment == commit.head.segment and boundary.end > commit.head.end)) return error.Corrupt;
            if (boundary.seq == 0) return;
            var namebuf: [14]u8 = undefined;
            const file = try regular(io, dir, try std.fmt.bufPrint(&namebuf, "seg-{d:0>6}.log", .{boundary.segment}));
            defer file.close(io);
            const end = if (boundary.segment == commit.head.segment) commit.head.end else (try file.stat(io)).size;
            var pos: u64 = 0;
            var buffer: FrameBuffer = undefined;
            while (pos < end) {
                const bytes = try readFrame(io, file, pos, end, &buffer);
                if (isMetadata(bytes)) {
                    const value = try f.decodeCommitSlot(a, bytes);
                    defer value.deinit(a);
                    try f.requireIdentity(value.store_id, value.node, .{ .store_id = marker.store_id, .node = node_name });
                    pos += bytes.len;
                    continue;
                }
                const frame = try frames.decode(bytes, f.max_receipt);
                const rec = (try receipts.decode(frame.frame.payload)).receipt;
                if (rec.seq == boundary.seq) {
                    if (boundary.end != pos + bytes.len or !std.mem.eql(u8, &boundary.hash, &rec.hash)) return error.Corrupt;
                    return;
                }
                pos += bytes.len;
            }
            return error.Corrupt;
        }
        fn anchor(a: A, io: Io, store: Io.Dir, marker: f.Format, intent: f.RepairIntent) !void {
            try f.requireIdentity(intent.store_id, intent.local_node, marker);
            if (!intent.settled) return error.RecoveryRequired;
            try boundaryPresent(a, io, store, marker, intent.event.node, intent.event.last_good);
            const log = try openDir(io, store, "log");
            defer log.close(io);
            const dir = try openDir(io, log, marker.node);
            defer dir.close(io);
            const commit = try meta.load(a, io, dir, marker);
            defer commit.deinit(a);
            if (intent.audit_seq > commit.head.seq) return error.Corrupt;
            var buffer: FrameBuffer = undefined;
            var previous: f.Boundary = .{};
            var previous_at: [20]u8 = "1970-01-01T00:00:00Z".*;
            for (1..@as(usize, commit.head.segment) + 1) |seg| {
                var namebuf: [14]u8 = undefined;
                const name = try std.fmt.bufPrint(&namebuf, "seg-{d:0>6}.log", .{seg});
                const file = try regular(io, dir, name);
                defer file.close(io);
                const end = if (seg == commit.head.segment) commit.head.end else (try file.stat(io)).size;
                var pos: u64 = 0;
                while (pos < end) {
                    const bytes = try readFrame(io, file, pos, end, &buffer);
                    if (isMetadata(bytes)) {
                        try metadata(a, bytes, marker, previous, commit.generation);
                        pos += bytes.len;
                        continue;
                    }
                    const frame = try frames.decode(bytes, f.max_receipt);
                    const rec = (try receipts.decode(frame.frame.payload)).receipt;
                    if (rec.seq == intent.audit_seq) {
                        const text = try receipts.v1.receiptText(a, marker.node, rec);
                        defer a.free(text);
                        if (!f.sameBoundary(previous, intent.predecessor) or !std.mem.eql(u8, &previous_at, &intent.at) or !std.mem.eql(u8, &rec.prev, &intent.predecessor.hash) or !std.mem.eql(u8, text, intent.receipt)) return error.Corrupt;
                        return;
                    }
                    previous = .{ .seq = rec.seq, .hash = rec.hash, .segment = @intCast(seg), .end = pos + bytes.len };
                    if (rec.at.len != 20) return error.Corrupt;
                    previous_at = rec.at[0..20].*;
                    pos += bytes.len;
                }
            }
            return error.Corrupt;
        }
        const ProofReader = struct {
            io: Io,
            dir: Io.Dir,
            fn read(ctx: *anyopaque, digest: ix.Digest, out: []u8) !usize {
                const self: *ProofReader = @ptrCast(@alignCast(ctx));
                const name = std.fmt.bytesToHex(digest, .lower) ++ ".page";
                const file = try regular(self.io, self.dir, name);
                defer file.close(self.io);
                const size = (try file.stat(self.io)).size;
                if (size > out.len) return error.Corrupt;
                if (try file.readPositionalAll(self.io, out[0..@intCast(size)], 0) != size) return error.Corrupt;
                return @intCast(size);
            }
            fn reader(self: *ProofReader) ix.Reader {
                return .{ .context = self, .read = read };
            }
        };
        fn proofRoot(a: A, io: Io, dir: Io.Dir, marker: f.Format) !f.IndexRoot {
            const raw = try readRegular(a, io, dir, "ROOT", f.index_page_bytes);
            defer a.free(raw);
            const value = try f.decodeIndexRoot(a, raw);
            defer value.deinit(a);
            try f.requireIdentity(value.store_id, value.node, marker);
            return value.root;
        }
        fn pendingProofRoot(a: A, io: Io, recovery_dir: Io.Dir) !bool {
            const raw = readRegular(a, io, recovery_dir, "plan.intent", 4 * 1024 * 1024) catch |err| switch (err) {
                error.FileNotFound, error.Corrupt => return false,
                else => return err,
            };
            defer a.free(raw);
            const plan = f.decodeRepairPlan(a, raw) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return false,
            };
            defer plan.deinit(a);
            return !plan.entries[0].intent.settled;
        }
        fn isLowerHex(bytes: []const u8) bool {
            for (bytes) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return false;
            return true;
        }
        fn proofSequence(name: []const u8, suffix: []const u8) !u64 {
            if (name.len != 16 + suffix.len or !std.mem.endsWith(u8, name, suffix)) return error.Corrupt;
            const seq = std.fmt.parseInt(u64, name[0..16], 16) catch return error.Corrupt;
            var buf: [16]u8 = undefined;
            if (seq == 0 or seq > f.max_json_integer or !std.mem.eql(u8, name[0..16], try std.fmt.bufPrint(&buf, "{x:0>16}", .{seq}))) return error.Corrupt;
            return seq;
        }
        fn proofPlan(a: A, io: Io, dir: Io.Dir, seq: u64) !f.RepairPlan {
            var buf: [32]u8 = undefined;
            const raw = try readRegular(a, io, dir, try std.fmt.bufPrint(&buf, "{x:0>16}.plan", .{seq}), 4 * 1024 * 1024);
            defer a.free(raw);
            return f.decodeRepairPlan(a, raw);
        }
        fn proofValue(a: A, io: Io, dir: Io.Dir, seq: u64) !f.RecoveryProof {
            var buf: [32]u8 = undefined;
            const raw = try readRegular(a, io, dir, try std.fmt.bufPrint(&buf, "{x:0>16}.proof", .{seq}), 4 * 1024 * 1024);
            defer a.free(raw);
            return f.decodeRecoveryProof(a, raw);
        }
        fn requireProofs(a: A, io: Io, store: Io.Dir, marker: f.Format, plan: f.RepairPlan) !void {
            const recovery_dir = try openDir(io, store, "recovery");
            defer recovery_dir.close(io);
            const dir = try openDir(io, recovery_dir, "proof");
            defer dir.close(io);
            var reader = ProofReader{ .io = io, .dir = dir };
            var proof_index = try ix.Index.init(a, reader.reader(), marker, try proofRoot(a, io, dir, marker), 0);
            defer proof_index.deinit();
            for (plan.entries) |entry| {
                const row = try proof_index.lookup(entry.intent.audit_seq);
                if (!f.sameBoundary(try row.boundary(), entry.target)) return error.Corrupt;
                const value = try proofValue(a, io, dir, row.seq);
                defer value.deinit(a);
                if (!std.mem.eql(u8, &value.event_id, &entry.intent.event.id) or !std.mem.eql(u8, &value.predecessor, &entry.intent.predecessor.hash) or !std.mem.eql(u8, value.receipt, entry.intent.receipt)) return error.Corrupt;
            }
        }
        fn proofRow(a: A, io: Io, store: Io.Dir, dir: Io.Dir, marker: f.Format, row: ix.Location) !void {
            const value = try proofValue(a, io, dir, row.seq);
            defer value.deinit(a);
            const plan = try proofPlan(a, io, dir, row.seq);
            defer plan.deinit(a);
            var found = false;
            for (plan.entries) |entry| {
                try f.requireIdentity(entry.intent.store_id, entry.intent.local_node, marker);
                if (entry.intent.settled) return error.Corrupt; // frozen normalized authorization
                if (entry.intent.audit_seq != row.seq) continue;
                if (!std.mem.eql(u8, &value.event_id, &entry.intent.event.id) or !std.mem.eql(u8, &value.predecessor, &entry.intent.predecessor.hash) or !std.mem.eql(u8, value.receipt, entry.intent.receipt) or !f.sameBoundary(try row.boundary(), entry.target)) return error.Corrupt;
                var settled = entry.intent;
                settled.settled = true;
                try anchor(a, io, store, marker, settled);
                try boundaryPresent(a, io, store, marker, marker.node, entry.target);
                found = true;
            }
            if (!found) return error.Corrupt;
            // The end boundary alone cannot authenticate offset/frame_len:
            // moving the start and shrinking the length can preserve the end.
            const log = try openDir(io, store, "log");
            defer log.close(io);
            const local = try openDir(io, log, marker.node);
            defer local.close(io);
            var namebuf: [14]u8 = undefined;
            const file = try regular(io, local, try std.fmt.bufPrint(&namebuf, "seg-{d:0>6}.log", .{row.segment}));
            defer file.close(io);
            var buffer: FrameBuffer = undefined;
            const frame_bytes = try readFrame(io, file, row.offset, (try row.boundary()).end, &buffer);
            if (frame_bytes.len != row.frame_len or isMetadata(frame_bytes)) return error.Corrupt;
            const frame = try frames.decode(frame_bytes, f.max_receipt);
            const decoded = try receipts.decode(frame.frame.payload);
            if (frame.frame.kind != .transaction or frame.frame.sequence != row.seq or decoded.consumed != frame.frame.payload.len or decoded.receipt.seq != row.seq or !std.mem.eql(u8, &decoded.receipt.hash, &row.receipt_hash)) return error.Corrupt;
            const text = try receipts.v1.receiptText(a, marker.node, decoded.receipt);
            defer a.free(text);
            if (!std.mem.eql(u8, text, value.receipt)) return error.Corrupt;
            // Proof publication precedes settlement. A checksummed ROOT alone
            // cannot certify that the active/archived authorization was settled.
            var buf: [40]u8 = undefined;
            const last = plan.entries[plan.entries.len - 1].intent.audit_seq;
            const archive = try std.fmt.bufPrint(&buf, "{x:0>16}.settled", .{last});
            const recovery_dir = try openDir(io, store, "recovery");
            defer recovery_dir.close(io);
            const raw = readRegular(a, io, dir, archive, 4 * 1024 * 1024) catch |err| blk: {
                if (err != error.FileNotFound) return err;
                break :blk try readRegular(a, io, recovery_dir, "plan.intent", 4 * 1024 * 1024);
            };
            defer a.free(raw);
            const settled = try f.decodeRepairPlan(a, raw);
            defer settled.deinit(a);
            const entries = try a.dupe(f.PlannedRepair, settled.entries);
            defer a.free(entries);
            for (entries) |*entry| {
                if (!entry.intent.settled) return error.RecoveryRequired;
                entry.intent.settled = false;
            }
            const normalized = try f.encodeRepairPlan(a, .{ .entries = entries });
            defer a.free(normalized);
            const expected = try f.encodeRepairPlan(a, plan);
            defer a.free(expected);
            if (!std.mem.eql(u8, normalized, expected)) return error.Corrupt;
        }
        fn inspectProofs(a: A, io: Io, store: Io.Dir, recovery_dir: Io.Dir, dir: Io.Dir, marker: f.Format, r: *Report) !void {
            const root = proofRoot(a, io, dir, marker) catch |err| blk: {
                // Best-effort repair preserves the old COMMIT before its audit
                // write. The first proof ROOT is published only after that audit.
                if (err == error.FileNotFound and try pendingProofRoot(a, io, recovery_dir)) break :blk f.IndexRoot{};
                r.unverified = true;
                return r.failure("recovery/proof/ROOT", null, err, "recovery proof root envelope/identity");
            };
            var reader = ProofReader{ .io = io, .dir = dir };
            var proof_index = try ix.Index.init(a, reader.reader(), marker, root, 0);
            defer proof_index.deinit();
            var after: u64 = 0;
            while (after < root.boundary.seq) {
                var rows: [1]ix.Location = undefined;
                const n = proof_index.range(after + 1, root.boundary.seq, &rows) catch |err| {
                    r.unverified = true;
                    try r.failure("recovery/proof/ROOT", null, err, "recovery proof index page/hash/bounds");
                    break;
                };
                if (n == 0) {
                    try r.add("recovery/proof/ROOT", null, .corruption, "recovery proof root boundary missing");
                    break;
                }
                after = rows[0].seq;
                var pathbuf: [64]u8 = undefined;
                const path = try std.fmt.bufPrint(&pathbuf, "recovery/proof/{x:0>16}.proof", .{after});
                proofRow(a, io, store, dir, marker, rows[0]) catch |err| {
                    if (err == error.RecoveryRequired) try r.add(path, null, .unacknowledged, "unsettled recovery proof") else try r.failure(path, null, err, "recovery proof authorization/committed anchor");
                };
            }
            r.counts.index_page_reads += proof_index.counters.index_page_reads;
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                var buf: [256]u8 = undefined;
                const path = try std.fmt.bufPrint(&buf, "recovery/proof/{s}", .{entry.name});
                if (entry.kind == .directory) {
                    try r.add(path, null, .unsupported, "unsupported recovery proof object");
                } else if (entry.kind != .file) {
                    try r.add(path, null, .corruption, "recovery proof file type");
                } else if (std.mem.eql(u8, entry.name, "ROOT")) {
                    continue;
                } else if (std.mem.endsWith(u8, entry.name, ".next") or std.mem.endsWith(u8, entry.name, ".tmp")) {
                    r.counts.orphan_temps += 1;
                    try r.add(path, null, .unacknowledged, "unpublished recovery proof temporary");
                } else if (std.mem.endsWith(u8, entry.name, ".page")) {
                    var digest: ix.Digest = undefined;
                    if (entry.name.len != 69 or !isLowerHex(entry.name[0..64])) {
                        try r.add(path, null, .corruption, "recovery proof page filename");
                        continue;
                    }
                    _ = try std.fmt.hexToBytes(&digest, entry.name[0..64]);
                    var bytes: [f.index_page_bytes]u8 = undefined;
                    const n = ProofReader.read(&reader, digest, &bytes) catch |err| {
                        try r.failure(path, null, err, "recovery proof page read");
                        continue;
                    };
                    _ = ix.decode(bytes[0..n], digest, marker) catch |err| {
                        try r.failure(path, null, err, "recovery proof page hash/identity");
                        continue;
                    };
                } else if (std.mem.endsWith(u8, entry.name, ".settled")) {
                    const seq = proofSequence(entry.name, ".settled") catch |err| {
                        try r.failure(path, null, err, "recovery settled plan filename");
                        continue;
                    };
                    try recoveryFile(a, io, store, dir, entry.name, path, marker, r);
                    const plan = proofPlan(a, io, dir, seq) catch |err| {
                        try r.failure(path, null, err, "recovery settled authorization plan");
                        continue;
                    };
                    defer plan.deinit(a);
                    if (plan.entries[plan.entries.len - 1].intent.audit_seq != seq) try r.add(path, null, .corruption, "recovery settled plan sequence");
                } else if (std.mem.endsWith(u8, entry.name, ".proof") or std.mem.endsWith(u8, entry.name, ".plan")) {
                    const suffix: []const u8 = if (std.mem.endsWith(u8, entry.name, ".proof")) ".proof" else ".plan";
                    const seq = proofSequence(entry.name, suffix) catch |err| {
                        try r.failure(path, null, err, "recovery proof value filename");
                        continue;
                    };
                    _ = proof_index.lookup(seq) catch |err| {
                        if (err != error.NotFound) {
                            try r.failure(path, null, err, "recovery proof value index");
                            continue;
                        }
                        // Scrub retained unpublished values too, without
                        // treating them as authority or deleting them.
                        if (std.mem.eql(u8, suffix, ".proof")) {
                            const value = proofValue(a, io, dir, seq) catch |read_err| {
                                try r.failure(path, null, read_err, "unindexed recovery proof envelope");
                                continue;
                            };
                            value.deinit(a);
                        } else {
                            const plan = proofPlan(a, io, dir, seq) catch |read_err| {
                                try r.failure(path, null, read_err, "unindexed recovery proof plan envelope");
                                continue;
                            };
                            defer plan.deinit(a);
                            for (plan.entries) |entry_value| {
                                f.requireIdentity(entry_value.intent.store_id, entry_value.intent.local_node, marker) catch |identity_err| try r.failure(path, null, identity_err, "unindexed recovery proof plan identity");
                            }
                        }
                        try r.add(path, null, .unacknowledged, "unindexed recovery proof evidence");
                        continue;
                    };
                } else if (std.mem.eql(u8, entry.name, "rebuild.frame")) {
                    const raw = try readRegular(a, io, dir, entry.name, 247);
                    defer a.free(raw);
                    const saved = f.decodeCommitSlot(a, raw) catch |err| {
                        try r.failure(path, null, err, "recovery preserved commit envelope");
                        continue;
                    };
                    defer saved.deinit(a);
                    f.requireIdentity(saved.store_id, saved.node, marker) catch |err| try r.failure(path, null, err, "recovery preserved commit identity");
                    boundaryPresent(a, io, store, marker, marker.node, saved.head) catch |err| try r.failure(path, null, err, "recovery preserved commit boundary");
                } else try r.add(path, null, .unsupported, "unsupported recovery proof object");
            }
        }
        fn recoveryFile(a: A, io: Io, store: Io.Dir, dir: Io.Dir, name: []const u8, path: []const u8, marker: f.Format, r: *Report) !void {
            const raw = readRegular(a, io, dir, name, 4 * 1024 * 1024) catch |err| return r.failure(path, null, err, "recovery intent read");
            defer a.free(raw);
            if (std.mem.eql(u8, name, "plan.intent") or std.mem.endsWith(u8, name, ".settled")) {
                const plan = f.decodeRepairPlan(a, raw) catch |err| return r.failure(path, null, err, "recovery plan envelope/identity");
                defer plan.deinit(a);
                for (plan.entries) |entry| anchor(a, io, store, marker, entry.intent) catch |err| {
                    if (err == error.RecoveryRequired) return r.add(path, null, .unacknowledged, "unsettled recovery intent");
                    return r.failure(path, null, err, "recovery audit committed anchor");
                };
                requireProofs(a, io, store, marker, plan) catch |err| return r.failure(path, null, err, "settled recovery plan proof index");
            } else {
                const intent = f.decodeRepairIntent(a, raw) catch |err| return r.failure(path, null, err, "recovery intent envelope/identity");
                defer intent.deinit(a);
                if (name.len != 71 or !std.mem.eql(u8, name[0..64], &std.fmt.bytesToHex(intent.event.id, .lower))) return r.add(path, null, .corruption, "recovery event filename");
                anchor(a, io, store, marker, intent) catch |err| {
                    if (err == error.RecoveryRequired) return r.add(path, null, .unacknowledged, "unsettled recovery intent");
                    return r.failure(path, null, err, "recovery audit committed anchor");
                };
            }
            r.counts.recovery_intents += 1;
        }
        fn isPinned(marker: f.Format, hash: chunk.Hash) bool {
            return if (marker.rosetta) |addr| std.mem.eql(u8, addr[0..34], &hash) or std.mem.eql(u8, marker.decoder.?[0..34], &hash) else false;
        }
        fn inspectFormatObjects(a: A, io: Io, store: Io.Dir, marker: f.Format, r: *Report) !void {
            if (marker.rosetta == null) return;
            const before = r.counts.findings;
            const arena = openDir(io, store, "arena") catch |err| return r.failure("arena", null, err, "FORMAT Rosetta/decoder objects");
            defer arena.close(io);
            for ([_]f.Address{ marker.rosetta.?, marker.decoder.? }, [_][]const u8{ "FORMAT Rosetta object missing/hash", "FORMAT decoder object missing/hash" }) |addr, invariant| {
                if (addr[1] != f.digest_length or (addr[0] != f.blake3_code and addr[0] != f.sha256_code)) {
                    try r.add("FORMAT", null, .unsupported, "FORMAT object hash algorithm/length unsupported");
                    continue;
                }
                const hash: chunk.Hash = addr[0..34].*;
                const chunk_name = chunk.path(hash);
                if (arena.statFile(io, &chunk_name, .{ .follow_symlinks = false })) |stat| {
                    if (stat.kind != .directory or hash[0] != f.blake3_code) {
                        try r.add("FORMAT", null, .corruption, invariant);
                        continue;
                    }
                    var buf: [96]u8 = undefined;
                    const count = r.counts.findings;
                    const redacted = r.counts.redacted_groups;
                    try inspectChunk(a, io, arena, &chunk_name, try std.fmt.bufPrint(&buf, "arena/{s}", .{chunk_name}), hash, marker.store_id, r);
                    if (count != r.counts.findings) continue;
                    if (redacted != r.counts.redacted_groups) {
                        try r.add("FORMAT", null, .corruption, invariant);
                        continue;
                    }
                    const object_raw = smallObject(a, io, store, hash, marker.store_id, f.max_payload + 48) catch |err| {
                        try r.failure("FORMAT", null, err, "FORMAT pinned object envelope");
                        continue;
                    };
                    defer a.free(object_raw);
                    pinEnvelope(a, object_raw, std.mem.eql(u8, &addr, &marker.rosetta.?)) catch |err| {
                        try r.failure("FORMAT", null, err, "FORMAT pinned object envelope");
                        continue;
                    };
                    r.counts.format_objects += 1;
                    continue;
                } else |err| if (err != error.FileNotFound) {
                    try r.failure("FORMAT", null, err, invariant);
                    continue;
                }
                const path = blobPath(hash);
                const shard = openDir(io, arena, path[0..2]) catch |err| {
                    try r.failure("FORMAT", null, err, invariant);
                    continue;
                };
                defer shard.close(io);
                const file = regular(io, shard, path[3..]) catch |err| {
                    try r.failure("FORMAT", null, err, invariant);
                    continue;
                };
                defer file.close(io);
                const digest = hashFile(io, file, hash[0]) catch |err| {
                    try r.failure("FORMAT", null, err, invariant);
                    continue;
                };
                if (!std.mem.eql(u8, &digest, hash[2..])) {
                    try r.add("FORMAT", null, .corruption, invariant);
                    continue;
                }
                const raw = readRegular(a, io, shard, path[3..], f.max_payload + 48) catch |err| {
                    try r.failure("FORMAT", null, err, "FORMAT pinned object envelope");
                    continue;
                };
                defer a.free(raw);
                if (std.mem.eql(u8, &addr, &marker.rosetta.?)) {
                    const text = f.decodeRosetta(a, raw) catch |err| {
                        try r.failure("FORMAT", null, err, "FORMAT Rosetta envelope/text");
                        continue;
                    };
                    a.free(text);
                } else _ = f.decodeDecoderEnvelope(raw) catch |err| {
                    try r.failure("FORMAT", null, err, "FORMAT decoder envelope");
                    continue;
                };
                r.counts.format_objects += 1;
            }
            r.coverage.format_objects = before == r.counts.findings;
        }
        fn node(a: A, io: Io, store: Io.Dir, log: Io.Dir, identity: f.Format, markerNode: []const u8, r: *Report) !void {
            var finished = false;
            defer if (!finished) {
                r.unverified = true;
            };
            var pathbuf: [160]u8 = undefined;
            const prefix = try std.fmt.bufPrint(&pathbuf, "log/{s}", .{identity.node});
            const dir = openDir(io, log, identity.node) catch |err| return r.failure(prefix, null, err, "node directory");
            defer dir.close(io);
            const slot_start = r.slots.items.len;
            const before_slots = r.counts.findings;
            try inspectSlots(a, io, dir, prefix, identity, r);
            // Selection stays in grove_commit.zig. Fsck only annotates its result.
            const selected = meta.select(a, io, dir, identity) catch |err| {
                if (err == error.OutOfMemory) return err;
                if (before_slots == r.counts.findings) try r.failure(prefix, null, err, "COMMIT slot pair envelope, generation and identity");
                return;
            };
            const current = selected orelse return r.add(prefix, null, .corruption, "no valid COMMIT slot");
            const commit = current.value;
            defer commit.deinit(a);
            for (r.slots.items[slot_start..]) |*slot| {
                slot.selected = std.mem.endsWith(u8, slot.path, current.name);
            }
            r.counts.nodes += 1;
            var fs = try ix.Filesystem.init(io, store, identity);
            var index_path: [112]u8 = undefined;
            const ipath = try fs.pagePath(commit.index.digest, &index_path);
            var walk = Walk{ .reader = fs.reader(), .identity = identity, .root = commit.index, .report = r };
            var index_good = true;
            var actual: f.Boundary = .{};
            var suffix_bytes: u64 = 0;
            var ordinal: u64 = 0;
            var buffer: FrameBuffer = undefined;
            for (1..@as(usize, commit.head.segment) + 1) |seg| {
                var namebuf: [14]u8 = undefined;
                const name = try std.fmt.bufPrint(&namebuf, "seg-{d:0>6}.log", .{seg});
                var fullbuf: [96]u8 = undefined;
                const path = try std.fmt.bufPrint(&fullbuf, "log/{s}/{s}", .{ identity.node, name });
                const file = regular(io, dir, name) catch |err| {
                    if (commit.head.seq == 0 and seg == 1 and err == error.FileNotFound) break;
                    try r.failure(path, 0, err, "contiguous committed segment");
                    return;
                };
                defer file.close(io);
                r.counts.segments += 1;
                const size = (try file.stat(io)).size;
                const end = if (seg == commit.head.segment and std.mem.eql(u8, identity.node, markerNode)) try physicalEnd(a, io, file, size, commit) else if (seg == commit.head.segment) commit.head.end else size;
                if (size > end) try r.add(path, end, .unacknowledged, "bytes beyond COMMIT (complete or partial)");
                if (size < end or (end == 0 and commit.head.seq != 0)) {
                    try r.add(path, end, .corruption, "committed segment length");
                    return;
                }
                var offset: u64 = 0;
                while (offset < end) {
                    const bytes = readFrame(io, file, offset, end, &buffer) catch |err| return r.failure(path, offset, err, "committed frame header/length");
                    if (isMetadata(bytes)) {
                        if (!std.mem.eql(u8, identity.node, markerNode)) return r.add(path, offset, .corruption, "peer stream commit metadata");
                        metadata(a, bytes, identity, actual, commit.generation) catch |err| try r.failure(path, offset, err, "commit metadata identity/generation/boundary");
                        offset += bytes.len;
                        continue;
                    }
                    const framed = frames.decode(bytes, f.max_receipt) catch blk: {
                        try r.add(path, offset, .corruption, "committed frame checksum");
                        // The bounded header already established this frame's end.
                        // Continue scrubbing independent pages and later frames;
                        // the failed checksum remains an unconditional finding.
                        const header = try frames.inspectHeader(bytes, f.max_receipt);
                        break :blk frames.Decoded{ .frame = .{ .kind = header.kind, .sequence = header.sequence, .payload = bytes[64..] }, .consumed = bytes.len };
                    };
                    const decoded = receipts.decode(framed.frame.payload) catch {
                        try r.add(path, offset, .corruption, "receipt encoding");
                        return;
                    };
                    const rec = decoded.receipt;
                    ordinal += 1;
                    if (framed.frame.kind != .transaction or framed.frame.sequence != rec.seq or decoded.consumed != framed.frame.payload.len or rec.seq != ordinal or rec.seq > commit.head.seq or !receipts.v1.verifyNext(identity.node, actual.seq, actual.hash, rec) or !canonicalBody(rec.body)) {
                        try r.add(path, offset, .corruption, "receipt sequence/hash/canonical payload");
                    }
                    actual = .{ .seq = rec.seq, .hash = rec.hash, .segment = @intCast(seg), .end = offset + bytes.len };
                    r.counts.committed_frames += 1;
                    if (ordinal <= commit.index.boundary.seq) {
                        if (index_good) {
                            const row = walk.next() catch |err| blk: {
                                var failed_path: [112]u8 = undefined;
                                try r.failure(try fs.pagePath(walk.last_digest, &failed_path), null, err, "reachable index page hash/identity/bounds");
                                index_good = false;
                                break :blk null;
                            };
                            if (index_good and (row == null or row.?.segment != seg or row.?.offset != offset or row.?.frame_len != bytes.len or !f.sameBoundary(try row.?.boundary(), actual))) {
                                try r.add(path, offset, .corruption, "index location/hash differs from source frame");
                            }
                        }
                    } else suffix_bytes += bytes.len;
                    offset += bytes.len;
                }
            }
            if (index_good) {
                const extra = walk.next() catch |err| blk: {
                    var failed_path: [112]u8 = undefined;
                    try r.failure(try fs.pagePath(walk.last_digest, &failed_path), null, err, "reachable index page traversal");
                    break :blk null;
                };
                if (extra != null) try r.add(ipath, null, .corruption, "index rows beyond checkpoint");
            }
            if (!f.sameBoundary(actual, commit.head)) try r.add(prefix, null, .corruption, "COMMIT head differs from complete committed chain");
            if (commit.head.seq - commit.index.boundary.seq > f.suffix_receipts or suffix_bytes > f.suffix_bytes) try r.add(prefix, null, .corruption, "checkpoint suffix budget");
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (!std.mem.startsWith(u8, entry.name, "seg-")) continue;
                var fullbuf: [512]u8 = undefined;
                const path = try std.fmt.bufPrint(&fullbuf, "log/{s}/{s}", .{ identity.node, entry.name });
                if (entry.name.len != 14 or !std.mem.endsWith(u8, entry.name, ".log") or entry.kind != .file) {
                    try r.add(path, null, .corruption, "segment name/type");
                    continue;
                }
                const number = std.fmt.parseInt(u32, entry.name[4..10], 10) catch 0;
                if (number == 0) try r.add(path, null, .corruption, "segment number") else if (number > commit.head.segment) try r.add(path, 0, .unacknowledged, "roll beyond COMMIT, including empty roll");
            }
            try inspectIndexFiles(a, io, store, identity, commit.index, r);
            finished = true;
        }
        // Inventory uses one directory iterator per level, no list of paths.
        fn inventory(a: A, io: Io, store: Io.Dir, dir: Io.Dir, prefix: []const u8, depth: usize, marker: f.Format, r: *Report) !void {
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                var pathbuf: [4096]u8 = undefined;
                const path = std.fmt.bufPrint(&pathbuf, "{s}{s}{s}", .{ prefix, if (prefix.len == 0) "" else "/", entry.name }) catch {
                    r.unverified = true;
                    try r.add(prefix, null, .corruption, "path exceeds inspection bound");
                    continue;
                };
                // Only this root directory is opaque. Never open or enumerate it.
                if (prefix.len == 0 and entry.kind == .directory and std.mem.eql(u8, entry.name, ".embedder")) {
                    r.embedder_namespace = "embedder namespace: present, opaque";
                    // ABI 1.8 G5: only the kernel-reserved `.embedder/.rural/` is checked.
                    try inspectFollowerMarks(io, dir, r);
                    continue;
                }
                if (std.mem.eql(u8, prefix, "arena") and std.mem.endsWith(u8, entry.name, ".chunked")) {
                    var hash: chunk.Hash = undefined;
                    if (entry.kind != .directory or entry.name.len != 76) {
                        try r.add(path, null, .corruption, "chunk directory name/type");
                        continue;
                    }
                    _ = std.fmt.hexToBytes(&hash, entry.name[0..68]) catch {
                        try r.add(path, null, .corruption, "chunk directory address");
                        continue;
                    };
                    if (hash[0] != f.blake3_code or hash[1] != f.digest_length or !std.mem.eql(u8, &chunk.path(hash), entry.name)) {
                        try r.add(path, null, .corruption, "chunk directory address");
                        continue;
                    }
                    // Pinned chunks are checked once by inspectFormatObjects.
                    if (!isPinned(marker, hash)) try inspectChunk(a, io, dir, entry.name, path, hash, marker.store_id, r);
                } else if (entry.kind == .sym_link) {
                    try r.add(path, null, .corruption, "symlink is not followed");
                } else if (entry.kind == .directory) {
                    if (depth == 64) {
                        r.unverified = true;
                        try r.add(path, null, .corruption, "directory depth exceeds inspection bound");
                        continue;
                    }
                    if (!knownDir(prefix, entry.name)) {
                        try r.add(path, null, .unsupported, "unsupported object class");
                        continue;
                    }
                    const child = openDir(io, dir, entry.name) catch |err| {
                        try r.failure(path, null, err, "inventory directory");
                        continue;
                    };
                    defer child.close(io);
                    if (std.mem.eql(u8, path, "recovery/proof")) {
                        inspectProofs(a, io, store, dir, child, marker, r) catch |err| try r.failure(path, null, err, "recovery proof inspection");
                    } else try inventory(a, io, store, child, path, depth + 1, marker, r);
                } else if (entry.kind != .file) {
                    try r.add(path, null, .corruption, "unexpected file type");
                } else if (std.mem.startsWith(u8, entry.name, "private-") or std.mem.endsWith(u8, entry.name, ".next") or std.mem.endsWith(u8, entry.name, ".tmp") or (std.mem.eql(u8, prefix, "arena") and std.mem.startsWith(u8, entry.name, "tmp-"))) {
                    r.counts.orphan_temps += 1;
                    try r.add(path, null, .unacknowledged, "unpublished temporary file retained");
                } else if (std.mem.startsWith(u8, prefix, "arena/") and prefix.len == 8) {
                    try arenaFile(a, io, store, dir, prefix, entry.name, path, marker, r);
                } else if (std.mem.eql(u8, prefix, "recovery") and std.mem.endsWith(u8, entry.name, ".intent")) {
                    try recoveryFile(a, io, store, dir, entry.name, path, marker, r);
                } else if (!knownFile(prefix, entry.name)) {
                    try r.add(path, null, .unsupported, "unsupported object class");
                }
            }
        }
        /// Digests of the index pages one committed root reaches, each with the
        /// number of page levels below it. A digest enters when a parent (or the
        /// commit) names it, before its page is read, so a page that is missing or
        /// damaged counts as reachable itself while its children stay unknown.
        ///
        /// One entry is 33 bytes plus one byte of table metadata, and the pages of the
        /// tree bound the entries. Ten million receipts are 78,742 pages: a table of
        /// 131,072 slots, 4.5 MB, and 6.7 MB while it grows for the last time.
        const Reachable = struct {
            const Pages = std.AutoHashMapUnmanaged(ix.Digest, u8);
            a: A,
            reader: ix.Reader,
            identity: f.Format,
            report: *Report,
            pages: Pages = .empty,
            fn deinit(w: *Reachable) void {
                w.pages.deinit(w.a);
            }
            /// Reads every page below `digest` once, parents first. The first page
            /// that cannot be read or decoded ends the walk with its error: the set
            /// is then incomplete and proves no page an orphan. OutOfMemory comes
            /// only from the set. Returns the page levels below `digest`.
            fn collect(w: *Reachable, digest: ix.Digest, depth: usize) anyerror!u8 {
                const entry = try w.pages.getOrPut(w.a, digest);
                if (entry.found_existing) {
                    // Pages are addressed by content, so a known page has the same
                    // pages below it. Only the depth of this path can be new.
                    if (depth + entry.value_ptr.* >= 16) return error.Corrupt;
                    return entry.value_ptr.*;
                }
                entry.value_ptr.* = 0;
                if (depth == 16) return error.Corrupt;
                var raw: [f.index_page_bytes]u8 = undefined;
                w.report.counts.index_page_reads += 1;
                const n = w.reader.read(w.reader.context, digest, &raw) catch return error.Unreadable;
                if (n > raw.len) return error.Corrupt;
                const page = try ix.decode(raw[0..n], digest, w.identity);
                var below: u8 = 0;
                if (page.level > 1) for (page.children()) |child| {
                    below = @max(below, 1 + try w.collect(child.digest, depth + 1));
                };
                // The table may have moved while the children were added.
                w.pages.getPtr(digest).?.* = below;
                return below;
            }
        };
        fn inspectIndexFiles(a: A, io: Io, store: Io.Dir, identity: f.Format, root: f.IndexRoot, r: *Report) !void {
            var fs = try ix.Filesystem.init(io, store, identity);
            var pathbuf: [112]u8 = undefined;
            const sample = try fs.pagePath(.{1} ** 32, &pathbuf);
            const prefix = sample[0 .. sample.len - 70];
            const dir = openDir(io, store, prefix) catch |err| {
                if (err == error.FileNotFound and root.height == 0) return;
                return err;
            };
            defer dir.close(io);
            var reachable = Reachable{ .a = a, .reader = fs.reader(), .identity = identity, .report = r };
            defer reachable.deinit();
            var walked = true;
            if (root.height != 0) {
                if (reachable.collect(root.digest, 0)) |_| {} else |err| {
                    if (err == error.OutOfMemory) return err;
                    walked = false;
                    // The row walk normally has a finding for such a page. If it read
                    // the page and this walk could not, nothing else says so.
                    if (r.counts.findings == r.counts.warnings) r.unverified = true;
                }
            }
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (!std.mem.endsWith(u8, entry.name, ".page") or entry.kind != .file) continue;
                var fullbuf: [256]u8 = undefined;
                const path = try std.fmt.bufPrint(&fullbuf, "{s}/{s}", .{ prefix, entry.name });
                var digest: ix.Digest = undefined;
                if (entry.name.len != 69) {
                    try r.add(path, null, .corruption, "index page filename");
                    continue;
                }
                _ = std.fmt.hexToBytes(&digest, entry.name[0..64]) catch {
                    try r.add(path, null, .corruption, "index page filename");
                    continue;
                };
                if (!std.mem.eql(u8, entry.name[0..64], &std.fmt.bytesToHex(digest, .lower))) {
                    try r.add(path, null, .corruption, "index page filename");
                    continue;
                }
                if (reachable.pages.contains(digest)) continue;
                if (!walked) {
                    // Perhaps an orphan, perhaps a page below the one that failed.
                    r.unverified = true;
                    continue;
                }
                var raw: [f.index_page_bytes]u8 = undefined;
                const file = try regular(io, dir, entry.name);
                defer file.close(io);
                const n = (try file.stat(io)).size;
                r.counts.index_page_reads += 1;
                if (n > raw.len or try file.readPositionalAll(io, raw[0..@intCast(@min(n, raw.len))], 0) != n) {
                    try r.add(path, null, .corruption, "orphan index page hash/identity");
                    continue;
                }
                _ = ix.decode(raw[0..@intCast(n)], digest, identity) catch |err| {
                    try r.failure(path, null, err, "orphan index page hash/identity");
                    continue;
                };
                r.counts.orphan_index_pages += 1;
            }
        }
        /// ABI 1.8 (docs/c-interface.md): `.embedder/.rural/` belongs to the kernel.
        /// Known: the directory `imported/` holding empty regular files named by a valid node
        /// id (the follower marks). `<N>.tmp` there is an unacknowledged temp. Everything else
        /// under `.rural/` is unsupported; a symlink is corruption (never followed). The rest
        /// of `.embedder/` is never listed.
        fn inspectFollowerMarks(io: Io, root: Io.Dir, r: *Report) !void {
            const base = ".embedder/.rural";
            const embedder = root.openDir(io, ".embedder", .{ .follow_symlinks = false }) catch |err| return r.failure(".embedder", null, err, "embedder namespace directory");
            defer embedder.close(io);
            const stat = embedder.statFile(io, ".rural", .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return,
                else => return r.failure(base, null, err, "follower mark namespace"),
            };
            if (stat.kind == .sym_link) return r.add(base, null, .corruption, "symlink is not followed");
            if (stat.kind != .directory) return r.add(base, null, .unsupported, "unsupported object class");
            const rural = openDir(io, embedder, ".rural") catch |err| return r.failure(base, null, err, "follower mark namespace");
            defer rural.close(io);
            var it = rural.iterate();
            while (try it.next(io)) |entry| {
                var pathbuf: [512]u8 = undefined;
                const path = std.fmt.bufPrint(&pathbuf, base ++ "/{s}", .{entry.name}) catch {
                    r.unverified = true;
                    try r.add(base, null, .corruption, "path exceeds inspection bound");
                    continue;
                };
                if (entry.kind == .sym_link) {
                    try r.add(path, null, .corruption, "symlink is not followed");
                } else if (entry.kind == .directory and entry.name.len == "private-stream-".len + 32 and
                    std.mem.startsWith(u8, entry.name, "private-stream-") and isLowerHex(entry.name["private-stream-".len..]))
                {
                    r.counts.orphan_temps += 1;
                    try r.add(path, null, .unacknowledged, "unpublished stream stage retained");
                } else if (entry.kind != .directory or !std.mem.eql(u8, entry.name, "imported")) {
                    try r.add(path, null, .unsupported, "unsupported object class");
                } else {
                    const imported = openDir(io, rural, entry.name) catch |err| {
                        try r.failure(path, null, err, "follower mark directory");
                        continue;
                    };
                    defer imported.close(io);
                    var marks = imported.iterate();
                    while (try marks.next(io)) |mark| {
                        var markbuf: [512]u8 = undefined;
                        const mark_path = std.fmt.bufPrint(&markbuf, base ++ "/imported/{s}", .{mark.name}) catch {
                            r.unverified = true;
                            try r.add(path, null, .corruption, "path exceeds inspection bound");
                            continue;
                        };
                        if (mark.kind == .sym_link) {
                            try r.add(mark_path, null, .corruption, "symlink is not followed");
                        } else if (mark.kind == .file and std.mem.endsWith(u8, mark.name, ".tmp")) {
                            r.counts.orphan_temps += 1;
                            try r.add(mark_path, null, .unacknowledged, "unpublished temporary file retained");
                        } else {
                            var empty_mark = mark.kind == .file;
                            if (empty_mark) f.validateNode(mark.name) catch {
                                empty_mark = false;
                            };
                            if (empty_mark) {
                                const mark_stat = imported.statFile(io, mark.name, .{ .follow_symlinks = false }) catch |err| {
                                    try r.failure(mark_path, null, err, "follower mark");
                                    continue;
                                };
                                empty_mark = mark_stat.kind == .file and mark_stat.size == 0;
                            }
                            if (!empty_mark) try r.add(mark_path, null, .unsupported, "unsupported object class");
                        }
                    }
                }
            }
        }
        fn knownDir(prefix: []const u8, name: []const u8) bool {
            if (prefix.len == 0) return std.mem.eql(u8, name, "arena") or std.mem.eql(u8, name, "log") or std.mem.eql(u8, name, "recovery");
            if (std.mem.eql(u8, prefix, "recovery")) return std.mem.eql(u8, name, "proof");
            if (std.mem.eql(u8, prefix, "arena")) {
                if (name.len != 2) return false;
                for (name) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return false;
                return true;
            }
            if (std.mem.eql(u8, prefix, "log")) {
                f.validateNode(name) catch return false;
                return true;
            }
            if (std.mem.startsWith(u8, prefix, "log/") and std.mem.count(u8, prefix, "/") == 1) return std.mem.eql(u8, name, "index");
            return false;
        }
        fn knownFile(prefix: []const u8, name: []const u8) bool {
            // ABI 1.7 RS-06: a snapshot carries its manifest at the root; RS-05: the collection ledger.
            if (prefix.len == 0) return std.mem.eql(u8, name, "LOCK") or std.mem.eql(u8, name, "FORMAT") or std.mem.eql(u8, name, "READERS") or std.mem.eql(u8, name, "NOTIFY") or std.mem.eql(u8, name, "SNAPSHOT") or std.mem.eql(u8, name, "COLLECTED");
            if (std.mem.eql(u8, prefix, "log")) return std.mem.eql(u8, name, "heads.bin") or std.mem.eql(u8, name, receipts.heads_journal.journal_name);
            if (std.mem.startsWith(u8, prefix, "log/") and std.mem.count(u8, prefix, "/") == 1)
                return std.mem.eql(u8, name, "COMMIT") or std.mem.eql(u8, name, "COMMIT.A") or std.mem.eql(u8, name, "COMMIT.B") or std.mem.startsWith(u8, name, "seg-");
            if (std.mem.startsWith(u8, prefix, "log/") and std.mem.endsWith(u8, prefix, "/index")) return std.mem.endsWith(u8, name, ".page");
            return false;
        }
        fn inspectHeads(a: A, io: Io, log: Io.Dir, r: *Report) !void {
            const heads_file = regular(io, log, "heads.bin") catch |err| return r.failure("log/heads.bin", null, err, "required RHEADS02 snapshot");
            defer heads_file.close(io);
            const size = (try heads_file.stat(io)).size;
            if (size > receipts.heads_journal.max_base_bytes) return r.add("log/heads.bin", null, .corruption, "heads size bound");
            const bytes = try a.alloc(u8, @intCast(size));
            defer a.free(bytes);
            r.scratch.heads_bytes = bytes.len;
            if (try heads_file.readPositionalAll(io, bytes, 0) != size) return r.add("log/heads.bin", null, .corruption, "short heads read");
            const hj = receipts.heads_journal;
            // RS-02 (HJ-7): the journal is checked for checksums, sequence and generation.
            const journal = hj.readOptional(a, io, log, hj.journal_name, hj.max_journal_bytes) catch |err| return r.failure("log/heads.journal", null, err, "heads journal size/read");
            defer if (journal) |j| a.free(j);
            if (hj.checkBase(bytes)) |_| {} else |_| return r.add("log/heads.bin", null, .corruption, "heads checksum/order/record bounds");
            if (hj.materialize(a, bytes, journal)) |value| {
                var heads = value;
                if (heads.journal) |replay| if (replay.torn_bytes != 0)
                    try r.add("log/heads.journal", replay.valid_end, .unacknowledged, "heads journal torn tail (never acknowledged)");
                defer heads.deinit();
                var entries = heads.keys.iterator();
                while (entries.next()) |entry| {
                    const hash = entry.value_ptr.*;
                    if (!std.unicode.utf8ValidateSlice(entry.key_ptr.*) or hash[1] != 32 or (hash[0] != f.blake3_code and hash[0] != f.sha256_code))
                        return r.add("log/heads.bin", null, .corruption, "CAS key UTF-8/value digest");
                    r.counts.cas_keys += 1;
                }
                r.coverage.heads = true;
            } else |err| try r.failure(if (journal != null) "log/heads.journal" else "log/heads.bin", null, err, "heads journal checksum/sequence/generation or record bounds");
        }
        // H-01 R2: mirrors grove_abi.zig initialize() decision for FORMAT.next.
        fn inspectPendingCreation(a: A, io: Io, store: Io.Dir, r: *Report) !void {
            r.unverified = true;
            var offender: bootstrap.Offender = .{};
            const intent = meta.read(a, io, store, "FORMAT.next") catch |err| return r.failure("FORMAT.next", null, err, "FORMAT.next read");
            defer a.free(intent);
            if (f.decodeFormat(a, intent)) |identity| {
                defer identity.deinit(a);
                bootstrap.bootstrapShape(store, io, identity.node, &offender) catch |err| {
                    if (err != error.Corrupt) return r.failure(".", null, err, "FORMAT.next creation shape I/O");
                    return r.add(offender.path(), null, .corruption, "acknowledged data beside FORMAT.next: entry outside the creation bootstrap shape; rural_grove_open_v1 refuses it (operator decision)");
                };
                return r.add("FORMAT.next", null, .unacknowledged, "interrupted creation: FORMAT.next not yet renamed to FORMAT and only creation bootstrap artifacts present, nothing acknowledged; rural_grove_open_v1 completes it");
            } else |err| {
                if (err != error.Corrupt) return r.failure("FORMAT.next", null, err, "FORMAT.next envelope/identity");
                // A torn intent can precede directories, never follow them (open regenerates it only then).
                bootstrap.emptyRoot(store, io, true, &offender) catch |shape_err| {
                    if (shape_err != error.Corrupt) return r.failure(".", null, shape_err, "torn FORMAT.next root shape I/O");
                    return r.add(offender.path(), null, .corruption, "torn FORMAT.next beside store entries: a torn intent can only precede directories; rural_grove_open_v1 refuses it");
                };
                return r.add("FORMAT.next", null, .unacknowledged, "interrupted creation: torn FORMAT.next intent and an otherwise empty root, nothing acknowledged; rural_grove_open_v1 rewrites it with the caller's node");
            }
        }
        fn inspect(a: A, io: Io, store: Io.Dir, options: Options, r: *Report) !void {
            // Existing regular inode only: a read-only open never creates LOCK.
            const held = options.held_lock != null;
            const lock = options.held_lock orelse regular(io, store, "LOCK") catch |err| {
                if (err == error.FileNotFound) return r.add("LOCK", null, .lock_unavailable, "existing owner lock required");
                return r.failure("LOCK", null, err, "owner lock type/open");
            };
            defer if (!held) lock.close(io);
            if ((try lock.stat(io)).nlink != 1) return r.add("LOCK", null, .lock_unavailable, "owner lock must have one link");
            if (!held and !try lock.tryLock(io, .exclusive)) return r.add("LOCK", null, .lock_unavailable, "live owner holds lock");
            defer if (!held) lock.unlock(io);
            const format_stat = store.statFile(io, "FORMAT", .{ .follow_symlinks = false }) catch |err| {
                if (err == error.FileNotFound) {
                    // H-01: FORMAT.next without FORMAT is a creation that
                    // stopped before its commit point (rename to FORMAT). R2: fsck runs the same
                    // shape checks open_v1 runs (grove_bootstrap.zig) and only says "nothing
                    // acknowledged" when they pass; otherwise it names what is there.
                    const pending = store.statFile(io, "FORMAT.next", .{ .follow_symlinks = false }) catch |next_err| switch (next_err) {
                        error.FileNotFound => null,
                        else => return r.failure("FORMAT.next", null, next_err, "FORMAT.next stat"),
                    };
                    if (pending) |next| {
                        if (next.kind != .file) return r.add("FORMAT.next", null, .corruption, "FORMAT.next must be a regular file");
                        return inspectPendingCreation(a, io, store, r);
                    }
                    return r.add("FORMAT", null, .unmarked, "unmarked/legacy store: no migration parser");
                }
                return r.failure("FORMAT", null, err, "FORMAT stat");
            };
            if (format_stat.kind != .file) return r.add("FORMAT", null, .corruption, "FORMAT must be a regular file");
            const format_bytes = meta.read(a, io, store, "FORMAT") catch |err| return r.failure("FORMAT", null, err, "FORMAT read");
            defer a.free(format_bytes);
            const marker = f.decodeFormat(a, format_bytes) catch |err| {
                if (err == error.UnsupportedVersion) return r.add("FORMAT", null, .unsupported, "unsupported FORMAT version");
                return r.failure("FORMAT", null, err, "FORMAT envelope/identity");
            };
            defer marker.deinit(a);
            r.format_version = f.version;
            r.coverage.format = true;
            try inspectFormatObjects(a, io, store, marker, r);
            inventory(a, io, store, store, "", 0, marker, r) catch |err| try r.failure(".", null, err, "inventory I/O");
            r.coverage.blobs = true;
            r.coverage.chunked_blobs = true;
            r.coverage.sealed_redaction_relations = true;
            r.coverage.recovery_proof_anchoring = !r.unverified;
            r.coverage.format_objects = true;
            for (options.tree_roots) |hash| {
                tree(a, io, store, hash, marker.store_id, 0, null, 0, "", "", true, r) catch |err| try r.failure("supplied tree", null, err, "canonical tree node/edge");
            }
            r.coverage.supplied_tree_roots = true;
            const log = openDir(io, store, "log") catch |err| return r.failure("log", null, err, "log directory");
            defer log.close(io);
            inspectHeads(a, io, log, r) catch |err| try r.failure("log/heads.bin", null, err, "heads I/O");
            r.coverage.heads = true;
            var local_found = false;
            var it = log.iterate();
            while (try it.next(io)) |entry| {
                if (entry.kind == .directory) {
                    if (std.mem.eql(u8, entry.name, marker.node)) local_found = true;
                    f.validateNode(entry.name) catch {
                        try r.add("log", null, .corruption, "invalid node directory name");
                        continue;
                    };
                    node(a, io, store, log, .{ .store_id = marker.store_id, .node = entry.name }, marker.node, r) catch |err| try r.failure("log", null, err, "node I/O");
                }
            }
            if (!local_found) try r.add("log", null, .corruption, "FORMAT local node missing");
            const checked = !r.unverified;
            r.coverage.commits = checked;
            r.coverage.index = checked;
            r.coverage.receipts = checked;
            // Complete describes coverage, clean describes the result. A fully
            // inspected damaged store is complete but never clean.
            r.complete = !r.unverified;
            r.clean = r.complete and r.counts.findings == r.counts.warnings;
            if (r.clean) r.verdict = .clean;
        }
        /// Returns an owned report even for refusal, I/O failure or corruption.
        /// Invalid options or allocation exhaustion escape without a report.
        /// Unknown classes and unreadable traversals never produce a complete verdict.
        pub fn check(a: A, io: Io, store: Io.Dir, options: Options) !Report {
            if (options.report_limit > 1024) return error.InvalidReportLimit;
            var r = Report{ .allocator = a, .limit = options.report_limit };
            errdefer r.deinit();
            r.scratch = .{ .frame_bytes = @sizeOf(FrameBuffer), .traversal_bytes = @sizeOf(Walk), .report_capacity = options.report_limit };
            try r.findings.ensureTotalCapacityPrecise(a, options.report_limit);
            const root = openDir(io, store, ".") catch |err| {
                try r.failure(".", null, err, "store directory");
                return r;
            };
            defer root.close(io);
            inspect(a, io, root, options, &r) catch |err| try r.failure(".", null, err, "inspection I/O");
            return r;
        }
    };
}
