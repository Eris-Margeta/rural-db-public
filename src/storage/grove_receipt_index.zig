//! Immutable format-2 receipt pages, bounded traversal and CoW publication.
//! Candidate roots only; COMMIT/segments remain the log writer's responsibility.
const std = @import("std");
const faultio = @import("grove_fault_io.zig");
const A = std.mem.Allocator;

/// Inject the frozen format namespace: the qualification build supplies it as
/// a separate module, and production callers can pass their existing import.
/// This keeps one instance of its types without adding build-file dependencies.
pub fn Codec(comptime f: type) type {
    return struct {
        const Self = @This();
        pub const Digest = [32]u8;
        pub const Location = struct {
            seq: u64,
            segment: u32,
            offset: u64,
            frame_len: u32,
            receipt_hash: f.Hash,

            pub fn boundary(row: Location) !f.Boundary {
                const end = std.math.add(u64, row.offset, row.frame_len) catch return error.Corrupt;
                const b = f.Boundary{ .seq = row.seq, .hash = row.receipt_hash, .segment = row.segment, .end = end };
                if (row.seq == 0 or row.frame_len < 64) return error.Corrupt;
                try f.validateBoundary(b);
                return b;
            }
        };
        pub const Child = struct { first_seq: u64, last_seq: u64, digest: Digest };
        const Rows = union(enum) {
            leaf: [f.index_fanout]Location,
            interior: [f.index_fanout]Child,
        };
        /// Value-owned decoded page: no slices alias the encoded input and no
        /// allocation/deinit is required. Only rows[0..count] are initialized.
        pub const Page = struct {
            store_id: [16]u8,
            node: [32]u8,
            node_len: u8,
            level: u8,
            count: u16,
            rows: Rows,

            pub fn leaves(p: *const Page) []const Location {
                return p.rows.leaf[0..p.count];
            }
            pub fn children(p: *const Page) []const Child {
                return p.rows.interior[0..p.count];
            }
            pub fn first(p: *const Page) u64 {
                return if (p.level == 1) p.leaves()[0].seq else p.children()[0].first_seq;
            }
            pub fn last(p: *const Page) u64 {
                return if (p.level == 1) p.leaves()[p.count - 1].seq else p.children()[p.count - 1].last_seq;
            }
        };
        const Cursor = struct {
            bytes: []const u8,
            pos: usize = 0,
            fn take(c: *Cursor, n: usize) ![]const u8 {
                if (n > c.bytes.len - c.pos) return error.Corrupt;
                const out = c.bytes[c.pos..][0..n];
                c.pos += n;
                return out;
            }
            fn int(c: *Cursor, comptime T: type) !T {
                return std.mem.readInt(T, (try c.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
            }
            fn array(c: *Cursor, comptime n: usize) ![n]u8 {
                return (try c.take(n))[0..n].*;
            }
        };
        const Writer = struct {
            bytes: []u8,
            pos: usize = 0,
            fn put(w: *Writer, bytes: []const u8) void {
                @memcpy(w.bytes[w.pos..][0..bytes.len], bytes);
                w.pos += bytes.len;
            }
            fn int(w: *Writer, comptime T: type, value: T) void {
                std.mem.writeInt(T, w.bytes[w.pos..][0..@sizeOf(T)], value, .little);
                w.pos += @sizeOf(T);
            }
        };
        fn validIdentity(identity: f.Format) !void {
            if (std.mem.allEqual(u8, &identity.store_id, 0)) return error.Corrupt;
            try f.validateNode(identity.node);
        }
        fn validChild(row: Child) !void {
            if (row.first_seq == 0 or row.first_seq > row.last_seq or row.last_seq > f.max_json_integer or std.mem.allEqual(u8, &row.digest, 0)) return error.Corrupt;
        }
        fn encode(a: A, identity: f.Format, level: u8, rows: anytype) ![]u8 {
            try validIdentity(identity);
            const leaf = @TypeOf(rows[0]) == Location;
            if (rows.len == 0 or rows.len > f.index_fanout or level == 0 or level > 16 or (leaf != (level == 1))) return error.Corrupt;
            var previous: u64 = 0;
            for (rows) |row| {
                if (leaf) {
                    _ = try row.boundary();
                    if (row.seq <= previous) return error.Corrupt;
                    previous = row.seq;
                } else {
                    try validChild(row);
                    if (row.first_seq <= previous) return error.Corrupt;
                    previous = row.last_seq;
                }
            }
            const len = 21 + identity.node.len + rows.len * (if (leaf) @as(usize, 66) else 48);
            if (len + 48 > f.index_page_bytes) return error.Corrupt;
            var payload: [f.index_page_bytes - 48]u8 = undefined;
            var w = Writer{ .bytes = payload[0..len] };
            w.put(&identity.store_id);
            w.int(u8, 1);
            w.int(u8, @intCast(identity.node.len));
            w.put(identity.node);
            w.int(u8, level);
            w.int(u16, @intCast(rows.len));
            for (rows) |row| {
                if (leaf) {
                    const b = try row.boundary();
                    w.int(u64, b.seq);
                    w.put(&b.hash);
                    w.int(u32, b.segment);
                    w.int(u64, b.end);
                    w.int(u64, row.offset);
                    w.int(u32, row.frame_len);
                } else {
                    w.int(u64, row.first_seq);
                    w.int(u64, row.last_seq);
                    w.put(&row.digest);
                }
            }
            return f.encodeEnvelope(a, .index_page, w.bytes);
        }
        pub fn encodeLeaf(a: A, identity: f.Format, rows: []const Location) ![]u8 {
            return encode(a, identity, 1, rows);
        }
        pub fn encodeInterior(a: A, identity: f.Format, level: u8, rows: []const Child) ![]u8 {
            return encode(a, identity, level, rows);
        }
        /// All damaged, short, wrong-version, wrong-address and misbound pages
        /// are storage Corrupt. Validate complete structure before returning.
        pub fn decode(bytes: []const u8, expected_digest: Digest, identity: f.Format) !Page {
            try validIdentity(identity);
            const actual = f.indexPageDigest(bytes) catch return error.Corrupt;
            if (!std.mem.eql(u8, &actual, &expected_digest)) return error.Corrupt;
            var c = Cursor{ .bytes = f.decodeEnvelope(bytes, .index_page) catch return error.Corrupt };
            const id = try c.array(16);
            if (!std.mem.eql(u8, &id, &identity.store_id) or try c.int(u8) != 1) return error.Corrupt;
            const node_len = try c.int(u8);
            const node = try c.take(node_len);
            if (!std.mem.eql(u8, node, identity.node)) return error.Corrupt;
            const level = try c.int(u8);
            const count = try c.int(u16);
            if (level == 0 or level > 16 or count == 0 or count > f.index_fanout) return error.Corrupt;
            if (c.bytes.len - c.pos != @as(usize, count) * (if (level == 1) @as(usize, 66) else 48)) return error.Corrupt;
            var p = Page{ .store_id = id, .node = undefined, .node_len = node_len, .level = level, .count = count, .rows = if (level == 1) .{ .leaf = undefined } else .{ .interior = undefined } };
            @memcpy(p.node[0..node_len], node);
            var previous: u64 = 0;
            for (0..count) |i| {
                if (level == 1) {
                    const seq = try c.int(u64);
                    const hash = try c.array(34);
                    const segment = try c.int(u32);
                    const end = try c.int(u64);
                    const row = Location{ .seq = seq, .receipt_hash = hash, .segment = segment, .offset = try c.int(u64), .frame_len = try c.int(u32) };
                    const b = try row.boundary();
                    if (b.end != end or seq <= previous) return error.Corrupt;
                    previous = seq;
                    p.rows.leaf[i] = row;
                } else {
                    const row = Child{ .first_seq = try c.int(u64), .last_seq = try c.int(u64), .digest = try c.array(32) };
                    try validChild(row);
                    if (row.first_seq <= previous) return error.Corrupt;
                    previous = row.last_seq;
                    p.rows.interior[i] = row;
                }
            }
            return p;
        }

        /// Read at most buffer.len bytes. Return the complete file length;
        /// a longer/truncated file must refuse, never return a valid prefix.
        /// Missing referenced pages return NotFound/FileNotFound (mapped to
        /// Corrupt); other I/O errors propagate without a fallback generation.
        pub const Reader = struct {
            context: *anyopaque,
            read: *const fn (*anyopaque, Digest, []u8) anyerror!usize,
        };
        /// Optional deterministic process-failure hook. Invoked immediately
        /// before and after each mutating I/O step; errors never return a root.
        pub const Cut = enum { directory_create, private_create, write, file_sync, rename, directory_sync };
        pub const Faults = struct {
            context: *anyopaque,
            visit: *const fn (*anyopaque, Cut, bool) anyerror!void,
        };
        pub const PublishCounters = struct {
            page_reads: u64 = 0,
            pages_written: u64 = 0,
            bytes_written: u64 = 0,
            existing_verified: u64 = 0,
            peak_scratch_bytes: usize = 0,
        };

        /// Borrowed store directory and Io; no mutation on construction/read.
        /// Paths are log/<node>/index/<lowercase 64-hex page digest>.page. The log writer
        /// must hold the node writer fence across extend and COMMIT publication.
        /// An offline check can use reader() on a closed copy without creating any files.
        pub const Filesystem = struct {
            io: std.Io,
            store: std.Io.Dir,
            faults: ?Faults = null,
            fault: faultio.Link = faultio.none,
            counters: PublishCounters = .{},
            node: [32]u8 = undefined,
            node_len: u8 = 0,
            store_id: [16]u8,

            pub fn init(io: std.Io, store: std.Io.Dir, identity: f.Format) !Filesystem {
                try validIdentity(identity);
                var fs = Filesystem{ .io = io, .store = store, .node_len = @intCast(identity.node.len), .store_id = identity.store_id };
                @memcpy(fs.node[0..identity.node.len], identity.node);
                return fs;
            }
            pub fn pagePath(fs: *const Filesystem, hash: Digest, out: []u8) ![]const u8 {
                const hex = std.fmt.bytesToHex(hash, .lower);
                return std.fmt.bufPrint(out, "log/{s}/index/{s}.page", .{ fs.node[0..fs.node_len], hex });
            }
            fn openDir(fs: *Filesystem, dir: std.Io.Dir, name: []const u8) !std.Io.Dir {
                return dir.openDir(fs.io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.SymLinkLoop, error.NotDir => return error.Corrupt,
                    else => return err,
                };
            }
            fn pages(fs: *Filesystem) !std.Io.Dir {
                const log = try fs.openDir(fs.store, "log");
                defer log.close(fs.io);
                const node = try fs.openDir(log, fs.node[0..fs.node_len]);
                defer node.close(fs.io);
                return fs.openDir(node, "index");
            }
            fn read(ctx: *anyopaque, hash: Digest, out: []u8) !usize {
                const fs: *Filesystem = @ptrCast(@alignCast(ctx));
                fs.counters.page_reads += 1;
                const dir = try fs.pages();
                defer dir.close(fs.io);
                const name = std.fmt.bytesToHex(hash, .lower) ++ ".page";
                const status = try dir.statFile(fs.io, name, .{ .follow_symlinks = false });
                if (status.kind != .file) return error.Corrupt;
                const file = dir.openFile(fs.io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.SymLinkLoop => return error.Corrupt,
                    else => return err,
                };
                defer file.close(fs.io);
                const stat = try file.stat(fs.io);
                if (stat.kind != .file) return error.Corrupt;
                if (stat.size > out.len) return out.len + 1;
                const n = try file.readPositionalAll(fs.io, out[0..@intCast(stat.size)], 0);
                if (n != stat.size) return error.Corrupt;
                return n;
            }
            pub fn reader(fs: *Filesystem) Reader {
                return .{ .context = fs, .read = read };
            }
            fn cut(fs: *Filesystem, kind: Cut, after: bool) !void {
                if (fs.faults) |faults| try faults.visit(faults.context, kind, after);
            }
            fn syncDir(fs: *Filesystem, dir: std.Io.Dir) !void {
                const file = try dir.openFile(fs.io, ".", .{ .allow_directory = true });
                defer file.close(fs.io);
                try fs.cut(.directory_sync, false);
                try faultio.sync(fs.fault, fs.io, file, .directory_sync);
                try fs.cut(.directory_sync, true);
            }
            fn createDir(fs: *Filesystem, dir: std.Io.Dir, name: []const u8) !void {
                try fs.cut(.directory_create, false);
                try faultio.boundary(fs.fault, .parent_create);
                dir.createDir(fs.io, name, .default_dir) catch |err| switch (err) {
                    error.PathAlreadyExists => {},
                    else => return err,
                };
                try fs.cut(.directory_create, true);
            }
            fn prepare(fs: *Filesystem) !void {
                try fs.createDir(fs.store, "log");
                const log = try fs.openDir(fs.store, "log");
                defer log.close(fs.io);
                try fs.syncDir(fs.store);
                try fs.createDir(log, fs.node[0..fs.node_len]);
                const node = try fs.openDir(log, fs.node[0..fs.node_len]);
                defer node.close(fs.io);
                try fs.syncDir(log);
                try fs.createDir(node, "index");
                const index = try fs.openDir(node, "index");
                index.close(fs.io);
                try fs.syncDir(node);
            }
            fn finish(fs: *Filesystem) !void {
                const log = try fs.openDir(fs.store, "log");
                defer log.close(fs.io);
                const node = try fs.openDir(log, fs.node[0..fs.node_len]);
                defer node.close(fs.io);
                const index = try fs.openDir(node, "index");
                defer index.close(fs.io);
                try fs.syncDir(index);
                try fs.syncDir(node);
                try fs.syncDir(log);
                try fs.syncDir(fs.store);
            }
            // Verify an existing digest byte for byte, and sync even a page
            // left by an earlier failed publication. No blind overwrite.
            fn existing(fs: *Filesystem, dir: std.Io.Dir, path: []const u8, bytes: []const u8) !bool {
                const status = dir.statFile(fs.io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound => return false,
                    else => return err,
                };
                if (status.kind != .file) return error.Corrupt;
                fs.counters.page_reads += 1;
                const file = dir.openFile(fs.io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.SymLinkLoop => return error.Corrupt,
                    error.FileNotFound => return false,
                    else => return err,
                };
                defer file.close(fs.io);
                const stat = try file.stat(fs.io);
                if (stat.kind != .file or stat.size != bytes.len) return error.Corrupt;
                var buffer: [512]u8 = undefined;
                var offset: usize = 0;
                while (offset < bytes.len) {
                    const n = @min(buffer.len, bytes.len - offset);
                    if (try file.readPositionalAll(fs.io, buffer[0..n], offset) != n or
                        !std.mem.eql(u8, buffer[0..n], bytes[offset..][0..n])) return error.Corrupt;
                    offset += n;
                }
                try fs.cut(.file_sync, false);
                try faultio.sync(fs.fault, fs.io, file, .file_sync);
                try fs.cut(.file_sync, true);
                fs.counters.existing_verified += 1;
                return true;
            }
            fn install(fs: *Filesystem, hash: Digest, bytes: []const u8) !void {
                const dir = try fs.pages();
                defer dir.close(fs.io);
                const destination = std.fmt.bytesToHex(hash, .lower) ++ ".page";
                if (try fs.existing(dir, destination, bytes)) return;
                var random: [16]u8 = undefined;
                fs.io.random(&random);
                const hex = std.fmt.bytesToHex(random, .lower);
                var temp_path: [112]u8 = undefined;
                const temp = try std.fmt.bufPrint(&temp_path, "private-{s}", .{hex});
                try fs.cut(.private_create, false);
                const file = try dir.createFile(fs.io, temp, .{ .exclusive = true });
                defer file.close(fs.io);
                // Private files can remain after process death; successful or
                // returned-error paths remove only their own unpublished name.
                defer dir.deleteFile(fs.io, temp) catch {};
                try fs.cut(.private_create, true);
                try fs.cut(.write, false);
                try faultio.write(fs.fault, fs.io, file, .page_write, bytes, 0);
                fs.counters.pages_written += 1;
                fs.counters.bytes_written += bytes.len;
                try fs.cut(.write, true);
                try fs.cut(.file_sync, false);
                try faultio.sync(fs.fault, fs.io, file, .file_sync);
                try fs.cut(.file_sync, true);
                try fs.cut(.rename, false);
                faultio.rename(fs.fault, fs.io, dir, temp, destination, true) catch |err| switch (err) {
                    error.PathAlreadyExists => {
                        if (!try fs.existing(dir, destination, bytes)) return error.Corrupt;
                    },
                    else => return err,
                };
                try fs.cut(.rename, true);
            }
        };

        // Encoded frontier buffers avoid a Page-sized decoded row vector at
        // every level. The leaf buffer doubles as the old-path read workspace.
        const Frontier = struct {
            bytes: []u8,
            count: u16 = 0,
            first: u64 = 0,
            last: u64 = 0,
            original: Digest = .{0} ** 32,
        };
        const Builder = struct {
            memory: std.heap.FixedBufferAllocator,
            fs: *Filesystem,
            identity: f.Format,
            front: [16]?Frontier = .{null} ** 16,
            height: u8 = 1,
            read_existing: bool,
            fn header(b: *Builder) usize {
                return 37 + b.identity.node.len;
            }
            fn get(b: *Builder, level: u8) !*Frontier {
                if (level == 0 or level > 16) return error.Corrupt;
                const entry = &b.front[level - 1];
                if (entry.* == null) {
                    const len = if (level == 1 and b.read_existing) f.index_page_bytes else b.header() + (if (level == 1) @as(usize, 66) else 48) * f.index_fanout + 32;
                    entry.* = .{ .bytes = try b.memory.allocator().alloc(u8, len) };
                    const bytes = entry.*.?.bytes;
                    @memcpy(bytes[0..8], "RGRV0002");
                    std.mem.writeInt(u16, bytes[8..10], f.version, .little);
                    std.mem.writeInt(u16, bytes[10..12], @intFromEnum(f.Kind.index_page), .little);
                    var w = Writer{ .bytes = bytes[16..] };
                    w.put(&b.identity.store_id);
                    w.int(u8, 1);
                    w.int(u8, @intCast(b.identity.node.len));
                    w.put(b.identity.node);
                    w.int(u8, level);
                }
                return &entry.*.?;
            }
            fn emit(b: *Builder, level: u8) !Child {
                const p = try b.get(level);
                if (p.count == 0) return error.Corrupt;
                const len = b.header() + @as(usize, p.count) * (if (level == 1) @as(usize, 66) else 48) + 32;
                std.mem.writeInt(u32, p.bytes[12..16], @intCast(len - 48), .little);
                std.mem.writeInt(u16, p.bytes[b.header() - 2 ..][0..2], p.count, .little);
                std.crypto.hash.sha2.Sha256.hash(p.bytes[0 .. len - 32], p.bytes[len - 32 ..][0..32], .{});
                const hash = try f.indexPageDigest(p.bytes[0..len]);
                if (!std.mem.eql(u8, &hash, &p.original)) try b.fs.install(hash, p.bytes[0..len]);
                const child = Child{ .first_seq = p.first, .last_seq = p.last, .digest = hash };
                p.count = 0;
                p.original = .{0} ** 32;
                return child;
            }
            fn push(b: *Builder, level: u8, child: Child) anyerror!void {
                var p = try b.get(level);
                if (p.count == f.index_fanout) {
                    const full = try b.emit(level);
                    try b.push(level + 1, full);
                    p = try b.get(level);
                }
                b.height = @max(b.height, level);
                var w = Writer{ .bytes = p.bytes[b.header() + @as(usize, p.count) * 48 ..] };
                w.int(u64, child.first_seq);
                w.int(u64, child.last_seq);
                w.put(&child.digest);
                if (p.count == 0) p.first = child.first_seq;
                p.last = child.last_seq;
                p.count += 1;
            }
            fn load(b: *Builder, old: f.IndexRoot) !void {
                if (old.height == 0) return;
                b.height = old.height;
                const scratch = (try b.get(1)).bytes;
                var address = old.digest;
                var first: ?u64 = null;
                var last = old.boundary.seq;
                var level = old.height;
                while (level != 0) : (level -= 1) {
                    const n = Filesystem.read(b.fs, address, scratch) catch |err| switch (err) {
                        error.FileNotFound => return error.Corrupt,
                        else => return err,
                    };
                    if (n > scratch.len) return error.Corrupt;
                    const decoded = try decode(scratch[0..n], address, b.identity);
                    if (decoded.level != level or decoded.last() != last or (if (first) |v| decoded.first() != v else false)) return error.Corrupt;
                    const p = try b.get(level);
                    if (level != 1) @memcpy(p.bytes[0..n], scratch[0..n]);
                    p.count = decoded.count;
                    p.first = decoded.first();
                    p.last = decoded.last();
                    p.original = address;
                    if (level == 1) {
                        if (!f.sameBoundary(try decoded.leaves()[decoded.count - 1].boundary(), old.boundary)) return error.Corrupt;
                    } else {
                        const child = decoded.children()[decoded.count - 1];
                        // The rightmost child will be replaced by its extension.
                        p.count -= 1;
                        if (p.count != 0) p.last = decoded.children()[p.count - 1].last_seq;
                        address = child.digest;
                        first = child.first_seq;
                        last = child.last_seq;
                    }
                }
            }
            fn append(b: *Builder, row: Location) !void {
                const p = try b.get(1);
                if (p.count == f.index_fanout) try b.push(2, try b.emit(1));
                var w = Writer{ .bytes = p.bytes[b.header() + @as(usize, p.count) * 66 ..] };
                const boundary = try row.boundary();
                w.int(u64, boundary.seq);
                w.put(&boundary.hash);
                w.int(u32, boundary.segment);
                w.int(u64, boundary.end);
                w.int(u64, row.offset);
                w.int(u32, row.frame_len);
                if (p.count == 0) p.first = row.seq;
                p.last = row.seq;
                p.count += 1;
            }
        };

        /// Append contiguous sequence rows, retaining all old pages. Returns a
        /// durable *candidate*, never writes COMMIT. Caller serializes and owns
        /// rows/root; only a successful return may enter a new COMMIT. Empty
        /// input validates metadata and returns old with no filesystem calls.
        /// Scratch is one bounded allocation, including encoded frontier and
        /// read workspace; no historical vector, cache or batch-sized output.
        /// Allocation/I/O refusal may leave unreachable digest/private files.
        pub fn extend(a: A, fs: *Filesystem, identity: f.Format, old: f.IndexRoot, rows: []const Location) !f.IndexRoot {
            try validIdentity(identity);
            try f.validateIndex(old);
            if (!std.mem.eql(u8, identity.node, fs.node[0..fs.node_len]) or !std.mem.eql(u8, &identity.store_id, &fs.store_id)) return error.Corrupt;
            if (rows.len == 0) return old;
            var previous = old.boundary;
            for (rows) |row| {
                const boundary = try row.boundary();
                if (row.seq != try std.math.add(u64, previous.seq, 1) or row.segment < previous.segment or
                    (row.segment == previous.segment and row.offset < previous.end)) return error.Corrupt;
                previous = boundary;
            }
            const budget = 2 * (@as(usize, old.height) + 1) * f.index_page_bytes;
            // Reserve space within the same bound for frontier descriptors,
            // one transient decoded old page and small I/O/path/hash buffers.
            const overhead = @sizeOf(Builder) + (if (old.height != 0) @sizeOf(Page) else @as(usize, 0)) + 2048;
            const memory = try a.alloc(u8, budget - overhead);
            defer a.free(memory);
            fs.counters.peak_scratch_bytes = @max(fs.counters.peak_scratch_bytes, memory.len + overhead);
            var b = Builder{ .memory = std.heap.FixedBufferAllocator.init(memory), .fs = fs, .identity = identity, .read_existing = old.height != 0 };
            if (old.height != 0) try b.load(old);
            try fs.prepare();
            for (rows) |row| try b.append(row);
            var child = try b.emit(1);
            var level: u8 = 1;
            while (level < b.height) {
                level += 1;
                try b.push(level, child);
                child = try b.emit(level);
            }
            try fs.finish();
            return .{ .digest = child.digest, .boundary = previous, .height = b.height };
        }

        /// A slot holds only a page that `decode` fully verified (digest,
        /// envelope checksum and structure) when its bytes came off disk.
        /// Hits reuse that decode and skip re-hashing; disk bytes never do.
        const Slot = struct { digest: Digest, page: Page, used_at: u64 };
        pub const VerifyCounters = struct { page_verifications: u64 = 0, slot_hits: u64 = 0 };
        pub const Index = struct {
            allocator: A,
            reader: Reader,
            root: f.IndexRoot,
            store_id: [16]u8,
            node: [32]u8,
            node_len: u8,
            slots: []Slot,
            used: usize = 0,
            clock: u64 = 0,
            counters: f.Counters = .{},
            /// Per-Index read-path work: digest verifications of
            /// page bytes and verified-slot hits that skipped re-verification.
            verify: VerifyCounters = .{},

            /// Opening is metadata-only. The first operation verifies the root
            /// and only the visited path; exhaustive history is fsck's job.
            pub fn init(a: A, reader: Reader, identity: f.Format, root: f.IndexRoot, cache_bytes: usize) !Index {
                try validIdentity(identity);
                try f.validateIndex(root);
                if (cache_bytes > f.index_cache_bytes) return error.InvalidCacheBudget;
                var result = Index{ .allocator = a, .reader = reader, .root = root, .store_id = identity.store_id, .node = undefined, .node_len = @intCast(identity.node.len), .slots = try a.alloc(Slot, cache_bytes / @sizeOf(Slot)) };
                @memcpy(result.node[0..identity.node.len], identity.node);
                // Account for the whole allocation, including digest/length and
                // padding, rather than just encoded payload bytes.
                result.counters.peak_cache_bytes = result.cacheBytes();
                return result;
            }
            pub fn deinit(index: *Index) void {
                index.allocator.free(index.slots);
                index.* = undefined;
            }
            pub fn cacheBytes(index: *const Index) usize {
                return index.slots.len * @sizeOf(Slot);
            }
            fn page(index: *Index, digest: Digest, level: u8, first: ?u64, last: u64) !Page {
                index.clock += 1;
                const p = cached: {
                    for (index.slots[0..index.used]) |*slot| {
                        if (std.mem.eql(u8, &slot.digest, &digest)) {
                            slot.used_at = index.clock;
                            index.verify.slot_hits += 1;
                            break :cached slot.page;
                        }
                    }
                    var scratch: [f.index_page_bytes]u8 = undefined;
                    index.counters.index_page_reads = try std.math.add(u64, index.counters.index_page_reads, 1);
                    const len = index.reader.read(index.reader.context, digest, &scratch) catch |err| switch (err) {
                        error.NotFound, error.FileNotFound => return error.Corrupt,
                        else => return err,
                    };
                    if (len > scratch.len) return error.Corrupt;
                    index.verify.page_verifications += 1;
                    const verified = try Self.decode(scratch[0..len], digest, .{ .store_id = index.store_id, .node = index.node[0..index.node_len] });
                    if (index.slots.len != 0) {
                        // Least recently used: the root and interior pages are
                        // touched by every lookup and so stay resident.
                        var victim: usize = index.used;
                        if (index.used == index.slots.len) {
                            victim = 0;
                            for (index.slots, 0..) |slot, i| {
                                if (slot.used_at < index.slots[victim].used_at) victim = i;
                            }
                        } else index.used += 1;
                        index.slots[victim] = .{ .digest = digest, .page = verified, .used_at = index.clock };
                    }
                    break :cached verified;
                };
                // Position checks depend on the path, not the page: run them on hits too.
                if (p.level != level or p.last() != last or (if (first) |n| p.first() != n else false)) return error.Corrupt;
                if (p.level == 1 and p.last() == index.root.boundary.seq) {
                    if (!f.sameBoundary(try p.leaves()[p.count - 1].boundary(), index.root.boundary)) return error.Corrupt;
                }
                return p;
            }
            pub fn lookup(index: *Index, seq: u64) !Location {
                if (seq == 0 or seq > index.root.boundary.seq) return error.NotFound;
                var address = index.root.digest;
                var level = index.root.height;
                var first: ?u64 = null;
                var last = index.root.boundary.seq;
                while (true) {
                    const p = try index.page(address, level, first, last);
                    if (p.level == 1) {
                        const rows = p.leaves();
                        var lo: usize = 0;
                        var hi = rows.len;
                        while (lo < hi) {
                            const mid = lo + (hi - lo) / 2;
                            if (rows[mid].seq < seq) lo = mid + 1 else hi = mid;
                        }
                        if (lo == rows.len or rows[lo].seq != seq) return error.NotFound;
                        return rows[lo];
                    }
                    var found = false;
                    for (p.children()) |child| {
                        if (child.first_seq <= seq and seq <= child.last_seq) {
                            address = child.digest;
                            first = child.first_seq;
                            last = child.last_seq;
                            found = true;
                            break;
                        }
                    }
                    if (!found) return error.NotFound;
                    level -= 1;
                }
            }
            /// Inclusive sequence interval, ascending results, bounded by the
            /// caller's output slice. Gaps are allowed; no cursor arithmetic.
            pub fn range(index: *Index, first: u64, last: u64, out: []Location) !usize {
                if (first > last or out.len == 0 or index.root.height == 0) return 0;
                var count: usize = 0;
                try index.walk(index.root.digest, index.root.height, null, index.root.boundary.seq, first, last, out, &count);
                return count;
            }
            fn walk(index: *Index, address: Digest, level: u8, page_first: ?u64, page_last: u64, first: u64, last: u64, out: []Location, count: *usize) anyerror!void {
                const p = try index.page(address, level, page_first, page_last);
                if (p.level == 1) {
                    for (p.leaves()) |row| {
                        if (row.seq < first) continue;
                        if (row.seq > last or count.* == out.len) break;
                        out[count.*] = row;
                        count.* += 1;
                    }
                } else {
                    for (p.children()) |child| {
                        if (child.last_seq < first) continue;
                        if (child.first_seq > last or count.* == out.len) break;
                        try index.walk(child.digest, level - 1, child.first_seq, child.last_seq, first, last, out, count);
                    }
                }
            }
        };
    };
}
