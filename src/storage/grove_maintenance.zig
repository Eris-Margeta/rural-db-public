//! Offline check and explicit format-2 index rebuild. No normal engine open.
//! Existing owner fence spans preflight, page installation and COMMIT publication.
const std = @import("std");
pub const fsck = @import("grove_fsck.zig");
pub const receipts = fsck.receipts;
pub const frames = fsck.frames;
const publication = @import("grove_commit.zig");
/// ABI 1.7 RS-09 upgrade-copy (shared by the CLI and the C seam).
pub const upgrade = @import("grove_upgrade.zig");
const A = std.mem.Allocator;
const Io = std.Io;
const maintenance = @This();

/// Shared report-to-exit map for the offline tool and embedder ABI adapter.
pub fn checkExit(r: *const fsck.Report) u8 {
    // Certification requires both exhaustive coverage and zero findings.
    if (r.complete and r.clean and r.counts.findings == 0 and r.verdict == .clean) return 0;
    return switch (r.verdict) {
        .corrupt, .unacknowledged => 6,
        else => 3,
    };
}

pub fn Codec(comptime f: type) type {
    return struct {
        pub const meta = publication.Codec(f);
        pub const checker = fsck.Codec(f);
        pub const index = fsck.pages.Codec(f);
        pub const Mode = enum { check, rebuild_index };
        pub const Args = struct { store: []const u8, mode: Mode, apply: bool };
        pub const Cut = enum { directory_create, directory_sync, page_create, page_write, page_sync, page_verify, page_install, generation_check, commit_create, commit_write, commit_sync, commit_install, commit_directory_sync };
        pub const Hook = struct { context: *anyopaque, visit: *const fn (*anyopaque, Cut, bool) anyerror!void };
        pub const Options = struct { hook: ?Hook = null };
        pub const Stats = struct { nodes: u64 = 0, frames: u64 = 0, pages: u64 = 0, commit_replacements: u64 = 0, batch_rows: usize = f.index_fanout };
        pub const Result = struct {
            exit_code: u8,
            json: []u8,
            pub fn deinit(r: Result, a: A) void {
                a.free(r.json);
            }
        };
        pub fn parse(args: []const []const u8) !Args {
            var store: ?[]const u8 = null;
            var mode: ?Mode = null;
            var apply = false;
            var json = false;
            var i: usize = 0;
            while (i < args.len) : (i += 1) {
                const arg = args[i];
                if (std.mem.eql(u8, arg, "--store")) {
                    if (store != null or i + 1 == args.len) return error.Usage;
                    i += 1;
                    if (args[i].len == 0 or std.mem.startsWith(u8, args[i], "--")) return error.Usage;
                    store = args[i];
                } else if (std.mem.eql(u8, arg, "--check") or std.mem.eql(u8, arg, "--rebuild-index")) {
                    if (mode != null) return error.Usage;
                    mode = if (std.mem.eql(u8, arg, "--check")) .check else .rebuild_index;
                } else if (std.mem.eql(u8, arg, "--apply")) {
                    if (apply) return error.Usage;
                    apply = true;
                } else if (std.mem.eql(u8, arg, "--json")) {
                    if (json) return error.Usage;
                    json = true;
                } else return error.Usage;
            }
            if (store == null or mode == null or !json or (apply and mode.? != .rebuild_index)) return error.Usage;
            return .{ .store = store.?, .mode = mode.?, .apply = apply };
        }
        pub const checkExit = maintenance.checkExit;
        pub fn errorExit(err: anyerror) u8 {
            return switch (err) {
                error.Usage => 2,
                error.Corrupt, error.IdentityMismatch, error.LengthOverflow, error.SymLinkLoop, error.NotDir, error.IsDir, error.PendingRecovery, error.GenerationChanged => 6,
                else => 3,
            };
        }
        fn refusal(a: A, err: anyerror) !Result {
            return .{ .exit_code = errorExit(err), .json = try std.json.Stringify.valueAlloc(a, .{ .schema_version = 1, .operation_status = "refused", .error_name = @errorName(err), .complete = false, .clean = false, .whole_store_verified = false }, .{}) };
        }
        /// Resolve every store-path component without following symlinks.
        pub fn openStore(io: Io, path: []const u8) !Io.Dir {
            if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.Usage;
            var dir = try Io.Dir.cwd().openDir(io, if (std.fs.path.isAbsolute(path)) "/" else ".", .{ .iterate = true, .follow_symlinks = false });
            errdefer dir.close(io);
            var parts = std.mem.tokenizeScalar(u8, path, '/');
            while (parts.next()) |part| {
                const next = try dir.openDir(io, part, .{ .iterate = true, .follow_symlinks = false });
                dir.close(io);
                dir = next;
            }
            return dir;
        }
        fn directory(io: Io, dir: Io.Dir, name: []const u8) !Io.Dir {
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
        fn cut(options: Options, kind: Cut, after: bool) !void {
            if (options.hook) |h| try h.visit(h.context, kind, after);
        }
        fn sync(io: Io, dir: Io.Dir, options: Options, kind: Cut) !void {
            try cut(options, kind, false);
            try meta.syncDir(io, dir);
            try cut(options, kind, true);
        }
        // Reject pending recovery/application/arena intents conservatively. This
        // tool cannot prove settlement; it never invokes recovery concurrently.
        fn inventory(io: Io, dir: Io.Dir, depth: usize) !void {
            if (depth > 64) return error.Corrupt;
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (depth == 0 and std.mem.eql(u8, entry.name, ".embedder")) {
                    if (entry.kind != .directory) return error.Corrupt;
                    continue;
                }
                if (entry.kind == .directory) {
                    const child = try directory(io, dir, entry.name);
                    defer child.close(io);
                    try inventory(io, child, depth + 1);
                } else if (entry.kind != .file) return error.Corrupt;
                if (std.mem.endsWith(u8, entry.name, ".intent") or std.mem.endsWith(u8, entry.name, ".next") or std.mem.endsWith(u8, entry.name, ".tmp") or std.mem.startsWith(u8, entry.name, "private-")) return error.PendingRecovery;
            }
        }
        fn readMarker(a: A, io: Io, store: Io.Dir) !f.Format {
            const file = regular(io, store, "FORMAT") catch |err| switch (err) {
                error.FileNotFound => return error.LegacyStore,
                else => return err,
            };
            defer file.close(io);
            const bytes = try meta.read(a, io, store, "FORMAT");
            defer a.free(bytes);
            return f.decodeFormat(a, bytes);
        }
        fn heads(a: A, io: Io, log: Io.Dir) !void {
            const file = regular(io, log, "heads.bin") catch |err| switch (err) {
                error.FileNotFound => return error.Corrupt,
                else => return err,
            };
            defer file.close(io);
            const size = (try file.stat(io)).size;
            if (size > receipts.heads_journal.max_base_bytes) return error.Corrupt;
            const bytes = try a.alloc(u8, @intCast(size));
            defer a.free(bytes);
            if (try file.readPositionalAll(io, bytes, 0) != size) return error.Corrupt;
            const hj = receipts.heads_journal;
            const journal = hj.readOptional(a, io, log, hj.journal_name, hj.max_journal_bytes) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return error.Corrupt,
            };
            defer if (journal) |j| a.free(j);
            var value = hj.materialize(a, bytes, journal) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return error.Corrupt,
            };
            defer value.deinit();
        }
        const Node = struct { commit: f.Commit };
        fn unchanged(a: A, io: Io, dir: Io.Dir, original: f.Commit) !void {
            const current = try meta.load(a, io, dir, .{ .store_id = original.store_id, .node = original.node });
            defer current.deinit(a);
            if (!f.checkpointMatches(original, current) or !std.meta.eql(original.index, current.index)) return error.GenerationChanged;
        }
        /// Streams source frames independently of the published index, with one
        /// bounded frame buffer. A sink consumes locations only after validation.
        fn scan(io: Io, dir: Io.Dir, c: f.Commit, sink: ?*Builder) !u64 {
            var actual: f.Boundary = .{};
            var buffer: [frames.header_size + f.max_receipt]u8 = undefined;
            for (1..@as(usize, c.head.segment) + 1) |seg| {
                var namebuf: [14]u8 = undefined;
                const name = try std.fmt.bufPrint(&namebuf, "seg-{d:0>6}.log", .{seg});
                const file = regular(io, dir, name) catch |err| {
                    if (c.head.seq == 0 and seg == 1 and err == error.FileNotFound) break;
                    if (err == error.FileNotFound) return error.Corrupt;
                    return err;
                };
                defer file.close(io);
                const size = (try file.stat(io)).size;
                const end = if (seg == c.head.segment) c.head.end else size;
                if (size > end) return error.PendingRecovery;
                if (size < end or (end == 0 and c.head.seq != 0)) return error.Corrupt;
                var offset: u64 = 0;
                while (offset < end) {
                    if (end - offset < frames.header_size or try file.readPositionalAll(io, buffer[0..frames.header_size], offset) != frames.header_size) return error.Corrupt;
                    const header = frames.inspectHeader(buffer[0..frames.header_size], f.max_receipt) catch return error.Corrupt;
                    const len = frames.header_size + header.payload_length;
                    if (len > end - offset or try file.readPositionalAll(io, buffer[frames.header_size..len], offset + frames.header_size) != header.payload_length) return error.Corrupt;
                    const framed = frames.decode(buffer[0..len], f.max_receipt) catch return error.Corrupt;
                    const decoded = receipts.decode(framed.frame.payload) catch return error.Corrupt;
                    const rec = decoded.receipt;
                    if (framed.frame.kind != .transaction or framed.frame.sequence != rec.seq or decoded.consumed != framed.frame.payload.len or rec.seq > c.head.seq or !receipts.v1.verifyNext(c.node, actual.seq, actual.hash, rec) or !fsck.canonicalBody(rec.body)) return error.Corrupt;
                    const row = index.Location{ .seq = rec.seq, .segment = @intCast(seg), .offset = offset, .frame_len = @intCast(len), .receipt_hash = rec.hash };
                    actual = try row.boundary();
                    if (actual.seq == c.index.boundary.seq and !f.sameBoundary(actual, c.index.boundary)) return error.Corrupt;
                    if (sink) |b| try b.append(row);
                    offset += len;
                }
            }
            if (!f.sameBoundary(actual, c.head)) return error.Corrupt;
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (!std.mem.startsWith(u8, entry.name, "seg-")) continue;
                if (entry.kind != .file or entry.name.len != 14 or !std.mem.endsWith(u8, entry.name, ".log")) return error.Corrupt;
                for (entry.name[4..10]) |ch| if (!std.ascii.isDigit(ch)) return error.Corrupt;
                const seg = std.fmt.parseInt(u32, entry.name[4..10], 10) catch return error.Corrupt;
                if (seg == 0) return error.Corrupt;
                if (seg > c.head.segment) return error.PendingRecovery;
            }
            return actual.seq;
        }
        // Bounded frontier; existing page/COMMIT codecs define all disk bytes.
        // The normal immutable-page publisher is deliberately not weakened.
        const Builder = struct {
            a: A,
            io: Io,
            dir: Io.Dir,
            identity: f.Format,
            options: Options,
            stats: *Stats,
            leaves: [f.index_fanout]index.Location = undefined,
            count: usize = 0,
            children: [16][f.index_fanout]index.Child = undefined,
            counts: [16]usize = .{0} ** 16,
            last: f.Boundary = .{},
            fn install(b: *Builder, bytes: []const u8) !index.Digest {
                const digest = try f.indexPageDigest(bytes);
                _ = try index.decode(bytes, digest, b.identity);
                var random: [16]u8 = undefined;
                b.io.random(&random);
                const temp = "rebuild-" ++ std.fmt.bytesToHex(random, .lower) ++ ".stage";
                try cut(b.options, .page_create, false);
                const file = try b.dir.createFile(b.io, temp, .{ .exclusive = true, .read = true, .permissions = .fromMode(0o600) });
                defer file.close(b.io);
                // Staging is unreachable on failure, including process death.
                // No cleanup mutates a damaged/published digest or other files.
                try cut(b.options, .page_create, true);
                try cut(b.options, .page_write, false);
                try file.writePositionalAll(b.io, bytes, 0);
                try cut(b.options, .page_write, true);
                try cut(b.options, .page_sync, false);
                try file.sync(b.io);
                try cut(b.options, .page_sync, true);
                try cut(b.options, .page_verify, false);
                var buffer: [f.index_page_bytes]u8 = undefined;
                if ((try file.stat(b.io)).size != bytes.len or try file.readPositionalAll(b.io, buffer[0..bytes.len], 0) != bytes.len or !std.mem.eql(u8, buffer[0..bytes.len], bytes)) return error.Corrupt;
                _ = try index.decode(buffer[0..bytes.len], digest, b.identity);
                try cut(b.options, .page_verify, true);
                const destination = std.fmt.bytesToHex(digest, .lower) ++ ".page";
                const status = b.dir.statFile(b.io, destination, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound => null,
                    else => return err,
                };
                if (status) |st| if (st.kind != .file) return error.Corrupt;
                try cut(b.options, .page_install, false);
                // Explicit offline repair alone permits atomic replacement of a
                // damaged regular file at its expected, freshly verified digest.
                try b.dir.rename(temp, b.dir, destination, b.io);
                try cut(b.options, .page_install, true);
                try sync(b.io, b.dir, b.options, .directory_sync);
                b.stats.pages += 1;
                return digest;
            }
            fn emitLeaf(b: *Builder) !index.Child {
                const bytes = try index.encodeLeaf(b.a, b.identity, b.leaves[0..b.count]);
                defer b.a.free(bytes);
                const child = index.Child{ .first_seq = b.leaves[0].seq, .last_seq = b.leaves[b.count - 1].seq, .digest = try b.install(bytes) };
                b.count = 0;
                return child;
            }
            fn emit(b: *Builder, level: usize) !index.Child {
                const rows = b.children[level - 1][0..b.counts[level - 1]];
                const bytes = try index.encodeInterior(b.a, b.identity, @intCast(level), rows);
                defer b.a.free(bytes);
                const child = index.Child{ .first_seq = rows[0].first_seq, .last_seq = rows[rows.len - 1].last_seq, .digest = try b.install(bytes) };
                b.counts[level - 1] = 0;
                return child;
            }
            fn push(b: *Builder, level: usize, child: index.Child) anyerror!void {
                if (level > 16) return error.Corrupt;
                if (b.counts[level - 1] == f.index_fanout) try b.push(level + 1, try b.emit(level));
                b.children[level - 1][b.counts[level - 1]] = child;
                b.counts[level - 1] += 1;
            }
            fn append(b: *Builder, row: index.Location) !void {
                if (b.count == f.index_fanout) try b.push(2, try b.emitLeaf());
                b.leaves[b.count] = row;
                b.count += 1;
                b.last = try row.boundary();
            }
            fn finish(b: *Builder) !f.IndexRoot {
                if (b.count == 0) return .{};
                var child = try b.emitLeaf();
                var level: usize = 1;
                while (level < 16) {
                    var higher = false;
                    for (b.counts[level..]) |n| if (n != 0) {
                        higher = true;
                        break;
                    };
                    if (!higher) return .{ .digest = child.digest, .boundary = b.last, .height = @intCast(level) };
                    level += 1;
                    try b.push(level, child);
                    child = try b.emit(level);
                }
                return .{ .digest = child.digest, .boundary = b.last, .height = 16 };
            }
        };
        fn publish(a: A, io: Io, dir: Io.Dir, original: f.Commit, root: f.IndexRoot, options: Options, stats: *Stats) !void {
            var next = original;
            next.generation = std.math.add(u64, original.generation, 1) catch return error.Corrupt;
            next.index = root;
            const bytes = try f.encodeCommitSlot(a, next);
            defer a.free(bytes);
            try cut(options, .generation_check, false);
            try unchanged(a, io, dir, original);
            try cut(options, .generation_check, true);
            const selected = try meta.select(a, io, dir, .{ .store_id = original.store_id, .node = original.node }) orelse return error.Corrupt;
            defer selected.value.deinit(a);
            const target = if (std.mem.eql(u8, selected.name, "COMMIT.A")) "COMMIT.B" else "COMMIT.A";
            try cut(options, .commit_create, false);
            const file = try meta.openSlot(io, dir, target, bytes.len);
            defer file.close(io);
            try cut(options, .commit_create, true);
            try cut(options, .commit_write, false);
            try file.writePositionalAll(io, bytes, 0);
            try cut(options, .commit_write, true);
            try cut(options, .commit_sync, false);
            try file.sync(io);
            try cut(options, .commit_sync, true);
            // Legacy install cut retained after the slot's durability barrier.
            try cut(options, .commit_install, false);
            stats.commit_replacements += 1;
            try cut(options, .commit_install, true);
            try sync(io, dir, options, .commit_directory_sync);
        }
        /// All nodes are preflighted before the first write. A later failure may
        /// leave already rebuilt nodes and unreachable pages, never a new head.
        pub fn rebuild(a: A, io: Io, store: Io.Dir, apply: bool, options: Options) !Stats {
            const lock = regular(io, store, "LOCK") catch |err| switch (err) {
                error.FileNotFound => return error.LockUnavailable,
                else => return err,
            };
            defer lock.close(io);
            if ((try lock.stat(io)).nlink != 1 or !try lock.tryLock(io, .exclusive)) return error.LockUnavailable;
            defer lock.unlock(io);
            const marker = try readMarker(a, io, store);
            defer marker.deinit(a);
            // A caller can supply a path-only directory handle on Linux.
            // Acquire our own enumerable handle with an independent offset.
            {
                const root = try directory(io, store, ".");
                defer root.close(io);
                try inventory(io, root, 0);
            }
            const log = try directory(io, store, "log");
            defer log.close(io);
            try heads(a, io, log);
            var nodes: std.ArrayList(Node) = .empty;
            defer {
                for (nodes.items) |n| n.commit.deinit(a);
                nodes.deinit(a);
            }
            var it = log.iterate();
            var found_local = false;
            var stats: Stats = .{};
            while (try it.next(io)) |entry| {
                if (entry.kind != .directory) continue;
                f.validateNode(entry.name) catch return error.Corrupt;
                if (nodes.items.len == 1024) return error.TooManyNodes;
                const dir = try directory(io, log, entry.name);
                defer dir.close(io);
                const c = try meta.load(a, io, dir, .{ .store_id = marker.store_id, .node = entry.name });
                errdefer c.deinit(a);
                _ = std.math.add(u64, c.generation, 1) catch return error.Corrupt;
                stats.frames += try scan(io, dir, c, null);
                try nodes.append(a, .{ .commit = c });
                if (std.mem.eql(u8, marker.node, c.node)) found_local = true;
            }
            if (!found_local) return error.Corrupt;
            std.mem.sort(Node, nodes.items, {}, struct {
                fn less(_: void, x: Node, y: Node) bool {
                    return std.mem.order(u8, x.commit.node, y.commit.node) == .lt;
                }
            }.less);
            stats.nodes = nodes.items.len;
            if (!apply) return stats;
            for (nodes.items) |n| {
                const dir = try directory(io, log, n.commit.node);
                defer dir.close(io);
                try unchanged(a, io, dir, n.commit);
                try cut(options, .directory_create, false);
                dir.createDir(io, "index", .default_dir) catch |err| switch (err) {
                    error.PathAlreadyExists => {},
                    else => return err,
                };
                try cut(options, .directory_create, true);
                const pages_dir = try directory(io, dir, "index");
                defer pages_dir.close(io);
                try sync(io, dir, options, .directory_sync);
                var builder = Builder{ .a = a, .io = io, .dir = pages_dir, .identity = .{ .store_id = marker.store_id, .node = n.commit.node }, .options = options, .stats = &stats };
                _ = try scan(io, dir, n.commit, &builder);
                const root = try builder.finish();
                try sync(io, pages_dir, options, .directory_sync);
                try publish(a, io, dir, n.commit, root, options, &stats);
            }
            return stats;
        }
        fn execute(a: A, io: Io, args: Args) !Result {
            const store = try openStore(io, args.store);
            defer store.close(io);
            if (args.mode == .check) {
                var report = try checker.check(a, io, store, .{});
                defer report.deinit();
                return .{ .exit_code = maintenance.checkExit(&report), .json = try report.json(a) };
            }
            const stats = try rebuild(a, io, store, args.apply, .{});
            return .{ .exit_code = 0, .json = try std.json.Stringify.valueAlloc(a, .{ .schema_version = 1, .operation = "rebuild_index", .operation_status = if (args.apply) "rebuilt" else "planned", .whole_store_verified = false, .complete = false, .clean = false, .stats = stats }, .{}) };
        }
        pub fn run(a: A, io: Io, args: []const []const u8) !Result {
            const parsed = parse(args) catch |err| return refusal(a, err);
            return execute(a, io, parsed) catch |err| return refusal(a, err);
        }
    };
}
