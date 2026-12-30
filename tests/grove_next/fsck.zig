//! Offline fsck fixtures use independent on-disk bytes, never normal engine open.
const std = @import("std");
const s = @import("subject");
const f = @import("grove_format");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const S = s.Codec(f);
const ix = S.index;
const at = "2026-11-04T00:00:00Z";
const id = f.Format{ .store_id = .{1} ** 16, .node = "local" };

test "offline CLI and ABI exit maps agree for every verdict" {
    // The fsck target only imports the checker and format. Compile a small
    // integration harness with the ABI module to exercise both real maps
    // without changing the build graph or duplicating their implementations.
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try write(tmp.dir, "options.zig", "pub const grove_v1 = true;\n");
    try write(tmp.dir, "exit_maps.zig",
        \\const std = @import("std");
        \\const abi = @import("abi");
        \\const maintenance = abi.maintenance;
        \\test "offline exit map agreement" {
        \\    inline for (@typeInfo(maintenance.fsck.Verdict).@"enum".fields) |field| {
        \\        const verdict: maintenance.fsck.Verdict = @enumFromInt(field.value);
        \\        for ([_]bool{ false, true }) |complete| {
        \\            for ([_]bool{ false, true }) |clean| {
        \\                for ([_]u64{ 0, 1 }) |findings| {
        \\                    var report: maintenance.fsck.Report = .{
        \\                        .allocator = std.testing.allocator,
        \\                        .limit = 0,
        \\                        .verdict = verdict,
        \\                        .complete = complete,
        \\                        .clean = clean,
        \\                        .counts = .{ .findings = findings },
        \\                    };
        \\                    defer report.deinit();
        \\                    const expected_cli: u8 = switch (verdict) {
        \\                        .clean => if (complete and clean and findings == 0) 0 else 3,
        \\                        .corrupt, .unacknowledged => 6,
        \\                        else => 3,
        \\                    };
        \\                    const cli = maintenance.checkExit(&report);
        \\                    try std.testing.expectEqual(expected_cli, cli);
        \\                    const expected_abi: i32 = switch (cli) {
        \\                        0 => 0,
        \\                        3 => 8,
        \\                        6 => 10,
        \\                        else => unreachable,
        \\                    };
        \\                    try std.testing.expectEqual(expected_abi, abi.fsckCode(&report));
        \\                }
        \\            }
        \\        }
        \\    }
        \\}
        \\
    );
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    const root_arg = try std.fmt.allocPrint(a, "-Mroot={s}/exit_maps.zig", .{path});
    defer a.free(root_arg);
    const options_arg = try std.fmt.allocPrint(a, "-Mgrove_build={s}/options.zig", .{path});
    defer a.free(options_arg);
    const result = try std.process.run(a, io, .{ .argv = &.{
        "zig",        "test",   "-lc",   "--test-filter", "offline exit map agreement",
        "--dep",     "abi",            root_arg, "--dep", "grove_build",   "-Mabi=src/grove_abi.zig",
        options_arg,
    } });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    if (!std.meta.eql(result.term, std.process.Child.Term{ .exited = 0 })) {
        std.debug.print("exit map integration failed:\n{s}\n{s}\n", .{ result.stdout, result.stderr });
    }
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, result.term);
}

fn write(dir: std.Io.Dir, path: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, path, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
}
fn read(dir: std.Io.Dir, path: []const u8) ![]u8 {
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    const size = (try file.stat(io)).size;
    const out = try a.alloc(u8, @intCast(size));
    errdefer a.free(out);
    try t.expectEqual(out.len, try file.readPositionalAll(io, out, 0));
    return out;
}
fn marker(dir: std.Io.Dir, identity: f.Format) !void {
    const bytes = try f.encodeFormat(a, identity);
    defer a.free(bytes);
    try write(dir, "FORMAT", bytes);
}
fn putCommit(dir: std.Io.Dir, c: f.Commit) !void {
    const bytes = try f.encodeCommitSlot(a, c);
    defer a.free(bytes);
    var buf: [96]u8 = undefined;
    try write(dir, try std.fmt.bufPrint(&buf, "log/{s}/COMMIT.A", .{c.node}), bytes);
}
fn loadCommit(dir: std.Io.Dir) !f.Commit {
    const node = try dir.openDir(io, "log/local", .{});
    defer node.close(io);
    return S.meta.load(a, io, node, id);
}
fn fixture(dir: std.Io.Dir, n: usize, checkpoint: usize) !void {
    try write(dir, "LOCK", "");
    try marker(dir, id);
    try dir.createDirPath(io, "log");
    try write(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    try stream(dir, "local", n, checkpoint);
}
fn stream(dir: std.Io.Dir, node: []const u8, n: usize, checkpoint: usize) !void {
    var buf: [128]u8 = undefined;
    try dir.createDirPath(io, try std.fmt.bufPrint(&buf, "log/{s}", .{node}));
    const rows = try a.alloc(ix.Location, n);
    defer a.free(rows);
    var b: f.Boundary = .{};
    var file: ?std.Io.File = null;
    defer if (file) |v| v.close(io);
    for (0..n) |i| {
        const segment: u32 = @intCast(i / 1500 + 1);
        if (file == null or segment != b.segment) {
            if (file) |v| v.close(io);
            file = null;
            const path = try std.fmt.bufPrint(&buf, "log/{s}/seg-{d:0>6}.log", .{ node, segment });
            file = try dir.createFile(io, path, .{});
            b.end = 0;
            b.segment = segment;
        }
        const r = s.receipts.Receipt{ .seq = i + 1, .prev = b.hash, .hash = try s.receipts.v1.chainHash(a, node, i + 1, b.hash, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
        const payload = try s.receipts.encode(a, r);
        defer a.free(payload);
        const bytes = try s.frames.encode(a, .{ .kind = .transaction, .sequence = r.seq, .payload = payload }, f.max_receipt);
        defer a.free(bytes);
        try file.?.writePositionalAll(io, bytes, b.end);
        rows[i] = .{ .seq = r.seq, .receipt_hash = r.hash, .segment = segment, .offset = b.end, .frame_len = @intCast(bytes.len) };
        b = try rows[i].boundary();
    }
    var fs = try ix.Filesystem.init(io, dir, .{ .store_id = id.store_id, .node = node });
    const root = try ix.extend(a, &fs, .{ .store_id = id.store_id, .node = node }, .{}, rows[0..checkpoint]);
    try putCommit(dir, .{ .store_id = id.store_id, .node = node, .generation = 1, .head = b, .index = root });
}

// Full sorted name/type/size/content manifest; symlink target bytes are hashed,
// never their referent. Manifest construction runs outside the guarded check.
fn manifest(dir: std.Io.Dir) ![32]u8 {
    var paths: std.ArrayList([]const u8) = .empty;
    defer {
        for (paths.items) |p| a.free(p);
        paths.deinit(a);
    }
    var walker = try dir.walk(a);
    defer walker.deinit();
    while (try walker.next(io)) |entry| try paths.append(a, try a.dupe(u8, entry.path));
    std.mem.sort([]const u8, paths.items, {}, struct {
        fn less(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.less);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    for (paths.items) |path| {
        const stat = try dir.statFile(io, path, .{ .follow_symlinks = false });
        h.update(path);
        var header: [17]u8 = .{0} ** 17;
        header[0] = @intFromEnum(stat.kind);
        std.mem.writeInt(u64, header[1..9], stat.size, .little);
        std.mem.writeInt(u64, header[9..17], path.len, .little);
        h.update(&header);
        if (stat.kind == .file) {
            const bytes = try read(dir, path);
            defer a.free(bytes);
            h.update(bytes);
        } else if (stat.kind == .sym_link) {
            var buffer: [4096]u8 = undefined;
            h.update(buffer[0..try dir.readLink(io, path, &buffer)]);
        }
    }
    return h.finalResult();
}

// Preserve original Io userdata for every unwrapped read, close and lock call.
// Any forbidden call increments the counter and refuses before storage mutation.
const Guard = struct {
    var mutations: usize = 0;
    var fail_read: bool = false;
    var fail_page_open: bool = false;
    /// Page opens that still succeed; every later one is refused. Null: no limit.
    var page_opens_left: ?usize = null;
    var embedder_accesses: usize = 0;
    // The checker owns `.embedder/.rural/` only (docs/c-interface.md, "New in 1.8"). It may open `.embedder` itself,
    // without following a link and without listing it, to ask for `.rural`. Anything else in there is foreign.
    var embedder: ?std.Io.Dir.Handle = null;
    fn foreign(dir: std.Io.Dir, path: []const u8) bool {
        if (std.mem.indexOf(u8, path, ".embedder") != null) return true;
        return embedder != null and dir.handle == embedder.? and !std.mem.eql(u8, path, ".rural");
    }
    fn closeDirs(ctx: ?*anyopaque, dirs: []const std.Io.Dir) void {
        for (dirs) |dir| if (embedder != null and dir.handle == embedder.?) {
            embedder = null;
        };
        io.vtable.dirClose(ctx, dirs);
    }
    fn list(ctx: ?*anyopaque, reader: *std.Io.Dir.Reader, entries: []std.Io.Dir.Entry) std.Io.Dir.Reader.Error!usize {
        if (embedder != null and reader.dir.handle == embedder.?) {
            embedder_accesses += 1;
            return error.AccessDenied;
        }
        return io.vtable.dirRead(ctx, reader, entries);
    }
    fn openDir(ctx: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenOptions) std.Io.Dir.OpenError!std.Io.Dir {
        if (std.mem.eql(u8, path, ".embedder") and !options.follow_symlinks and !options.iterate) {
            const opened = try io.vtable.dirOpenDir(ctx, dir, path, options);
            embedder = opened.handle;
            return opened;
        }
        if (foreign(dir, path)) {
            embedder_accesses += 1;
            return error.AccessDenied;
        }
        return io.vtable.dirOpenDir(ctx, dir, path, options);
    }
    fn stat(ctx: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.StatFileOptions) std.Io.Dir.StatFileError!std.Io.File.Stat {
        if (foreign(dir, path)) {
            embedder_accesses += 1;
            return error.AccessDenied;
        }
        return io.vtable.dirStatFile(ctx, dir, path, options);
    }
    fn create(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
        mutations += 1;
        return error.AccessDenied;
    }
    fn atomic(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.CreateFileAtomicOptions) std.Io.Dir.CreateFileAtomicError!std.Io.File.Atomic {
        mutations += 1;
        return error.AccessDenied;
    }
    fn mkdir(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.Permissions) std.Io.Dir.CreateDirError!void {
        mutations += 1;
        return error.AccessDenied;
    }
    fn mkdirPath(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.Permissions) std.Io.Dir.CreateDirPathError!std.Io.Dir.CreatePathStatus {
        mutations += 1;
        return error.AccessDenied;
    }
    fn mkdirOpen(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.Permissions, _: std.Io.Dir.OpenOptions) std.Io.Dir.CreateDirPathOpenError!std.Io.Dir {
        mutations += 1;
        return error.AccessDenied;
    }
    fn open(ctx: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        if (foreign(dir, path)) {
            embedder_accesses += 1;
            return error.AccessDenied;
        }
        if (options.mode != .read_only) {
            mutations += 1;
            return error.AccessDenied;
        }
        if (std.mem.endsWith(u8, path, ".page")) {
            if (fail_page_open) return error.AccessDenied;
            if (page_opens_left) |left| {
                if (left == 0) return error.AccessDenied;
                page_opens_left = left - 1;
            }
        }
        return io.vtable.dirOpenFile(ctx, dir, path, options);
    }
    fn rename(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir, _: []const u8) std.Io.Dir.RenameError!void {
        mutations += 1;
        return error.AccessDenied;
    }
    fn renamePreserve(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir, _: []const u8) std.Io.Dir.RenamePreserveError!void {
        mutations += 1;
        return error.AccessDenied;
    }
    fn unlink(_: ?*anyopaque, _: std.Io.Dir, _: []const u8) std.Io.Dir.DeleteFileError!void {
        mutations += 1;
        return error.AccessDenied;
    }
    fn rmdir(_: ?*anyopaque, _: std.Io.Dir, _: []const u8) std.Io.Dir.DeleteDirError!void {
        mutations += 1;
        return error.AccessDenied;
    }
    fn writeAt(_: ?*anyopaque, _: std.Io.File, _: []const u8, _: []const []const u8, _: usize, _: u64) std.Io.File.WritePositionalError!usize {
        mutations += 1;
        return error.AccessDenied;
    }
    fn truncate(_: ?*anyopaque, _: std.Io.File, _: u64) std.Io.File.SetLengthError!void {
        mutations += 1;
        return error.AccessDenied;
    }
    fn sync(_: ?*anyopaque, _: std.Io.File) std.Io.File.SyncError!void {
        mutations += 1;
        return error.InputOutput;
    }
    fn readAt(ctx: ?*anyopaque, file: std.Io.File, data: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
        if (fail_read) return error.InputOutput;
        return io.vtable.fileReadPositional(ctx, file, data, offset);
    }
    fn writeStream(_: ?*anyopaque, _: std.Io.File, _: []const u8, _: *std.Io.File.Reader, _: std.Io.Limit) std.Io.File.Writer.WriteFileError!usize {
        mutations += 1;
        return error.AccessDenied;
    }
    fn writePositional(_: ?*anyopaque, _: std.Io.File, _: []const u8, _: *std.Io.File.Reader, _: std.Io.Limit, _: u64) std.Io.File.WriteFilePositionalError!usize {
        mutations += 1;
        return error.AccessDenied;
    }
    fn operate(ctx: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        if (op == .file_write_streaming) {
            mutations += 1;
            return .{ .file_write_streaming = error.AccessDenied };
        }
        return io.vtable.operate(ctx, op);
    }
    fn table() std.Io.VTable {
        var v = io.vtable.*;
        v.dirCreateFile = create;
        v.dirCreateFileAtomic = atomic;
        v.dirCreateDir = mkdir;
        v.dirCreateDirPath = mkdirPath;
        v.dirCreateDirPathOpen = mkdirOpen;
        v.dirOpenFile = open;
        v.dirOpenDir = openDir;
        v.dirStatFile = stat;
        v.dirClose = closeDirs;
        v.dirRead = list;
        v.dirRename = rename;
        v.dirRenamePreserve = renamePreserve;
        v.dirDeleteFile = unlink;
        v.dirDeleteDir = rmdir;
        v.fileWritePositional = writeAt;
        v.fileSetLength = truncate;
        v.fileSync = sync;
        v.fileReadPositional = readAt;
        v.fileWriteFileStreaming = writeStream;
        v.fileWriteFilePositional = writePositional;
        v.operate = operate;
        return v;
    }
};
var checks: usize = 0;
fn check(dir: std.Io.Dir, limit: usize, label: []const u8) !s.Report {
    return checkAllocated(a, dir, limit, label);
}
fn checkAllocated(allocator: std.mem.Allocator, dir: std.Io.Dir, limit: usize, label: []const u8) !s.Report {
    const before = try manifest(dir);
    const v = Guard.table();
    Guard.mutations = 0;
    var report = try S.check(allocator, .{ .userdata = io.userdata, .vtable = &v }, dir, .{ .report_limit = limit });
    errdefer report.deinit();
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    const after = try manifest(dir);
    try t.expectEqualSlices(u8, &before, &after);
    try t.expectEqual(report.complete and report.counts.findings == report.counts.warnings, report.clean);
    checks += 1;
    std.debug.print("manifest {s} limit={d} before={s} after={s} mutations={d} findings={d} verdict={s}\n", .{ label, limit, std.fmt.bytesToHex(before, .lower), std.fmt.bytesToHex(after, .lower), Guard.mutations, report.counts.findings, @tagName(report.verdict) });
    return report;
}

const Bad = enum {
    format_missing,
    format_legacy,
    format_unknown,
    format_magic,
    format_checksum,
    heads_missing,
    heads_checksum,
    heads_order,
    heads_duplicate,
    commit_missing,
    commit_checksum,
    commit_identity,
    commit_node,
    commit_head,
    segment_gap,
    segment_short,
    frame_magic,
    frame_checksum,
    frame_sequence,
    receipt_sequence,
    receipt_hash,
    receipt_prev,
    payload_noncanonical,
    index_missing,
    index_hash,
    index_location,
    index_boundary,
    index_level,
    symlink_format,
    symlink_heads,
    symlink_commit,
    symlink_segment,
    symlink_index,
    symlink_log,
    symlink_node,
    tail_complete,
    tail_partial,
    tail_roll,
    orphan_temp,
};
fn corruptFrame(dir: std.Io.Dir, kind: Bad) !void {
    const path = "log/local/seg-000001.log";
    const bytes = try read(dir, path);
    defer a.free(bytes);
    const framed = try s.frames.decode(bytes, f.max_receipt);
    const raw = try s.receipts.decode(framed.frame.payload);
    var r = raw.receipt;
    switch (kind) {
        .frame_magic => bytes[0] ^= 1,
        .frame_checksum => bytes[32] ^= 1,
        .frame_sequence => {
            std.mem.writeInt(u64, bytes[16..24], 2, .little);
            var sum = s.frames.PayloadChecksum.start(bytes[0..32]);
            sum.update(bytes[64..]);
            @memcpy(bytes[32..64], &sum.finish());
        },
        else => {
            switch (kind) {
                .receipt_sequence => r.seq = 2,
                .receipt_hash => r.hash[2] ^= 1,
                .receipt_prev => r.prev[2] ^= 1,
                .payload_noncanonical => {
                    r.body = "{\"z\":1,\"a\":2}";
                    r.hash = try s.receipts.v1.chainHash(a, "local", r.seq, r.prev, r.kind, r.at, r.body);
                },
                else => unreachable,
            }
            const payload = try s.receipts.encode(a, r);
            defer a.free(payload);
            const new = try s.frames.encode(a, .{ .kind = .transaction, .sequence = r.seq, .payload = payload }, f.max_receipt);
            defer a.free(new);
            try write(dir, path, new);
            if (kind == .payload_noncanonical) {
                var c = try loadCommit(dir);
                defer c.deinit(a);
                c.head.hash = r.hash;
                c.head.end = new.len;
                c.index = .{};
                try putCommit(dir, c);
            }
            return;
        },
    }
    try write(dir, path, bytes);
}
fn bad(kind: Bad) !void {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    const c = try loadCommit(tmp.dir);
    defer c.deinit(a);
    var fs = try ix.Filesystem.init(io, tmp.dir, id);
    var pagebuf: [112]u8 = undefined;
    const pagepath = try fs.pagePath(c.index.digest, &pagebuf);
    switch (kind) {
        .format_missing => try tmp.dir.deleteFile(io, "FORMAT"),
        .format_legacy => try write(tmp.dir, "FORMAT", "legacy"),
        .format_unknown, .format_magic, .format_checksum => {
            const bytes = try read(tmp.dir, "FORMAT");
            defer a.free(bytes);
            switch (kind) {
                .format_unknown => std.mem.writeInt(u16, bytes[8..10], 99, .little),
                .format_magic => bytes[0] ^= 1,
                else => bytes[bytes.len - 1] ^= 1,
            }
            try write(tmp.dir, "FORMAT", bytes);
        },
        .heads_missing => try tmp.dir.deleteFile(io, "log/heads.bin"),
        .heads_checksum => try write(tmp.dir, "log/heads.bin", &(.{0} ** 40)),
        .heads_order, .heads_duplicate => {
            var bytes: [114]u8 = undefined;
            @memcpy(bytes[0..8], "RHEADS02");
            var pos: usize = 8;
            for ([_]u8{ 'z', if (kind == .heads_order) 'a' else 'z' }) |key| {
                std.mem.writeInt(u16, bytes[pos..][0..2], 1, .little);
                bytes[pos + 2] = key;
                @memcpy(bytes[pos + 3 ..][0..34], &f.genesis);
                pos += 37;
            }
            std.crypto.hash.sha2.Sha256.hash(bytes[0..pos], bytes[pos..][0..32], .{});
            try write(tmp.dir, "log/heads.bin", &bytes);
        },
        .commit_missing => try tmp.dir.deleteFile(io, "log/local/COMMIT.A"),
        .commit_checksum => try write(tmp.dir, "log/local/COMMIT.A", "broken"),
        .commit_identity, .commit_node, .commit_head => {
            var changed = c;
            switch (kind) {
                .commit_identity => changed.store_id = .{2} ** 16,
                .commit_node => changed.node = "other",
                else => {
                    changed.head.hash[2] ^= 1;
                    changed.index = .{};
                },
            }
            const bytes = try f.encodeCommitSlot(a, changed);
            defer a.free(bytes);
            try write(tmp.dir, "log/local/COMMIT.A", bytes);
        },
        .segment_gap => try tmp.dir.deleteFile(io, "log/local/seg-000001.log"),
        .segment_short => try write(tmp.dir, "log/local/seg-000001.log", "short"),
        .frame_magic, .frame_checksum, .frame_sequence, .receipt_sequence, .receipt_hash, .receipt_prev, .payload_noncanonical => try corruptFrame(tmp.dir, kind),
        .index_missing => try tmp.dir.deleteFile(io, pagepath),
        .index_hash => try write(tmp.dir, pagepath, "damaged page"),
        .index_location, .index_boundary, .index_level => {
            const row = ix.Location{ .seq = 1, .segment = 1, .offset = if (kind == .index_location) 1 else 0, .frame_len = @intCast(c.head.end), .receipt_hash = c.head.hash };
            const bytes = try ix.encodeLeaf(a, id, &.{row});
            defer a.free(bytes);
            const hash = try f.indexPageDigest(bytes);
            var changed = c;
            changed.index.digest = hash;
            if (kind == .index_boundary) {
                changed.index.boundary.hash[2] ^= 1;
                changed.head.hash = changed.index.boundary.hash;
            }
            if (kind == .index_level) changed.index.height = 2;
            var pathbuf: [112]u8 = undefined;
            try write(tmp.dir, try fs.pagePath(hash, &pathbuf), bytes);
            try putCommit(tmp.dir, changed);
        },
        .symlink_format, .symlink_heads, .symlink_commit, .symlink_segment, .symlink_index => {
            const path: []const u8 = switch (kind) {
                .symlink_format => "FORMAT",
                .symlink_heads => "log/heads.bin",
                .symlink_commit => "log/local/COMMIT.A",
                .symlink_segment => "log/local/seg-000001.log",
                else => pagepath,
            };
            try tmp.dir.rename(path, tmp.dir, "saved", io);
            // Absolute /tmp is a deliberate outside referent. Never followed.
            try tmp.dir.symLink(io, "/tmp", path, .{});
        },
        .symlink_log, .symlink_node => {
            const path = if (kind == .symlink_log) "log" else "log/local";
            try tmp.dir.rename(path, tmp.dir, "saved", io);
            try tmp.dir.symLink(io, "/tmp", path, .{ .is_directory = true });
        },
        .tail_complete, .tail_partial => {
            const bytes = try read(tmp.dir, "log/local/seg-000001.log");
            defer a.free(bytes);
            const file = try tmp.dir.openFile(io, "log/local/seg-000001.log", .{ .mode = .read_write });
            defer file.close(io);
            const r = s.receipts.Receipt{ .seq = 2, .prev = c.head.hash, .hash = try s.receipts.v1.chainHash(a, "local", 2, c.head.hash, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
            const payload = try s.receipts.encode(a, r);
            defer a.free(payload);
            const next = try s.frames.encode(a, .{ .kind = .transaction, .sequence = 2, .payload = payload }, f.max_receipt);
            defer a.free(next);
            try file.writePositionalAll(io, if (kind == .tail_complete) next else next[0..7], bytes.len);
        },
        .tail_roll => try write(tmp.dir, "log/local/seg-000002.log", ""),
        .orphan_temp => {
            try write(tmp.dir, "log/local/COMMIT-abandoned.next", "orphan");
            try write(tmp.dir, "log/local/index/private-abandoned", "orphan page");
        },
    }
    var report = try check(tmp.dir, 1, @tagName(kind));
    defer report.deinit();
    try t.expect(report.counts.findings > 0);
    try t.expect(report.first_failure != null);
    try t.expect(report.verdict != .incomplete);
    try t.expectEqual(@as(u64, 0), report.counts.io_failures);
    if (kind == .tail_complete or kind == .tail_partial or kind == .tail_roll or kind == .orphan_temp) try t.expectEqual(s.Verdict.unacknowledged, report.verdict);
}

test "negative FORMAT missing" {
    try bad(.format_missing);
}
test "negative FORMAT legacy" {
    try bad(.format_legacy);
}
test "negative FORMAT unknown version" {
    try bad(.format_unknown);
}
test "negative FORMAT magic" {
    try bad(.format_magic);
}
test "negative FORMAT checksum" {
    try bad(.format_checksum);
}
test "negative heads missing" {
    try bad(.heads_missing);
}
test "negative heads checksum" {
    try bad(.heads_checksum);
}
test "negative heads ordering" {
    try bad(.heads_order);
}
test "negative heads duplicate key" {
    try bad(.heads_duplicate);
}
test "negative COMMIT missing" {
    try bad(.commit_missing);
}
test "negative COMMIT checksum" {
    try bad(.commit_checksum);
}
test "negative COMMIT store identity" {
    try bad(.commit_identity);
}
test "negative COMMIT node identity" {
    try bad(.commit_node);
}
test "negative COMMIT head chain mismatch" {
    try bad(.commit_head);
}
test "negative segment gap" {
    try bad(.segment_gap);
}
test "negative committed segment short" {
    try bad(.segment_short);
}
test "negative frame magic" {
    try bad(.frame_magic);
}
test "negative frame checksum" {
    try bad(.frame_checksum);
}
test "negative frame sequence" {
    try bad(.frame_sequence);
}
test "negative receipt sequence" {
    try bad(.receipt_sequence);
}
test "negative receipt hash" {
    try bad(.receipt_hash);
}
test "negative receipt predecessor" {
    try bad(.receipt_prev);
}
test "negative hash valid noncanonical payload" {
    try bad(.payload_noncanonical);
}
test "negative index missing" {
    try bad(.index_missing);
}
test "negative index digest" {
    try bad(.index_hash);
}
test "negative index location" {
    try bad(.index_location);
}
test "negative index boundary hash" {
    try bad(.index_boundary);
}
test "negative index level" {
    try bad(.index_level);
}
test "negative FORMAT symlink" {
    try bad(.symlink_format);
}
test "negative heads symlink" {
    try bad(.symlink_heads);
}
test "negative COMMIT symlink" {
    try bad(.symlink_commit);
}
test "negative segment symlink" {
    try bad(.symlink_segment);
}
test "negative index symlink" {
    try bad(.symlink_index);
}
test "negative log symlink" {
    try bad(.symlink_log);
}
test "negative node symlink" {
    try bad(.symlink_node);
}
test "negative unacknowledged complete frame" {
    try bad(.tail_complete);
}
test "negative unacknowledged partial frame" {
    try bad(.tail_partial);
}
test "negative unacknowledged empty roll" {
    try bad(.tail_roll);
}
test "negative orphan metadata and page temps" {
    try bad(.orphan_temp);
}

// RK-06b (design note ONE-APPEND 3.4): pack segments belong to KV stores only; a format-2
// store never gets `arena/packs/`, and `rural-grove-fsck --check` does not read them. A format-2 arena
// that has one is not clean: fsck names `arena/packs` and changes nothing (the check guard counts no
// mutation).
test "negative format-2 arena with a KV pack directory is not clean" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    try tmp.dir.createDirPath(io, "arena/packs");
    var header: [64]u8 = @splat(0);
    @memcpy(header[0..8], "RPKS0001");
    try write(tmp.dir, "arena/packs/000000.pack", &header);
    var report = try check(tmp.dir, 16, "rk06b-packs");
    defer report.deinit();
    try t.expect(report.verdict != .clean);
    try t.expect(report.counts.findings > 0);
    try t.expectEqual(@as(u64, 0), report.counts.io_failures);
    try t.expect(std.mem.startsWith(u8, report.first_failure.?.path, "arena/packs"));
    std.debug.print("\nRK-06b grove fsck on arena/packs: verdict={t} first_failure={s} ({s})\n", .{ report.verdict, report.first_failure.?.path, report.first_failure.?.invariant });
}

test "valid empty and populated stores receive complete clean verdicts" {
    for ([_]usize{ 0, 3 }) |n| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, n, n);
        var report = try check(tmp.dir, 128, if (n == 0) "empty" else "populated");
        defer report.deinit();
        try t.expectEqual(@as(u64, 0), report.counts.findings);
        try t.expectEqual(s.Verdict.clean, report.verdict);
        try t.expect(report.coverage.format and report.coverage.heads and report.coverage.commits and report.coverage.receipts and report.coverage.index);
        try t.expect(report.coverage.blobs and report.coverage.sealed_redaction_relations and report.coverage.supplied_tree_roots and report.coverage.recovery_proof_anchoring);
        const json = try report.json(a);
        defer a.free(json);
        const parsed = try std.json.parseFromSlice(std.json.Value, a, json, .{});
        defer parsed.deinit();
        try t.expectEqual(true, parsed.value.object.get("complete").?.bool);
        try t.expectEqualStrings("clean", parsed.value.object.get("verdict").?.string);
    }
}
test "clean JSON reports truncate commit slots independently of findings" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const name = "store\n\x1b\"";
    try tmp.dir.createDir(io, name, .default_dir);
    const store = try tmp.dir.openDir(io, name, .{ .iterate = true });
    defer store.close(io);
    try fixture21(store);

    const Result = struct {
        complete: bool,
        clean: bool,
        verdict: s.Verdict,
        coverage: s.Coverage,
        counts: struct { nodes: u64, commit_slots: u64, findings: u64 },
        commit_slots: []const s.Slot,
        commit_slots_truncated: bool,
        findings: []const s.Finding,
        findings_truncated: bool,
        first_failure: ?s.Finding,
    };
    for ([_]usize{ 0, 1 }, [_]usize{ 0, 2 }) |limit, retained| {
        var report = try check(store, limit, "clean-slot-retention");
        defer report.deinit();
        const json = try report.json(a);
        defer a.free(json);
        const parsed = try std.json.parseFromSlice(Result, a, json, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        const result = parsed.value;
        try t.expect(result.complete and result.clean);
        try t.expectEqual(s.Verdict.clean, result.verdict);
        inline for (std.meta.fields(s.Coverage)) |field| try t.expect(@field(result.coverage, field.name));
        try t.expectEqual(1, result.counts.nodes);
        try t.expectEqual(2, result.counts.commit_slots);
        try t.expectEqual(retained, result.commit_slots.len);
        try t.expectEqual(limit == 0, result.commit_slots_truncated);
        if (limit == 1) {
            for (result.commit_slots, [_][]const u8{ "log/local/COMMIT.A", "log/local/COMMIT.B" }) |slot, path| {
                try t.expect(std.mem.eql(u8, path, slot.path));
                try t.expectEqual(s.SlotState.valid, slot.state);
            }
        }
        try t.expectEqual(0, result.counts.findings);
        try t.expectEqual(0, result.findings.len);
        try t.expect(!result.findings_truncated);
        try t.expect(result.first_failure == null);
    }
}
test "report limit one and zero retain total findings and first failure" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    try write(tmp.dir, "a.tmp", "a");
    try write(tmp.dir, "b.tmp", "b");
    try write(tmp.dir, "log/local/seg-000002.log", "");
    for ([_]usize{ 0, 1, 128 }) |limit| {
        var report = try check(tmp.dir, limit, "report-limits");
        defer report.deinit();
        try t.expectEqual(@as(u64, 3), report.counts.findings);
        try t.expectEqual(@min(limit, 3), report.findings.items.len);
        try t.expectEqual(s.Verdict.unacknowledged, report.verdict);
        try t.expect(report.first_failure != null);
    }
}
test "existing live owner lock and absent owner lock refuse without creation" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    const lock = try tmp.dir.openFile(io, "LOCK", .{});
    defer lock.close(io);
    try t.expect(try lock.tryLock(io, .exclusive));
    var live = try check(tmp.dir, 1, "live-lock");
    defer live.deinit();
    try t.expectEqual(s.Verdict.refused, live.verdict);
    try t.expectEqual(@as(u64, 0), live.counts.committed_frames);
    lock.unlock(io);
    try tmp.dir.deleteFile(io, "LOCK");
    var absent = try check(tmp.dir, 1, "absent-lock");
    defer absent.deinit();
    try t.expectEqual(s.Verdict.refused, absent.verdict);
}
test "I/O refusal is distinct from corruption and cannot be clean" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    Guard.fail_read = true;
    defer Guard.fail_read = false;
    var report = try check(tmp.dir, 1, "format-io-failure");
    defer report.deinit();
    try t.expectEqual(s.Verdict.io_error, report.verdict);
    try t.expectEqual(@as(u64, 1), report.counts.io_failures);
    try t.expectEqual(@as(u64, 0), report.counts.corruptions);
}
test "12000 committed receipts across two nodes eight segments and all reachable pages" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 6000, 5998);
    try stream(tmp.dir, "peer", 6000, 5998);
    var report = try check(tmp.dir, 1, "large-12000");
    defer report.deinit();
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expectEqual(@as(u64, 12000), report.counts.committed_frames);
    try t.expectEqual(@as(u64, 11996), report.counts.index_rows);
    try t.expectEqual(@as(u64, 96), report.counts.index_pages);
    try t.expectEqual(@as(u64, 8), report.counts.segments);
    // Damage first historic frame, far behind both valid checkpoints.
    const file = try tmp.dir.openFile(io, "log/local/seg-000001.log", .{ .mode = .read_write });
    defer file.close(io);
    try file.writePositionalAll(io, "!", 64);
    var damaged = try check(tmp.dir, 1, "large-historic-damage");
    defer damaged.deinit();
    try t.expectEqual(s.Verdict.corrupt, damaged.verdict);
    try t.expectEqual(@as(u64, 12000), damaged.counts.committed_frames);
    try t.expectEqual(@as(u64, 96), damaged.counts.index_pages);
    try t.expect(std.mem.endsWith(u8, damaged.first_failure.?.path, "seg-000001.log"));
    try t.expectEqual(@as(?u64, 0), damaged.first_failure.?.offset);
    std.debug.print("fsck large: frames={d} pages={d} rows={d} segments={d} frame_scratch={d} traversal={d} cache={d} history={d}; historic damage refused; manifests unchanged\n", .{ report.counts.committed_frames, report.counts.index_pages, report.counts.index_rows, report.counts.segments, report.scratch.frame_bytes, report.scratch.traversal_bytes, report.scratch.cache_bytes, report.scratch.resident_history_rows });
}
test "scratch and cache do not grow with receipt count" {
    var scratch: ?s.Scratch = null;
    var base_bytes: ?usize = null;
    var base_calls: usize = 0;
    for ([_]usize{ 1, 1000, 10000 }) |n| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, n, n);
        var counter = t.FailingAllocator.init(a, .{});
        var report = try checkAllocated(counter.allocator(), tmp.dir, 1, "scratch-scaling");
        defer report.deinit();
        // The only heap that grows is the set of reachable page digests: bounded
        // by the pages of the tree (128 receipts each), never by the receipts.
        // allocated_bytes sums every doubling of the set, not its peak.
        const index_pages: usize = @intCast(report.counts.index_pages);
        if (base_bytes) |base| {
            try t.expect(counter.allocated_bytes <= base + 192 * index_pages);
            try t.expect(counter.allocations <= base_calls + std.math.log2_int_ceil(usize, index_pages));
        } else {
            base_bytes = counter.allocated_bytes;
            base_calls = counter.allocations;
        }
        std.debug.print("fsck allocation scaling: receipts={d} pages={d} allocated_bytes={d} allocations={d} history=0\n", .{ n, index_pages, counter.allocated_bytes, counter.allocations });
        try t.expectEqual(@as(u64, 0), report.counts.findings);
        if (scratch) |prev| try t.expectEqualDeep(prev, report.scratch) else scratch = report.scratch;
        try t.expectEqual(@as(usize, 0), report.scratch.resident_history_rows);
        try t.expect(report.scratch.cache_bytes <= f.index_cache_bytes);
    }
}
test "canonical bodies enforce all GROVE JSON rules without heap history" {
    for ([_][]const u8{ "{}", "{\"a\":[true,false,null,-9007199254740991,9007199254740991]}", "{\"a\":\"é/\\u0000\\b\\t\\n\\f\\r\\\\\\\"\"}" }) |bytes| try t.expect(s.canonicalBody(bytes));
    for ([_][]const u8{ "[]", "{ }", "{\"z\":0,\"a\":1}", "{\"a\":1,\"a\":2}", "{\"A\":1}", "{\"a\":-0}", "{\"a\":01}", "{\"a\":1.0}", "{\"a\":1e0}", "{\"a\":9007199254740992}", "{\"a\":\"\\/\"}", "{\"a\":\"\\u000a\"}", "{\"a\":\"\\u001F\"}", "{\"a\":\"\\u0061\"}", "{\"a\":\"\xff\"}", "{\"a\":true,}", "{\"a\":[1,]}", "{}x" }) |bytes| try t.expect(!s.canonicalBody(bytes));
    var deep: [400]u8 = undefined;
    for ([_]usize{ 63, 64 }) |depth| {
        @memcpy(deep[0..5], "{\"a\":");
        @memset(deep[5..][0..depth], '[');
        deep[5 + depth] = '0';
        @memset(deep[6 + depth ..][0..depth], ']');
        deep[6 + 2 * depth] = '}';
        try t.expectEqual(depth == 63, s.canonicalBody(deep[0 .. 7 + 2 * depth]));
    }
}

test "index reader I/O error stays I/O with valid metadata and frames" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    Guard.fail_page_open = true;
    defer Guard.fail_page_open = false;
    var report = try check(tmp.dir, 1, "index-io-failure");
    defer report.deinit();
    try t.expectEqual(s.Verdict.io_error, report.verdict);
    try t.expectEqual(@as(u64, 1), report.counts.io_failures);
    try t.expectEqual(@as(u64, 0), report.counts.corruptions);
    try t.expectEqual(@as(u64, 3), report.counts.committed_frames);
}

test "valid checkpoint root cannot hide damaged historic child page" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 10000, 10000);
    const c = try loadCommit(tmp.dir);
    defer c.deinit(a);
    var fs = try ix.Filesystem.init(io, tmp.dir, id);
    var buf: [112]u8 = undefined;
    const path = try fs.pagePath(c.index.digest, &buf);
    const bytes = try read(tmp.dir, path);
    defer a.free(bytes);
    const root = try ix.decode(bytes, c.index.digest, id);
    try t.expectEqual(@as(u8, 2), root.level);
    // Neither the root bytes nor COMMIT are touched.
    var childbuf: [112]u8 = undefined;
    const childpath = try fs.pagePath(root.children()[0].digest, &childbuf);
    try write(tmp.dir, childpath, "damaged historic child");
    var report = try check(tmp.dir, 1, "historic-index-child");
    defer report.deinit();
    try t.expectEqual(s.Verdict.corrupt, report.verdict);
    try t.expectEqual(@as(u64, 10000), report.counts.committed_frames);
    try t.expectEqualStrings(childpath, report.first_failure.?.path);
}

test "interior range gaps and leaf sequence holes refuse" {
    for ([_]bool{ false, true }) |interior| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 3, 3);
        var c = try loadCommit(tmp.dir);
        defer c.deinit(a);
        var fs = try ix.Filesystem.init(io, tmp.dir, id);
        const len: u32 = @intCast(c.head.end / 3);
        const row = ix.Location{ .seq = 3, .segment = 1, .offset = 2 * len, .frame_len = len, .receipt_hash = c.head.hash };
        const leaf = try ix.encodeLeaf(a, id, &.{row});
        defer a.free(leaf);
        const digest = try f.indexPageDigest(leaf);
        var buf: [112]u8 = undefined;
        try write(tmp.dir, try fs.pagePath(digest, &buf), leaf);
        c.index.digest = digest;
        c.index.height = 1;
        if (interior) {
            const segment = try read(tmp.dir, "log/local/seg-000001.log");
            defer a.free(segment);
            const first = try s.frames.decode(segment, f.max_receipt);
            const receipt = try s.receipts.decode(first.frame.payload);
            const firstrow = ix.Location{ .seq = 1, .segment = 1, .offset = 0, .frame_len = len, .receipt_hash = receipt.receipt.hash };
            const firstleaf = try ix.encodeLeaf(a, id, &.{firstrow});
            defer a.free(firstleaf);
            const firstdigest = try f.indexPageDigest(firstleaf);
            try write(tmp.dir, try fs.pagePath(firstdigest, &buf), firstleaf);
            const bytes = try ix.encodeInterior(a, id, 2, &.{ .{ .first_seq = 1, .last_seq = 1, .digest = firstdigest }, .{ .first_seq = 3, .last_seq = 3, .digest = digest } });
            defer a.free(bytes);
            c.index.digest = try f.indexPageDigest(bytes);
            c.index.height = 2;
            try write(tmp.dir, try fs.pagePath(c.index.digest, &buf), bytes);
        }
        try putCommit(tmp.dir, c);
        var report = try check(tmp.dir, 1, if (interior) "index-interior-gap" else "index-leaf-hole");
        defer report.deinit();
        try t.expectEqual(s.Verdict.corrupt, report.verdict);
    }
}

test "real middle segment gap and complete or partial rolled tails" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3001, 3001);
    try tmp.dir.deleteFile(io, "log/local/seg-000002.log");
    var report = try check(tmp.dir, 1, "middle-segment-gap");
    defer report.deinit();
    try t.expectEqual(s.Verdict.corrupt, report.verdict);
    try t.expectEqualStrings("log/local/seg-000002.log", report.first_failure.?.path);
    for ([_][]const u8{ "short", "RURALWAL" }) |tail| {
        var tailtmp = t.tmpDir(.{ .iterate = true });
        defer tailtmp.cleanup();
        try fixture(tailtmp.dir, 1, 1);
        const bytes = try read(tailtmp.dir, "log/local/seg-000001.log");
        defer a.free(bytes);
        try write(tailtmp.dir, "log/local/seg-000002.log", if (tail.len == 5) tail else bytes);
        var pending = try check(tailtmp.dir, 1, if (tail.len == 5) "partial-roll" else "complete-roll");
        defer pending.deinit();
        try t.expectEqual(s.Verdict.unacknowledged, pending.verdict);
        try t.expectEqual(@as(u64, 1), pending.counts.committed_frames);
    }
}

var allocation_attempts: usize = 0;
var allocation_refusals: usize = 0;
fn allocationCheck(allocator: std.mem.Allocator, dir: std.Io.Dir) !void {
    const before = try manifest(dir);
    const v = Guard.table();
    Guard.mutations = 0;
    allocation_attempts += 1;
    const result = S.check(allocator, .{ .userdata = io.userdata, .vtable = &v }, dir, .{ .report_limit = 1 });
    var report = result catch |err| {
        const after = try manifest(dir);
        try t.expectEqualSlices(u8, &before, &after);
        try t.expectEqual(@as(usize, 0), Guard.mutations);
        if (err == error.OutOfMemory) allocation_refusals += 1;
        std.debug.print("allocation-manifest attempt={d} before={s} after={s} mutations={d} outcome={s}\n", .{ allocation_attempts, std.fmt.bytesToHex(before, .lower), std.fmt.bytesToHex(after, .lower), Guard.mutations, @errorName(err) });
        return err;
    };
    defer report.deinit();
    const after = try manifest(dir);
    try t.expectEqualSlices(u8, &before, &after);
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    try t.expectEqual(@as(u64, 2), report.counts.findings);
    std.debug.print("allocation-manifest attempt={d} before={s} after={s} mutations={d} outcome=report\n", .{ allocation_attempts, std.fmt.bytesToHex(before, .lower), std.fmt.bytesToHex(after, .lower), Guard.mutations });
}
test "all report and decoder allocation failures remain read only and owned" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    try write(tmp.dir, "x.tmp", "x");
    try write(tmp.dir, "y.tmp", "y");
    allocation_attempts = 0;
    allocation_refusals = 0;
    try t.checkAllAllocationFailures(a, allocationCheck, .{tmp.dir});
    try t.expectEqual(allocation_refusals + 1, allocation_attempts);
    std.debug.print("fsck allocations: attempts={d} failures={d} successful=1; manifests unchanged; mutations=0\n", .{ allocation_attempts, allocation_refusals });
}

test "guard negative controls catch create write rename unlink truncate and sync" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try write(tmp.dir, "x", "x");
    const file = try tmp.dir.openFile(io, "x", .{ .mode = .read_write });
    defer file.close(io);
    const before = try manifest(tmp.dir);
    const v = Guard.table();
    const guarded = std.Io{ .userdata = io.userdata, .vtable = &v };
    Guard.mutations = 0;
    try t.expectError(error.AccessDenied, tmp.dir.createFile(guarded, "new", .{}));
    try t.expectError(error.AccessDenied, file.writePositionalAll(guarded, "z", 0));
    try t.expectError(error.AccessDenied, tmp.dir.rename("x", tmp.dir, "y", guarded));
    try t.expectError(error.AccessDenied, tmp.dir.deleteFile(guarded, "x"));
    try t.expectError(error.AccessDenied, file.setLength(guarded, 0));
    try t.expectError(error.InputOutput, file.sync(guarded));
    try t.expectEqual(@as(usize, 6), Guard.mutations);
    const after = try manifest(tmp.dir);
    try t.expectEqualSlices(u8, &before, &after);
}

test "checksummed index source location and hash mismatches behind valid final boundary" {
    for ([_]bool{ false, true }) |hash_mismatch| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 3, 3);
        var c = try loadCommit(tmp.dir);
        defer c.deinit(a);
        var fs = try ix.Filesystem.init(io, tmp.dir, id);
        var buf: [112]u8 = undefined;
        const bytes = try read(tmp.dir, try fs.pagePath(c.index.digest, &buf));
        defer a.free(bytes);
        var page = try ix.decode(bytes, c.index.digest, id);
        var rows: [3]ix.Location = undefined;
        @memcpy(&rows, page.leaves());
        if (hash_mismatch) rows[0].receipt_hash[2] ^= 1 else {
            rows[0].offset += 1;
            rows[0].frame_len -= 1;
        }
        const changed = try ix.encodeLeaf(a, id, &rows);
        defer a.free(changed);
        c.index.digest = try f.indexPageDigest(changed);
        try write(tmp.dir, try fs.pagePath(c.index.digest, &buf), changed);
        try putCommit(tmp.dir, c);
        var report = try check(tmp.dir, 1, if (hash_mismatch) "index-source-hash" else "index-source-location");
        defer report.deinit();
        try t.expectEqual(s.Verdict.corrupt, report.verdict);
        try t.expectEqualStrings("index location/hash differs from source frame", report.first_failure.?.invariant);
        try t.expectEqual(@as(u64, 3), report.counts.committed_frames);
        try t.expectEqual(@as(u64, 3), report.counts.index_rows);
    }
}

test "page store and node identity binding checked independently of digest" {
    for ([_]bool{ false, true }) |wrong_node| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 1, 1);
        var c = try loadCommit(tmp.dir);
        defer c.deinit(a);
        const row = ix.Location{ .seq = 1, .receipt_hash = c.head.hash, .segment = 1, .offset = 0, .frame_len = @intCast(c.head.end) };
        const identity = f.Format{ .store_id = if (wrong_node) id.store_id else .{2} ** 16, .node = if (wrong_node) "peer" else "local" };
        const bytes = try ix.encodeLeaf(a, identity, &.{row});
        defer a.free(bytes);
        c.index.digest = try f.indexPageDigest(bytes);
        var fs = try ix.Filesystem.init(io, tmp.dir, id);
        var buf: [112]u8 = undefined;
        try write(tmp.dir, try fs.pagePath(c.index.digest, &buf), bytes);
        try putCommit(tmp.dir, c);
        var report = try check(tmp.dir, 1, if (wrong_node) "page-node-identity" else "page-store-identity");
        defer report.deinit();
        try t.expectEqual(s.Verdict.corrupt, report.verdict);
    }
}
test "fsck selects slots by generation and refuses ambiguous or legacy authority" {
    for (0..6) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 3, 3);
        var c = try loadCommit(tmp.dir);
        defer c.deinit(a);
        c.generation += 1;
        const bytes = try f.encodeCommitSlot(a, c);
        defer a.free(bytes);
        try write(tmp.dir, "log/local/COMMIT.B", bytes);
        switch (case) {
            0 => try write(tmp.dir, "log/local/COMMIT.A", "torn"),
            1 => { // Highest generation in A, lower in B.
                try putCommit(tmp.dir, c);
                c.generation -= 1;
                const older = try f.encodeCommitSlot(a, c);
                defer a.free(older);
                try write(tmp.dir, "log/local/COMMIT.B", older);
            },
            2 => try write(tmp.dir, "log/local/COMMIT.A", bytes),
            3 => try write(tmp.dir, "log/local/COMMIT", "legacy"),
            4 => {
                c.store_id = .{2} ** 16;
                const foreign = try f.encodeCommitSlot(a, c);
                defer a.free(foreign);
                try write(tmp.dir, "log/local/COMMIT.B", foreign);
            },
            5 => {
                try write(tmp.dir, "log/local/COMMIT.A", "bad");
                try write(tmp.dir, "log/local/COMMIT.B", "bad");
            },
            else => unreachable,
        }
        const before = try manifest(tmp.dir);
        var report = try check(tmp.dir, 128, "slot-pair");
        defer report.deinit();
        try t.expectEqual(if (case == 1) s.Verdict.clean else s.Verdict.corrupt, report.verdict);
        try t.expectEqualDeep(before, try manifest(tmp.dir));
        std.debug.print("R-02c fsck pair case={d} verdict={s} mutations=0\n", .{ case, @tagName(report.verdict) });
    }
}

const ch = s.chunk;
fn object(dir: std.Io.Dir, bytes: []const u8) !f.Address {
    const hash = ch.address(bytes);
    const hex = std.fmt.bytesToHex(hash, .lower);
    var buf: [100]u8 = undefined;
    try dir.createDirPath(io, try std.fmt.bufPrint(&buf, "arena/{s}", .{hex[4..6]}));
    try write(dir, try std.fmt.bufPrint(&buf, "arena/{s}/{s}", .{ hex[4..6], hex }), bytes);
    return hash ++ .{ 0, 0 };
}
fn fixture21(dir: std.Io.Dir) !void {
    try fixture(dir, 1, 1);
    const rosetta = try f.encodeRosetta(a, "RURAL FORMAT 2.1 ROSETTA\nfixture\n");
    defer a.free(rosetta);
    const pin = try object(dir, rosetta);
    // A real, minimal datum payload, with empty UTF-8 version/toolchain texts.
    var payload: [16 + 1 + 32 + 1 + 36 + 36 + 64 + 3309]u8 = .{0} ** (16 + 1 + 32 + 1 + 36 + 36 + 64 + 3309);
    payload[0..16].* = id.store_id;
    payload[50..86].* = pin;
    payload[86..122].* = pin;
    const decoder = try f.encodeDecoderEnvelope(a, &payload);
    defer a.free(decoder);
    try marker(dir, .{ .store_id = id.store_id, .node = id.node, .rosetta = pin, .decoder = try object(dir, decoder) });
    var c = try loadCommit(dir);
    defer c.deinit(a);
    c.generation = 2;
    const bytes = try f.encodeCommitSlot(a, c);
    defer a.free(bytes);
    try write(dir, "log/local/COMMIT.B", bytes);
}
fn chunkFixture(dir: std.Io.Dir, bytes: []const u8) !ch.Hash {
    const built = try ch.build(a, bytes);
    defer a.free(built.outboard);
    const name = ch.path(built.hash);
    var buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&buf, "arena/{s}", .{name});
    try dir.createDirPath(io, path);
    const chunkdir = try dir.openDir(io, path, .{});
    defer chunkdir.close(io);
    const n = if (bytes.len == 0) 1 else (bytes.len - 1) / ch.group_size + 1;
    for (0..n) |i| {
        const start = @min(i * ch.group_size, bytes.len);
        try write(chunkdir, &(try ch.groupName(i)), bytes[start..@min(start + ch.group_size, bytes.len)]);
    }
    const root = try ch.encodeRoot(a, id.store_id, built.hash, bytes.len, 0, built.outboard);
    defer a.free(root);
    try write(chunkdir, "root", root);
    return built.hash;
}
fn oneFinding(report: s.Report, invariant: []const u8) !void {
    try t.expectEqual(@as(u64, 1), report.counts.findings);
    try t.expectEqual(s.Verdict.corrupt, report.verdict);
    try t.expectEqualStrings(invariant, report.first_failure.?.invariant);
}

test "2.1 clean slots chunks and FORMAT objects have zero findings and owned JSON" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    _ = try chunkFixture(tmp.dir, "small chunked object");
    _ = try chunkFixture(tmp.dir, "");
    var report = try check(tmp.dir, 128, "2.1-clean");
    defer report.deinit();
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expectEqual(@as(u64, 2), report.counts.chunked_blobs);
    try t.expectEqual(@as(u64, 2), report.counts.chunk_groups);
    try t.expectEqual(@as(u64, 2), report.counts.format_objects);
    try t.expect(report.coverage.chunked_blobs and report.coverage.format_objects);
    try t.expectEqual(@as(usize, 2), report.slots.items.len);
    try t.expectEqual(@as(?u64, 1), report.slots.items[0].generation);
    try t.expectEqual(@as(?u64, 2), report.slots.items[1].generation);
    try t.expect(!report.slots.items[0].selected and report.slots.items[1].selected);
    const json = try report.json(a);
    defer a.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, json, .{});
    defer parsed.deinit();
    const slots = parsed.value.object.get("commit_slots").?.array.items;
    try t.expectEqual(@as(usize, 2), slots.len);
    try t.expect(slots[1].object.get("selected").?.bool);
    try t.expectEqualStrings("valid", slots[0].object.get("state").?.string);
}

test "2.1 torn slot A valid B and both torn each have one named finding" {
    for ([_]bool{ false, true }) |both| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        try write(tmp.dir, "log/local/COMMIT.A", "torn");
        if (both) try write(tmp.dir, "log/local/COMMIT.B", "torn");
        var report = try check(tmp.dir, 128, if (both) "2.1-both-slots-torn" else "2.1-A-torn-B-valid");
        defer report.deinit();
        try oneFinding(report, "invalid COMMIT slot(s)");
        try t.expectEqual(s.SlotState.invalid, report.slots.items[0].state);
        try t.expectEqual(if (both) s.SlotState.invalid else s.SlotState.valid, report.slots.items[1].state);
        try t.expectEqual(!both, report.slots.items[1].selected);
        try t.expectEqual(@as(u64, if (both) 0 else 1), report.counts.committed_frames);
    }
}

test "2.1 swapped generations select exactly the loader and are not corruption" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const old = try read(tmp.dir, "log/local/COMMIT.A");
    defer a.free(old);
    const newer = try read(tmp.dir, "log/local/COMMIT.B");
    defer a.free(newer);
    try write(tmp.dir, "log/local/COMMIT.A", newer);
    try write(tmp.dir, "log/local/COMMIT.B", old);
    const node = try tmp.dir.openDir(io, "log/local", .{});
    defer node.close(io);
    const selected = (try S.meta.select(a, io, node, id)).?;
    defer selected.value.deinit(a);
    var report = try check(tmp.dir, 128, "2.1-swapped-generations");
    defer report.deinit();
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expectEqualStrings("COMMIT.A", selected.name);
    try t.expectEqual(@as(?u64, selected.value.generation), report.slots.items[0].generation);
    try t.expect(report.slots.items[0].selected and !report.slots.items[1].selected);
}

test "2.1 flipped group missing root truncated outboard and extra file have one named finding" {
    const bytes = try a.alloc(u8, ch.group_size + 17);
    defer a.free(bytes);
    for (bytes, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    {
        var clean = t.tmpDir(.{ .iterate = true });
        defer clean.cleanup();
        try fixture21(clean.dir);
        _ = try chunkFixture(clean.dir, bytes);
        var report = try check(clean.dir, 128, "2.1-clean-two-groups");
        defer report.deinit();
        try t.expectEqual(@as(u64, 0), report.counts.findings);
        try t.expectEqual(@as(u64, 2), report.counts.chunk_groups);
    }
    for (0..6) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        const hash = try chunkFixture(tmp.dir, bytes);
        var buf: [128]u8 = undefined;
        const dir = try tmp.dir.openDir(io, try std.fmt.bufPrint(&buf, "arena/{s}", .{ch.path(hash)}), .{});
        defer dir.close(io);
        switch (case) {
            0 => {
                const file = try dir.openFile(io, "00000000", .{ .mode = .read_write });
                defer file.close(io);
                try file.writePositionalAll(io, &.{bytes[43] ^ 1}, 43);
            },
            1 => try dir.deleteFile(io, "root"),
            2 => {
                const root = try read(dir, "root");
                defer a.free(root);
                // Remove one inline outboard byte, then repair the envelope
                // length/checksum: the outboard decoder must catch this.
                const short = root[0 .. root.len - 1];
                std.mem.writeInt(u32, short[12..16], @intCast(short.len - 48), .little);
                std.crypto.hash.sha2.Sha256.hash(short[0 .. short.len - 32], short[short.len - 32 ..][0..32], .{});
                try write(dir, "root", short);
            },
            3 => try write(dir, "extra", "unknown"),
            4 => try write(dir, "00000000", "torn"),
            5 => {
                const raw = try read(dir, "root");
                defer a.free(raw);
                const root = try ch.decodeRoot(raw, id.store_id, hash);
                const proof = try a.dupe(u8, root.outboard);
                defer a.free(proof);
                proof[8] ^= 1;
                const forged = try ch.encodeRoot(a, id.store_id, hash, bytes.len, 0, proof);
                defer a.free(forged);
                try write(dir, "root", forged);
            },
            else => unreachable,
        }
        const invariants = [_][]const u8{ "chunk group length/hash or Bao outboard", "chunk root missing/invalid", "chunk root envelope/identity/address", "chunk extra/unknown file or type", "chunk group length/hash or Bao outboard", "chunk group length/hash or Bao outboard" };
        const labels = [_][]const u8{ "2.1-group-flip", "2.1-root-missing", "2.1-outboard-truncated", "2.1-extra-file", "2.1-torn-group", "2.1-checksum-valid-Bao-damage" };
        var report = try check(tmp.dir, 128, labels[case]);
        defer report.deinit();
        try oneFinding(report, invariants[case]);
    }
}

test "2.1 missing and hash-invalid Rosetta and decoder each have one named finding" {
    for (0..4) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        const bytes = try read(tmp.dir, "FORMAT");
        defer a.free(bytes);
        var identity = try f.decodeFormat(a, bytes);
        defer identity.deinit(a);
        const pin = if (case % 2 == 0) identity.rosetta.? else identity.decoder.?;
        const hex = std.fmt.bytesToHex(pin[0..34].*, .lower);
        var buf: [128]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "arena/{s}/{s}", .{ hex[4..6], hex });
        if (case < 2) try tmp.dir.deleteFile(io, path) else try write(tmp.dir, path, "corrupt pinned object");
        var report = try check(tmp.dir, 128, "2.1-missing-or-corrupt-pin");
        defer report.deinit();
        try oneFinding(report, if (case % 2 == 0) "FORMAT Rosetta object missing/hash" else "FORMAT decoder object missing/hash");
    }
}

test "2.1 seeded single-byte corruptions never panic or hide a read object's damage" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const hash = try chunkFixture(tmp.dir, &(.{0x5a} ** 257));
    var groupbuf: [128]u8 = undefined;
    var rootbuf: [128]u8 = undefined;
    const group = try std.fmt.bufPrint(&groupbuf, "arena/{s}/00000000", .{ch.path(hash)});
    const root = try std.fmt.bufPrint(&rootbuf, "arena/{s}/root", .{ch.path(hash)});
    const c = try loadCommit(tmp.dir);
    defer c.deinit(a);
    var fs = try ix.Filesystem.init(io, tmp.dir, id);
    var pagebuf: [112]u8 = undefined;
    const page = try fs.pagePath(c.index.digest, &pagebuf);
    const markerbytes = try read(tmp.dir, "FORMAT");
    defer a.free(markerbytes);
    const identity = try f.decodeFormat(a, markerbytes);
    defer identity.deinit(a);
    const rh = std.fmt.bytesToHex(identity.rosetta.?[0..34].*, .lower);
    const dh = std.fmt.bytesToHex(identity.decoder.?[0..34].*, .lower);
    var rbuf: [128]u8 = undefined;
    var dbuf: [128]u8 = undefined;
    const rp = try std.fmt.bufPrint(&rbuf, "arena/{s}/{s}", .{ rh[4..6], rh });
    const dp = try std.fmt.bufPrint(&dbuf, "arena/{s}/{s}", .{ dh[4..6], dh });
    const paths = [_][]const u8{ "FORMAT", "log/heads.bin", "log/local/COMMIT.A", "log/local/COMMIT.B", "log/local/seg-000001.log", page, group, root, rp, dp };
    var rng = std.Random.DefaultPrng.init(0x52303562);
    const random = rng.random();
    var per_object: [paths.len]usize = .{0} ** paths.len;
    for (0..1000) |i| {
        const target = random.uintLessThan(usize, paths.len);
        const path = paths[target];
        const original = try read(tmp.dir, path);
        defer a.free(original);
        const offset = random.uintLessThan(usize, original.len);
        const mask = random.int(u8) | 1;
        const file = try tmp.dir.openFile(io, path, .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, &.{original[offset] ^ mask}, offset);
        var report = try check(tmp.dir, 1, "2.1-seeded-byte-corruption");
        defer report.deinit();
        try t.expect(report.counts.findings > 0);
        try t.expect(!report.clean);
        try file.writePositionalAll(io, original[offset..][0..1], offset);
        per_object[target] += 1;
        if (i == 999) std.debug.print("R-05b seeded mutations seed=0x52303562 attempted=1000 detected=1000 panics=0 per_object={any}\n", .{per_object});
    }
    for (per_object) |n| try t.expect(n > 0);
    var final = try check(tmp.dir, 128, "2.1-restored-after-1000");
    defer final.deinit();
    try t.expectEqual(@as(u64, 0), final.counts.findings);
}

test "2.1 external outboards missing truncated or hash-invalid have one finding" {
    for (0..3) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        const total: u64 = 1024 * @as(u64, ch.group_size);
        const proof = try a.alloc(u8, try ch.outboardLen(total));
        defer a.free(proof);
        @memset(proof, 0);
        std.mem.writeInt(u64, proof[0..8], total, .little);
        const out = try object(tmp.dir, proof);
        const hash = ch.address("external outboard fixture");
        var buf: [128]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "arena/{s}", .{ch.path(hash)});
        try tmp.dir.createDirPath(io, path);
        const dir = try tmp.dir.openDir(io, path, .{});
        defer dir.close(io);
        const root = try ch.encodeRoot(a, id.store_id, hash, total, 1, &out);
        defer a.free(root);
        try write(dir, "root", root);
        const hex = std.fmt.bytesToHex(out[0..34].*, .lower);
        const outpath = try std.fmt.bufPrint(&buf, "arena/{s}/{s}", .{ hex[4..6], hex });
        switch (case) {
            0 => try tmp.dir.deleteFile(io, outpath),
            1 => try write(tmp.dir, outpath, proof[0 .. proof.len - 1]),
            2 => {
                proof[9] ^= 1;
                try write(tmp.dir, outpath, proof);
            },
            else => unreachable,
        }
        var report = try check(tmp.dir, 128, "2.1-external-outboard-damage");
        defer report.deinit();
        try oneFinding(report, if (case == 0) "chunk external outboard" else "chunk external outboard length/hash");
        try t.expectEqual(@as(u64, 0), report.counts.chunk_groups);
    }
}

test "2.1 FORMAT pins also resolve chunked representations" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const raw = try read(tmp.dir, "FORMAT");
    defer a.free(raw);
    const identity = try f.decodeFormat(a, raw);
    defer identity.deinit(a);
    const hex = std.fmt.bytesToHex(identity.rosetta.?[0..34].*, .lower);
    var buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&buf, "arena/{s}/{s}", .{ hex[4..6], hex });
    const bytes = try read(tmp.dir, path);
    defer a.free(bytes);
    try t.expectEqualDeep(identity.rosetta.?[0..34].*, try chunkFixture(tmp.dir, bytes));
    try tmp.dir.deleteFile(io, path);
    var report = try check(tmp.dir, 128, "2.1-chunked-Rosetta-pin");
    defer report.deinit();
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expectEqual(@as(u64, 2), report.counts.format_objects);
    try t.expectEqual(@as(u64, 1), report.counts.chunked_blobs);
}

test "2.1 chunk symlink and unknown nested directory refuse without following" {
    for ([_]bool{ false, true }) |symlink| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        const hash = try chunkFixture(tmp.dir, "symlink chunk fixture");
        var buf: [128]u8 = undefined;
        const dir = try tmp.dir.openDir(io, try std.fmt.bufPrint(&buf, "arena/{s}", .{ch.path(hash)}), .{});
        defer dir.close(io);
        if (symlink) {
            try dir.deleteFile(io, "00000000");
            try dir.symLink(io, "root", "00000000", .{});
        } else try dir.createDir(io, "nested", .default_dir);
        var report = try check(tmp.dir, 128, "2.1-chunk-symlink-or-directory");
        defer report.deinit();
        try oneFinding(report, "chunk extra/unknown file or type");
    }
}

var allocation21_attempts: usize = 0;
fn allocation21(allocator: std.mem.Allocator, dir: std.Io.Dir) !void {
    const before = try manifest(dir);
    const v = Guard.table();
    Guard.mutations = 0;
    allocation21_attempts += 1;
    var report = S.check(allocator, .{ .userdata = io.userdata, .vtable = &v }, dir, .{ .report_limit = 1 }) catch |err| {
        try t.expectEqualDeep(before, try manifest(dir));
        try t.expectEqual(@as(usize, 0), Guard.mutations);
        return err;
    };
    defer report.deinit();
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expectEqualDeep(before, try manifest(dir));
    try t.expectEqual(@as(usize, 0), Guard.mutations);
}
test "2.1 allocation failures leave chunk objects slots and pins unchanged" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    _ = try chunkFixture(tmp.dir, "allocation chunk fixture");
    allocation21_attempts = 0;
    try t.checkAllAllocationFailures(a, allocation21, .{tmp.dir});
    std.debug.print("R-05b allocations: attempts={d} refusals={d} successful=1 mutations=0 manifests unchanged\n", .{ allocation21_attempts, allocation21_attempts - 1 });
}

test "2.1 valid redaction stubs verify ciphertext and later groups are scrubbed" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const bytes = try a.alloc(u8, ch.group_size + 17);
    defer a.free(bytes);
    @memset(bytes, 0x35);
    const hash = try chunkFixture(tmp.dir, bytes);
    var buf: [128]u8 = undefined;
    const dir = try tmp.dir.openDir(io, try std.fmt.bufPrint(&buf, "arena/{s}", .{ch.path(hash)}), .{});
    defer dir.close(io);
    const dest = try sealedObject(tmp.dir, "ciphertext");
    const stub = try f.encodeEnvelope(a, .redaction, &(hash ++ dest));
    defer a.free(stub);
    try write(dir, "00000000", stub);
    {
        var report = try check(tmp.dir, 128, "2.1-valid-redaction-stub");
        defer report.deinit();
        try t.expectEqual(@as(u64, 0), report.counts.findings);
        try t.expectEqual(@as(u64, 1), report.counts.redacted_groups);
        try t.expectEqual(@as(u64, 1), report.counts.chunk_groups);
        try t.expect(report.coverage.chunked_blobs);
        try t.expect(report.coverage.sealed_redaction_relations);
    }
    try write(dir, "00000001", "corrupt after redacted group");
    var report = try check(tmp.dir, 128, "2.1-damage-after-redaction");
    defer report.deinit();
    try oneFinding(report, "chunk group length/hash or Bao outboard");
}

test "2.1 slot report caps retain both slots and do not change findings or selection" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    try write(tmp.dir, "log/local/COMMIT.A", "torn");
    for ([_]usize{ 0, 1, 128 }) |limit| {
        var report = try check(tmp.dir, limit, "2.1-slot-report-limits");
        defer report.deinit();
        try t.expectEqual(@as(u64, 1), report.counts.findings);
        try t.expectEqual(@as(u64, 2), report.counts.commit_slots);
        try t.expectEqual(@as(u64, 1), report.counts.committed_frames);
        try t.expectEqual(@as(usize, if (limit == 0) 0 else 2), report.slots.items.len);
        if (limit != 0) try t.expect(report.slots.items[1].selected);
    }
}

fn sealedObject(dir: std.Io.Dir, bytes: []const u8) !ch.Hash {
    const addr = try object(dir, bytes);
    const hash = addr[0..34].*;
    const hex = std.fmt.bytesToHex(hash, .lower);
    var buf: [128]u8 = undefined;
    const raw = try s.arena_meta.encodeSealed(a, .{ .address = hash, .key_id = "key", .bucketed_size = 64 });
    defer a.free(raw);
    try write(dir, try std.fmt.bufPrint(&buf, "arena/{s}/{s}.sealed", .{ hex[4..6], hex }), raw);
    return hash;
}

fn headsValue(dir: std.Io.Dir, value: ch.Hash) !void {
    const key = "place:core:head";
    var raw: [8 + 2 + key.len + 34 + 32]u8 = undefined;
    raw[0..8].* = "RHEADS02".*;
    std.mem.writeInt(u16, raw[8..10], key.len, .little);
    raw[10..][0..key.len].* = key.*;
    raw[10 + key.len ..][0..34].* = value;
    std.crypto.hash.sha2.Sha256.hash(raw[0 .. raw.len - 32], raw[raw.len - 32 ..][0..32], .{});
    try write(dir, "log/heads.bin", &raw);
}
fn hashPath(hash: ch.Hash, buf: []u8) ![]const u8 {
    const hex = std.fmt.bytesToHex(hash, .lower);
    return std.fmt.bufPrint(buf, "arena/{s}/{s}", .{ hex[4..6], hex });
}
fn stubObject(dir: std.Io.Dir, bytes: []const u8, dest: ch.Hash) !ch.Hash {
    const hash = (try object(dir, bytes))[0..34].*;
    const stub = try s.arena_meta.encodeRedaction(a, .{ .address = hash, .ciphertext = dest });
    defer a.free(stub);
    var buf: [128]u8 = undefined;
    try write(dir, try hashPath(hash, &buf), stub);
    return hash;
}
fn treeObject(dir: std.Io.Dir, invalid: bool) !ch.Hash {
    const data = (try object(dir, "tree leaf data"))[0..34].*;
    var raw: [5 + 2 + 1 + 48]u8 = .{0} ** (5 + 2 + 1 + 48);
    std.mem.writeInt(u32, raw[1..5], 1, .little);
    std.mem.writeInt(u16, raw[5..7], 1, .little);
    raw[7] = 'a';
    raw[9..43].* = data;
    std.mem.writeInt(u32, raw[43..47], if (invalid) 0 else 0o100644, .little);
    std.mem.writeInt(u64, raw[48..56], 14, .little);
    return (try object(dir, &raw))[0..34].*;
}
fn recoveryFixture(dir: std.Io.Dir) ![71]u8 {
    try stream(dir, "peer", 0, 0);
    var c = try loadCommit(dir);
    defer c.deinit(a);
    const pred = c.head;
    var event = f.RecoveryEvent{ .id = .{0} ** 32, .node = "peer", .segment = 1, .last_good = .{}, .bytes_dropped = 7 };
    event.id = try f.eventId(id.store_id, event, 7);
    const audit = try f.makeAudit(a, event, "local", pred, at.*);
    defer audit.deinit(a);
    const body = "{\"bytes_dropped\":7,\"segment\":\"log/peer/seg-000001.log\",\"seq\":0}";
    const rec = s.receipts.Receipt{ .seq = pred.seq + 1, .prev = pred.hash, .hash = audit.hash, .kind = "torn_tail", .at = at, .body = body };
    const payload = try s.receipts.encode(a, rec);
    defer a.free(payload);
    const frame = try s.frames.encode(a, .{ .kind = .transaction, .sequence = rec.seq, .payload = payload }, f.max_receipt);
    defer a.free(frame);
    const file = try dir.openFile(io, "log/local/seg-000001.log", .{ .mode = .read_write });
    defer file.close(io);
    try file.writePositionalAll(io, frame, pred.end);
    c.head = .{ .seq = rec.seq, .hash = rec.hash, .segment = 1, .end = pred.end + frame.len };
    c.generation = 3;
    const commit = try f.encodeCommitSlot(a, c);
    defer a.free(commit);
    try write(dir, "log/local/COMMIT.B", commit);
    const raw = try f.encodeRepairIntent(a, .{ .store_id = id.store_id, .event = event, .previous_end = 7, .local_node = "local", .predecessor = pred, .at = at.*, .audit_seq = rec.seq, .audit_hash = rec.hash, .receipt = audit.receipt, .settled = true });
    defer a.free(raw);
    try dir.createDirPath(io, "recovery");
    const name = std.fmt.bytesToHex(event.id, .lower) ++ ".intent".*;
    var buf: [128]u8 = undefined;
    try write(dir, try std.fmt.bufPrint(&buf, "recovery/{s}", .{name}), raw);
    return name;
}
fn checkTrees(dir: std.Io.Dir, roots: []const ch.Hash) !s.Report {
    const before = try manifest(dir);
    const v = Guard.table();
    Guard.mutations = 0;
    var report = try S.check(a, .{ .userdata = io.userdata, .vtable = &v }, dir, .{ .tree_roots = roots });
    errdefer report.deinit();
    try t.expectEqualDeep(before, try manifest(dir));
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    return report;
}

test "public fsck checks malformed tree bytes as a blob until its typed root is supplied" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const name = "application\n\x1b\"";
    const root = blk: {
        try tmp.dir.createDir(io, name, .default_dir);
        const writer = try tmp.dir.openDir(io, name, .{});
        defer writer.close(io);
        try fixture21(writer);
        break :blk try treeObject(writer, true);
    };
    const store = try tmp.dir.openDir(io, name, .{ .iterate = true });
    defer store.close(io);
    const before = try manifest(store);
    const path = try tmp.dir.realPathFileAlloc(io, name, a);
    defer a.free(path);
    const public = try std.process.run(a, io, .{ .argv = &.{
        "zig",                                                                 "run",                                         "-j2", "--dep",   "grove_maintenance", "--dep",   "grove_format",
        "-Mroot=tools/grove/fsck.zig", "-Mgrove_maintenance=src/storage/grove_maintenance.zig", "-Mgrove_format=src/storage/grove_format.zig", "--",  "--store", path,                "--check", "--json",
    } });
    defer a.free(public.stdout);
    defer a.free(public.stderr);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, public.term);
    try t.expectEqualDeep(before, try manifest(store));

    var rooted = try checkTrees(store, &.{root});
    defer rooted.deinit();
    const rooted_json = try rooted.json(a);
    defer a.free(rooted_json);
    try t.expectEqualDeep(before, try manifest(store));

    const Result = struct {
        complete: bool,
        clean: bool,
        verdict: s.Verdict,
        coverage: struct { supplied_tree_roots: bool },
        counts: struct { tree_nodes: u64, findings: u64 },
        findings: []const struct { path: []const u8, category: s.Category, invariant: []const u8 },
    };
    for ([_][]const u8{ public.stdout, rooted_json }, [_]bool{ false, true }) |bytes, supplied| {
        const parsed = try std.json.parseFromSlice(Result, a, bytes, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        const result = parsed.value;
        try t.expect(result.complete and result.coverage.supplied_tree_roots);
        try t.expectEqual(!supplied, result.clean);
        if (supplied) {
            try t.expectEqual(s.Verdict.corrupt, result.verdict);
            try t.expectEqual(1, result.counts.findings);
            try t.expectEqual(1, result.findings.len);
            const finding = result.findings[0];
            try t.expectEqual(s.Category.corruption, finding.category);
            try t.expect(std.mem.eql(u8, "supplied tree", finding.path));
            try t.expect(std.mem.eql(u8, "canonical tree node/edge", finding.invariant));
        } else {
            try t.expectEqual(s.Verdict.clean, result.verdict);
            try t.expectEqual(0, result.counts.tree_nodes);
            try t.expectEqual(0, result.counts.findings);
            try t.expectEqual(0, result.findings.len);
        }
    }
}

test "R-05c every supported object class produces a complete clean store" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    try stream(tmp.dir, "peer", 0, 0);
    const dest = try sealedObject(tmp.dir, "sealed ciphertext");
    _ = try stubObject(tmp.dir, "removed plaintext", dest);
    const chunk_hash = try chunkFixture(tmp.dir, "redacted chunk plaintext");
    const stub = try s.arena_meta.encodeRedaction(a, .{ .address = chunk_hash, .ciphertext = dest });
    defer a.free(stub);
    var buf: [128]u8 = undefined;
    try write(tmp.dir, try std.fmt.bufPrint(&buf, "arena/{s}/00000000", .{ch.path(chunk_hash)}), stub);
    _ = try chunkFixture(tmp.dir, "readable chunk");
    const root = try treeObject(tmp.dir, false);
    try headsValue(tmp.dir, root);
    _ = try recoveryFixture(tmp.dir);
    var report = try checkTrees(tmp.dir, &.{root});
    defer report.deinit();
    if (report.first_failure) |bad_finding| std.debug.print("all-class finding {s}: {s}\n", .{ bad_finding.path, bad_finding.invariant });
    try t.expect(report.complete and report.clean);
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expectEqual(@as(u64, 2), report.counts.nodes);
    try t.expectEqual(@as(u64, 1), report.counts.sealed);
    try t.expectEqual(@as(u64, 1), report.counts.redactions);
    try t.expectEqual(@as(u64, 1), report.counts.redacted_groups);
    try t.expectEqual(@as(u64, 1), report.counts.tree_nodes);
    try t.expectEqual(@as(u64, 1), report.counts.recovery_intents);
    try t.expectEqual(@as(u64, 1), report.counts.cas_keys);
    inline for (std.meta.fields(s.Coverage)) |field| try t.expect(@field(report.coverage, field.name));
    std.debug.print("R-05c all classes complete=true clean=true findings=0 nodes=2 tree_nodes=1 recovery_intents=1 CAS=1\n", .{});
}

test "R-05c remaining classes each have exactly one named finding" {
    const invariants = [_][]const u8{
        "blob content hash/redaction envelope",             "sealed envelope/address/key",              "blob content hash/redaction envelope",
        "redaction ciphertext missing/unsealed/unreadable", "CAS key UTF-8/value digest",               "canonical tree node/edge",
        "recovery intent envelope/identity",                "redaction supersession exposes plaintext",
    };
    for (invariants, 0..) |invariant, case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        var roots: [1]ch.Hash = undefined;
        var nroots: usize = 0;
        var pathbuf: [128]u8 = undefined;
        switch (case) {
            0 => {
                const hash = (try object(tmp.dir, "ordinary content"))[0..34].*;
                try write(tmp.dir, try hashPath(hash, &pathbuf), "damaged content");
            },
            1 => {
                const hash = try sealedObject(tmp.dir, "sealed content");
                const path = try hashPath(hash, &pathbuf);
                const sidecar = try std.fmt.allocPrint(a, "{s}.sealed", .{path});
                defer a.free(sidecar);
                try write(tmp.dir, sidecar, "torn");
            },
            2, 3, 7 => {
                const dest = try sealedObject(tmp.dir, "ciphertext target");
                const hash = try stubObject(tmp.dir, "removed plaintext", dest);
                if (case == 2) try write(tmp.dir, try hashPath(hash, &pathbuf), "damaged stub") else if (case == 3) {
                    const hex = std.fmt.bytesToHex(dest, .lower);
                    try tmp.dir.deleteFile(io, try std.fmt.bufPrint(&pathbuf, "arena/{s}/{s}.sealed", .{ hex[4..6], hex }));
                } else _ = try chunkFixture(tmp.dir, "removed plaintext");
            },
            4 => try headsValue(tmp.dir, .{0} ** 34),
            5 => {
                roots[0] = try treeObject(tmp.dir, true);
                nroots = 1;
            },
            6 => {
                const name = try recoveryFixture(tmp.dir);
                try write(tmp.dir, try std.fmt.bufPrint(&pathbuf, "recovery/{s}", .{name}), "torn intent");
            },
            else => unreachable,
        }
        var report = try checkTrees(tmp.dir, roots[0..nroots]);
        defer report.deinit();
        try oneFinding(report, invariant);
        try t.expect(report.complete and !report.clean);
        std.debug.print("R-05c class corruption case={d} complete=true clean=false findings=1 invariant={s}\n", .{ case, invariant });
    }
}

test "R-05c unsupported namespaces and algorithms never receive complete verdicts" {
    for (0..4) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        switch (case) {
            0 => try write(tmp.dir, "future-format.bin", "unknown"),
            1 => try tmp.dir.createDirPath(io, "recovery/future-proof"),
            2 => try tmp.dir.createDirPath(io, "supersession"),
            3 => {
                try tmp.dir.createDirPath(io, "arena/00");
                try write(tmp.dir, "arena/00/ff200000000000000000000000000000000000000000000000000000000000000000", "unknown hash");
            },
            else => unreachable,
        }
        var report = try check(tmp.dir, 0, "unsupported class");
        defer report.deinit();
        try t.expect(!report.complete and !report.clean);
        try t.expectEqual(@as(u64, 1), report.counts.findings);
        try t.expectEqual(s.Category.unsupported, report.first_failure.?.category);
    }
}

test "R-05c streamed classes seeded corruptions never return clean" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const plain = (try object(tmp.dir, "seeded ordinary blob"))[0..34].*;
    const sealed = try sealedObject(tmp.dir, "seeded isolated sealed");
    const dest = try sealedObject(tmp.dir, "seeded redaction target");
    const redacted = try stubObject(tmp.dir, "seeded removed plaintext", dest);
    const intent = try recoveryFixture(tmp.dir);
    const root = try treeObject(tmp.dir, false);
    try headsValue(tmp.dir, root);
    var buffers: [5][128]u8 = undefined;
    const sealed_path = try hashPath(sealed, &buffers[0]);
    const sidecar = try std.fmt.allocPrint(a, "{s}.sealed", .{sealed_path});
    defer a.free(sidecar);
    const paths = [_][]const u8{
        try hashPath(plain, &buffers[1]),    sidecar,
        try hashPath(redacted, &buffers[2]), try std.fmt.bufPrint(&buffers[3], "recovery/{s}", .{intent}),
        try hashPath(root, &buffers[4]),     "log/heads.bin",
    };
    var rng = std.Random.DefaultPrng.init(0x52303563);
    const random = rng.random();
    var counts: [paths.len]usize = .{0} ** paths.len;
    for (0..1000) |_| {
        const target = random.uintLessThan(usize, paths.len);
        const original = try read(tmp.dir, paths[target]);
        defer a.free(original);
        const offset = random.uintLessThan(usize, original.len);
        const file = try tmp.dir.openFile(io, paths[target], .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, &.{original[offset] ^ (random.int(u8) | 1)}, offset);
        var report = try checkTrees(tmp.dir, &.{root});
        defer report.deinit();
        try t.expect(report.counts.findings > 0 and !report.clean);
        try file.writePositionalAll(io, original[offset..][0..1], offset);
        counts[target] += 1;
    }
    for (counts) |n| try t.expect(n > 0);
    var restored = try checkTrees(tmp.dir, &.{root});
    defer restored.deinit();
    try t.expect(restored.complete and restored.clean);
    std.debug.print("R-05c seed=0x52303563 corruptions=1000 detected=1000 clean=0 panics=0 per_class={any}\n", .{counts});
}

test "R-05c original classes have complete corruption verdicts where traversal remains possible" {
    const invariants = [_][]const u8{ "committed frame checksum", "invalid COMMIT slot(s)", "heads checksum/order/record bounds", "chunk group length/hash or Bao outboard", "FORMAT Rosetta object missing/hash" };
    for (invariants, 0..) |invariant, case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        switch (case) {
            0 => {
                const bytes = try read(tmp.dir, "log/local/seg-000001.log");
                defer a.free(bytes);
                bytes[32] ^= 1;
                try write(tmp.dir, "log/local/seg-000001.log", bytes);
            },
            1 => try write(tmp.dir, "log/local/COMMIT.A", "torn"),
            2 => try write(tmp.dir, "log/heads.bin", "torn"),
            3 => {
                const hash = try chunkFixture(tmp.dir, "corrupt group");
                var buf: [128]u8 = undefined;
                try write(tmp.dir, try std.fmt.bufPrint(&buf, "arena/{s}/00000000", .{ch.path(hash)}), "damaged group");
            },
            4 => {
                const raw = try read(tmp.dir, "FORMAT");
                defer a.free(raw);
                const identity = try f.decodeFormat(a, raw);
                defer identity.deinit(a);
                var buf: [128]u8 = undefined;
                try write(tmp.dir, try hashPath(identity.rosetta.?[0..34].*, &buf), "corrupt Rosetta");
            },
            else => unreachable,
        }
        var report = try check(tmp.dir, 1, "original class corruption");
        defer report.deinit();
        try oneFinding(report, invariant);
        try t.expect(report.complete and !report.clean);
    }
}

var complete_allocation_attempts: usize = 0;
fn completeAllocation(allocator: std.mem.Allocator, dir: std.Io.Dir, root: ch.Hash) !void {
    const before = try manifest(dir);
    const v = Guard.table();
    Guard.mutations = 0;
    complete_allocation_attempts += 1;
    var report = S.check(allocator, .{ .userdata = io.userdata, .vtable = &v }, dir, .{ .report_limit = 1, .tree_roots = &.{root} }) catch |err| {
        try t.expectEqualDeep(before, try manifest(dir));
        try t.expectEqual(@as(usize, 0), Guard.mutations);
        return err;
    };
    defer report.deinit();
    try t.expect(report.complete and report.clean);
    try t.expectEqualDeep(before, try manifest(dir));
    try t.expectEqual(@as(usize, 0), Guard.mutations);
}
test "R-05c every new owned decoder allocation can fail without leaking or mutation" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const dest = try sealedObject(tmp.dir, "allocation ciphertext");
    _ = try stubObject(tmp.dir, "allocation plaintext removed", dest);
    const root = try treeObject(tmp.dir, false);
    _ = try recoveryFixture(tmp.dir);
    complete_allocation_attempts = 0;
    try t.checkAllAllocationFailures(a, completeAllocation, .{ tmp.dir, root });
    std.debug.print("R-05c allocation attempts={d} OOM={d} successful=1 manifests unchanged mutations=0\n", .{ complete_allocation_attempts, complete_allocation_attempts - 1 });
}

test "R-05c checksum-valid index mismatches and orphan pages have one finding" {
    for (0..2) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 3, 3);
        var c = try loadCommit(tmp.dir);
        defer c.deinit(a);
        var fs = try ix.Filesystem.init(io, tmp.dir, id);
        var buf: [112]u8 = undefined;
        const raw = try read(tmp.dir, try fs.pagePath(c.index.digest, &buf));
        defer a.free(raw);
        if (case == 0) {
            var page = try ix.decode(raw, c.index.digest, id);
            var rows: [3]ix.Location = undefined;
            @memcpy(&rows, page.leaves());
            rows[0].receipt_hash[2] ^= 1;
            const changed = try ix.encodeLeaf(a, id, &rows);
            defer a.free(changed);
            c.index.digest = try f.indexPageDigest(changed);
            try write(tmp.dir, try fs.pagePath(c.index.digest, &buf), changed);
            try putCommit(tmp.dir, c);
        } else {
            try write(tmp.dir, try fs.pagePath(.{0x7c} ** 32, &buf), raw);
        }
        var report = try check(tmp.dir, 128, "index consistency corruption");
        defer report.deinit();
        try oneFinding(report, if (case == 0) "index location/hash differs from source frame" else "orphan index page hash/identity");
        try t.expect(report.complete and !report.clean);
    }
}

test "R-05c damaged identity and interrupted traversal never claim complete" {
    for (0..2) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 2, 2);
        if (case == 0) try write(tmp.dir, "FORMAT", "torn identity") else {
            const raw = try read(tmp.dir, "log/local/seg-000001.log");
            defer a.free(raw);
            raw[0] ^= 1;
            try write(tmp.dir, "log/local/seg-000001.log", raw);
        }
        var report = try check(tmp.dir, 0, "incomplete damaged authority");
        defer report.deinit();
        try t.expect(!report.complete and !report.clean);
        try t.expectEqual(@as(u64, 1), report.counts.findings);
    }
}

test "R-05c envelope-looking ordinary content and chunked supplied trees stay clean" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    _ = try object(tmp.dir, "RGRV0002 ordinary bytes, not metadata");
    const root = try treeObject(tmp.dir, false);
    var buf: [128]u8 = undefined;
    const path = try hashPath(root, &buf);
    const bytes = try read(tmp.dir, path);
    defer a.free(bytes);
    try t.expectEqual(root, try chunkFixture(tmp.dir, bytes));
    try tmp.dir.deleteFile(io, path);
    var report = try checkTrees(tmp.dir, &.{root});
    defer report.deinit();
    try t.expect(report.complete and report.clean);
    try t.expectEqual(@as(u64, 1), report.counts.tree_nodes);
}

test "R-05c recovery evidence must anchor the exact physical predecessor" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const name = try recoveryFixture(tmp.dir);
    var buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&buf, "recovery/{s}", .{name});
    const raw = try read(tmp.dir, path);
    defer a.free(raw);
    var intent = try f.decodeRepairIntent(a, raw);
    defer intent.deinit(a);
    // Hash and audit bytes still match, but this physical predecessor does not.
    intent.predecessor.end += 1;
    const forged = try f.encodeRepairIntent(a, intent);
    defer a.free(forged);
    try write(tmp.dir, path, forged);
    var report = try check(tmp.dir, 128, "recovery forged predecessor offset");
    defer report.deinit();
    try oneFinding(report, "recovery audit committed anchor");
    try t.expect(report.complete and !report.clean);
}

fn leafTree(dir: std.Io.Dir, path: []const u8) !ch.Hash {
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(a);
    try raw.appendSlice(a, &.{ 0, 1, 0, 0, 0 });
    var size: [2]u8 = undefined;
    std.mem.writeInt(u16, &size, @intCast(path.len), .little);
    try raw.appendSlice(a, &size);
    try raw.appendSlice(a, path);
    var leaf: [48]u8 = .{0} ** 48;
    leaf[1..35].* = (try object(dir, "nested tree blob"))[0..34].*;
    std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    std.mem.writeInt(u64, leaf[40..48], 16, .little);
    try raw.appendSlice(a, &leaf);
    return (try object(dir, raw.items))[0..34].*;
}
test "R-05c nested tree fences counts and valid redaction supersession" {
    var pathbuf: [64]u8 = undefined;
    var ordinal: usize = 0;
    const left_path = while (true) : (ordinal += 1) {
        const path = try std.fmt.bufPrint(&pathbuf, "a{d}", .{ordinal});
        if (s.trees.boundary(0, path) and !s.trees.boundary(1, path)) break path;
    };
    for ([_]bool{ false, true }) |bad_count| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture21(tmp.dir);
        const left = try leafTree(tmp.dir, left_path);
        const right = try leafTree(tmp.dir, "z");
        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(a);
        try raw.appendSlice(a, &.{ 1, 2, 0, 0, 0 });
        for ([_][]const u8{ left_path, "z" }, [_]ch.Hash{ left, right }, 0..) |path, hash, i| {
            var n: [2]u8 = undefined;
            std.mem.writeInt(u16, &n, @intCast(path.len), .little);
            try raw.appendSlice(a, &n);
            try raw.appendSlice(a, path);
            try raw.appendSlice(a, &hash);
            var leaves: [8]u8 = undefined;
            std.mem.writeInt(u64, &leaves, if (bad_count and i == 0) 2 else 1, .little);
            try raw.appendSlice(a, &leaves);
        }
        const root = (try object(tmp.dir, raw.items))[0..34].*;
        var report = try checkTrees(tmp.dir, &.{root});
        defer report.deinit();
        if (bad_count) try oneFinding(report, "canonical tree node/edge") else {
            try t.expect(report.complete and report.clean);
            try t.expectEqual(@as(u64, 3), report.counts.tree_nodes);
        }
    }
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture21(tmp.dir);
    const dest = try sealedObject(tmp.dir, "shared ciphertext");
    const hash = try stubObject(tmp.dir, "superseded plaintext", dest);
    try t.expectEqual(hash, try chunkFixture(tmp.dir, "superseded plaintext"));
    const stub = try s.arena_meta.encodeRedaction(a, .{ .address = hash, .ciphertext = dest });
    defer a.free(stub);
    var buf: [128]u8 = undefined;
    try write(tmp.dir, try std.fmt.bufPrint(&buf, "arena/{s}/00000000", .{ch.path(hash)}), stub);
    var report = try check(tmp.dir, 128, "valid redaction supersession");
    defer report.deinit();
    try t.expect(report.complete and report.clean);
    try t.expectEqual(@as(u64, 1), report.counts.redactions);
    try t.expectEqual(@as(u64, 1), report.counts.redacted_groups);
}

fn bestEffortConfig(stamp: []const u8) s.receipts.Format2(f).Config {
    return .{ .probe_stamp = stamp, .segment_bytes = 900, .checkpoint_receipts = 2 };
}
fn damageBestEffort(dir: std.Io.Dir) !void {
    const c = try loadCommit(dir);
    defer c.deinit(a);
    var buf: [96]u8 = undefined;
    const file = try dir.openFile(io, try std.fmt.bufPrint(&buf, "log/local/seg-{d:0>6}.log", .{c.head.segment}), .{ .mode = .read_write });
    defer file.close(io);
    try file.writePositionalAll(io, "torn", (try file.stat(io)).size);
}
fn recoveredBestEffort(dir: std.Io.Dir, unsettled: bool) !void {
    try fixture(dir, 0, 0);
    const stamp = try s.substrate_probe.encode(a, .{ .facts = .{ .fs = "vfat" } });
    defer a.free(stamp);
    const config = bestEffortConfig(stamp);
    const Log = s.receipts.Format2(f);
    {
        var log = try Log.open(a, io, dir, id, config);
        defer log.close();
        for (0..4) |_| {
            const rec = try log.append("local", "t", at, "{}");
            s.receipts.freeReceipt(a, rec);
        }
        try log.checkpoint();
    }
    // Exercise interleaved trailers and a checkpoint trailer before recovery.
    var clean = try check(dir, 128, "best-effort publication trailers");
    defer clean.deinit();
    try t.expect(clean.complete and clean.clean);
    try damageBestEffort(dir);
    const Driver = s.recovery.Driver(f);
    const Stop = struct {
        roots: usize = 0,
        fn visit(ctx: *anyopaque, step: s.recovery.ProofIndex(f).Step) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (step == .root_directory_sync) {
                self.roots += 1;
                // First sync preserves rebuild.frame; second publishes ROOT.
                if (self.roots == 2) return error.StopBeforeSettlement;
            }
        }
    };
    const lock = try dir.openFile(io, "LOCK", .{});
    defer lock.close(io);
    try lock.lock(io, .exclusive);
    defer lock.unlock(io);
    var driver = Driver{ .a = a, .io = io, .store = dir, .expected = id, .config = config, .fence = .writer_and_txlog_held };
    if (unsettled) {
        var stop: Stop = .{};
        driver.completion_hook = .{ .context = &stop, .visit = Stop.visit };
        try t.expectError(error.StopBeforeSettlement, driver.settle());
    } else {
        var log = try driver.recoverAndOpen();
        defer log.close();
        const proofs = try log.recoveryProofs(a, 0, 10);
        defer proofs.deinit(a);
        try t.expectEqual(@as(usize, 1), proofs.rows.len);
        try t.expectEqual(@as(u64, 5), try log.head("local"));
    }
}
fn hasFinding(report: s.Report, invariant: []const u8) bool {
    for (report.findings.items) |finding| if (std.mem.eql(u8, invariant, finding.invariant)) return true;
    return false;
}
test "R-05d real best-effort recovered settled proof index is complete clean and read only" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try recoveredBestEffort(tmp.dir, false);
    var report = try check(tmp.dir, 128, "settled best-effort recovery proof index");
    defer report.deinit();
    try t.expect(report.complete and report.clean);
    try t.expectEqual(s.Verdict.clean, report.verdict);
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expect(report.coverage.recovery_proof_anchoring);
    try t.expectEqual(@as(u64, 5), report.counts.committed_frames);
    std.debug.print("R-05d best-effort settled complete=true clean=true findings=0 receipts=5 proof_rows=1 mutations=0\n", .{});
}
test "R-05d published proof before settlement has named findings even with zero report capacity" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try recoveredBestEffort(tmp.dir, true);
    var report = try check(tmp.dir, 128, "unsettled published proof");
    defer report.deinit();
    try t.expect(report.complete and !report.clean);
    try t.expectEqual(s.Verdict.unacknowledged, report.verdict);
    try t.expect(hasFinding(report, "unsettled recovery intent"));
    try t.expect(hasFinding(report, "unsettled recovery proof"));
    var capped = try check(tmp.dir, 0, "unsettled proof report limit zero");
    defer capped.deinit();
    try t.expectEqual(report.counts.findings, capped.counts.findings);
    try t.expect(capped.complete and !capped.clean);
}
test "R-05d torn proof root page value plan and preserved commit are named corruption" {
    const paths = [_][]const u8{ "ROOT", "page", "0000000000000005.proof", "0000000000000005.plan", "rebuild.frame" };
    for (paths) |name| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try recoveredBestEffort(tmp.dir, false);
        var pathbuf: [256]u8 = undefined;
        const path = if (std.mem.eql(u8, name, "page")) blk: {
            const dir = try tmp.dir.openDir(io, "recovery/proof", .{ .iterate = true });
            defer dir.close(io);
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (std.mem.endsWith(u8, entry.name, ".page")) break :blk try std.fmt.bufPrint(&pathbuf, "recovery/proof/{s}", .{entry.name});
            }
            return error.RequiredProofPageMissing;
        } else try std.fmt.bufPrint(&pathbuf, "recovery/proof/{s}", .{name});
        try write(tmp.dir, path, "torn");
        var report = try check(tmp.dir, 128, "torn recovery proof object");
        defer report.deinit();
        try t.expect(!report.clean and report.counts.corruptions > 0);
        try t.expectEqual(s.Verdict.corrupt, report.verdict);
        var named = false;
        for (report.findings.items) |finding| {
            if (std.mem.startsWith(u8, finding.invariant, "recovery proof") or std.mem.startsWith(u8, finding.invariant, "recovery preserved")) named = true;
        }
        try t.expect(named);
        std.debug.print("R-05d torn {s} complete={} clean=false named corruption findings={d}\n", .{ name, report.complete, report.counts.findings });
    }
}
test "R-05d checksum-valid proof forgery and missing root cannot certify settlement" {
    for (0..4) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try recoveredBestEffort(tmp.dir, false);
        if (case == 0) {
            const raw = try read(tmp.dir, "recovery/proof/0000000000000005.proof");
            defer a.free(raw);
            var value = try f.decodeRecoveryProof(a, raw);
            defer value.deinit(a);
            value.event_id[0] ^= 1;
            const forged = try f.encodeRecoveryProof(a, value);
            defer a.free(forged);
            try write(tmp.dir, "recovery/proof/0000000000000005.proof", forged);
        } else if (case == 1) {
            try tmp.dir.deleteFile(io, "recovery/proof/ROOT");
        } else {
            // Canonical, checksummed sparse page pointing at the wrong bytes.
            const dir = try tmp.dir.openDir(io, "recovery/proof", .{});
            defer dir.close(io);
            var proofs = s.recovery.ProofIndex(f){ .a = a, .io = io, .store = tmp.dir, .identity = id };
            var rows: [1]ix.Location = undefined;
            try t.expectEqual(@as(usize, 1), try proofs.range(0, &rows));
            rows[0].offset += 1;
            if (case == 3) rows[0].frame_len -= 1; // same end, forged start/length
            const page = try ix.encodeLeaf(a, id, &rows);
            defer a.free(page);
            const digest = try f.indexPageDigest(page);
            try write(dir, std.fmt.bytesToHex(digest, .lower) ++ ".page", page);
            const root = try f.encodeIndexRoot(a, .{ .store_id = id.store_id, .node = id.node, .root = .{ .height = 1, .digest = digest, .boundary = try rows[0].boundary() } });
            defer a.free(root);
            try write(dir, "ROOT", root);
        }
        var report = try check(tmp.dir, 128, "forged recovery proof");
        defer report.deinit();
        try t.expect(!report.clean and report.counts.corruptions > 0);
        if (case != 1) try t.expect(report.complete);
    }
}
test "R-05d later recovery retains and verifies archived settled plans" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try recoveredBestEffort(tmp.dir, false);
    try damageBestEffort(tmp.dir);
    const stamp = try s.substrate_probe.encode(a, .{ .facts = .{ .fs = "vfat" } });
    defer a.free(stamp);
    var driver = s.recovery.Driver(f){ .a = a, .io = io, .store = tmp.dir, .expected = id, .config = bestEffortConfig(stamp), .fence = .writer_and_txlog_held };
    var log = try driver.recoverAndOpen();
    log.close();
    var report = try check(tmp.dir, 128, "archived settled plans");
    defer report.deinit();
    try t.expect(report.complete and report.clean);
    try t.expectEqual(@as(u64, 2), report.counts.recovery_intents);
    try write(tmp.dir, "recovery/proof/0000000000000005.settled", "torn");
    var corrupt = try check(tmp.dir, 128, "torn archived settled plan");
    defer corrupt.deinit();
    try t.expect(corrupt.complete and !corrupt.clean);
    try t.expect(hasFinding(corrupt, "recovery plan envelope/identity"));
}

var proof_allocation_attempts: usize = 0;
fn proofAllocation(allocator: std.mem.Allocator, dir: std.Io.Dir) !void {
    proof_allocation_attempts += 1;
    const before = try manifest(dir);
    defer t.expectEqualDeep(before, manifest(dir) catch unreachable) catch unreachable;
    Guard.mutations = 0;
    defer t.expectEqual(@as(usize, 0), Guard.mutations) catch unreachable;
    const v = Guard.table();
    var report = try S.check(allocator, .{ .userdata = io.userdata, .vtable = &v }, dir, .{});
    defer report.deinit();
    try t.expect(report.complete and report.clean);
}
test "R-05d proof decoder allocation failures never leak or mutate settlement" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try recoveredBestEffort(tmp.dir, false);
    proof_allocation_attempts = 0;
    try t.checkAllAllocationFailures(a, proofAllocation, .{tmp.dir});
    std.debug.print("R-05d proof allocation attempts={d} OOM={d} successful=1 mutations=0 manifests unchanged\n", .{ proof_allocation_attempts, proof_allocation_attempts - 1 });
}
test "R-05d proof namespace orphans unknown classes and symlinks stay visible" {
    for (0..5) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try recoveredBestEffort(tmp.dir, false);
        switch (case) {
            0 => try write(tmp.dir, "recovery/proof/publish.next", "partial"),
            1 => try write(tmp.dir, "recovery/proof/future.bin", "unknown"),
            2 => {
                try tmp.dir.deleteFile(io, "recovery/proof/0000000000000005.proof");
                try tmp.dir.symLink(io, "ROOT", "recovery/proof/0000000000000005.proof", .{});
            },
            3 => try write(tmp.dir, "recovery/proof/0000000000000009.proof", "torn orphan"),
            4 => try tmp.dir.createDirPath(io, "recovery/proof/future"),
            else => unreachable,
        }
        var report = try check(tmp.dir, 128, "proof namespace negative control");
        defer report.deinit();
        try t.expect(!report.clean and report.counts.findings > 0);
        if (case == 0) {
            try t.expect(report.complete);
            try t.expect(hasFinding(report, "unpublished recovery proof temporary"));
        } else if (case == 1 or case == 4) {
            try t.expect(!report.complete);
            try t.expect(hasFinding(report, "unsupported recovery proof object"));
        } else try t.expect(report.counts.corruptions > 0);
    }
}

test "R-10f embedder root files are ordinary unknown entries" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    try write(tmp.dir, "GROVE", "owned by embedder, not a storage envelope");
    try write(tmp.dir, ".cli-lock", "owned by embedder");
    const before = try manifest(tmp.dir);
    var report = try check(tmp.dir, 128, "embedder-root");
    defer report.deinit();
    try t.expectEqual(s.Verdict.unsupported, report.verdict);
    try t.expect(!report.complete and !report.clean);
    try t.expectEqual(@as(u64, 2), report.counts.findings);
    try t.expectEqual(@as(u64, 0), report.counts.warnings);
    try t.expect(report.first_failure != null);
    for (report.findings.items) |finding| {
        try t.expectEqualStrings("unsupported object class", finding.invariant);
        try t.expectEqual(.unsupported, finding.category);
        try t.expectEqual(.@"error", finding.severity);
    }
    // Omitting finding details must not hide unknown entries in the verdict.
    var bounded = try check(tmp.dir, 0, "unknown entry details omitted");
    defer bounded.deinit();
    try t.expect(!bounded.complete and !bounded.clean and bounded.verdict == .unsupported);
    try t.expectEqual(@as(u64, 2), bounded.counts.findings);
    try t.expectEqual(@as(u64, 0), bounded.counts.warnings);
    const json = try report.json(a);
    defer a.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, json, .{});
    defer parsed.deinit();
    try t.expect(!parsed.value.object.get("complete").?.bool);
    try t.expect(!parsed.value.object.get("clean").?.bool);
    try t.expectEqual(before, try manifest(tmp.dir));
    try write(tmp.dir, "unknown-root-file", "still unknown");
    var unknown = try check(tmp.dir, 128, "unknown-root");
    defer unknown.deinit();
    try t.expect(unknown.verdict != .clean);
    try t.expectEqual(@as(u64, 3), unknown.counts.findings);
    try t.expectEqual(@as(u64, 0), unknown.counts.warnings);
    try t.expect(unknown.first_failure != null);
}

test "R-10f root owner.lock is an unknown entry and never clean" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    const owner = try tmp.dir.createFile(io, "owner.lock", .{ .permissions = .fromMode(0o600) });
    owner.close(io);
    const before = try manifest(tmp.dir);
    var report = try check(tmp.dir, 128, "frozen reader owner.lock");
    defer report.deinit();
    try t.expectEqual(s.Verdict.unsupported, report.verdict);
    try t.expect(!report.complete and !report.clean);
    try t.expectEqual(@as(u64, 1), report.counts.findings);
    try t.expectEqual(@as(u64, 0), report.counts.warnings);
    const finding = report.findings.items[0];
    try t.expectEqualStrings("owner.lock", finding.path);
    try t.expectEqualStrings("unsupported object class", finding.invariant);
    try t.expectEqual(.unsupported, finding.category);
    try t.expectEqual(.@"error", finding.severity);
    try t.expectEqual(before, try manifest(tmp.dir));
}

test "R-10c embedder namespace is opaque without any open stat or mutation" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    try tmp.dir.createDirPath(io, ".embedder/arbitrary/nested");
    try write(tmp.dir, ".embedder/arbitrary/nested/corrupt.kernel-looking.next", "opaque bytes");
    try tmp.dir.symLink(io, "/does-not-exist", ".embedder/dangling", .{});
    Guard.embedder_accesses = 0;
    var report = try check(tmp.dir, 128, "opaque embedder namespace");
    defer report.deinit();
    try t.expect(report.complete and report.clean and report.verdict == .clean);
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try t.expectEqual(@as(usize, 0), Guard.embedder_accesses);
    try t.expectEqualStrings("embedder namespace: present, opaque", report.embedder_namespace.?);
    const json = try report.json(a);
    defer a.free(json);
    try t.expect(std.mem.indexOf(u8, json, "embedder namespace: present, opaque") != null);
}

test "R-10c only the root embedder directory is opaque" {
    for (0..4) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 1, 1);
        switch (case) {
            0 => try write(tmp.dir, ".embedder", "a file is not the reserved directory"),
            1 => try tmp.dir.symLink(io, "log", ".embedder", .{}),
            2 => try tmp.dir.createDirPath(io, "log/.embedder"),
            3 => try tmp.dir.createDirPath(io, "unknown-root-directory"),
            else => unreachable,
        }
        var report = try check(tmp.dir, 128, "invalid opaque namespace");
        defer report.deinit();
        try t.expect(!report.clean and report.counts.findings > 0);
        try t.expect(report.embedder_namespace == null);
    }
}

/// A valid leaf page that no tree refers to. `seq` makes each one distinct.
fn orphanLeaf(seq: u64) ![]u8 {
    var hash: f.Hash = undefined;
    hash[0] = f.sha256_code;
    hash[1] = f.digest_length;
    @memset(hash[2..], 0x5a);
    return ix.encodeLeaf(a, id, &.{.{ .seq = seq, .segment = 1, .offset = 0, .frame_len = 128, .receipt_hash = hash }});
}
fn putPage(dir: std.Io.Dir, bytes: []const u8) !ix.Digest {
    const digest = try f.indexPageDigest(bytes);
    var buf: [112]u8 = undefined;
    try write(dir, try pageAt(digest, &buf), bytes);
    return digest;
}
fn pageAt(digest: ix.Digest, buf: []u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "log/local/index/{s}.page", .{std.fmt.bytesToHex(digest, .lower)});
}
fn loadPage(dir: std.Io.Dir, digest: ix.Digest) !ix.Page {
    var buf: [112]u8 = undefined;
    const bytes = try read(dir, try pageAt(digest, &buf));
    defer a.free(bytes);
    return ix.decode(bytes, digest, id);
}
/// What the checker said about the page files before and after the single walk.
/// The printed JSON is the complete report; index_page_reads is the
/// one value that may differ between the two, so it is cleared.
const PageVerdict = struct { verdict: s.Verdict, complete: bool, findings: u64 = 0, orphans: u64 = 0, invariant: ?[]const u8 = null };
fn expectPages(dir: std.Io.Dir, label: []const u8, want: PageVerdict) !void {
    var report = try check(dir, 128, label);
    defer report.deinit();
    report.counts.index_page_reads = 0;
    const json = try report.json(a);
    defer a.free(json);
    std.debug.print("page-report {s} {s}\n", .{ label, json });
    try t.expectEqual(want.verdict, report.verdict);
    try t.expectEqual(want.complete, report.complete);
    try t.expectEqual(want.verdict == .clean, report.clean);
    try t.expectEqual(want.findings, report.counts.findings);
    try t.expectEqual(want.orphans, report.counts.orphan_index_pages);
    if (want.invariant) |text| try t.expectEqualStrings(text, report.first_failure.?.invariant) else try t.expect(report.first_failure == null);
}

test "RR-03 index page reads stay linear in the pages" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 40000, 40000);
    const orphans = 5;
    for (0..orphans) |i| {
        const bytes = try orphanLeaf(50001 + i);
        defer a.free(bytes);
        _ = try putPage(tmp.dir, bytes);
    }
    var report = try check(tmp.dir, 1, "linear-page-reads");
    defer report.deinit();
    try t.expectEqual(s.Verdict.clean, report.verdict);
    // 313 leaves, 3 interior pages, 1 root.
    try t.expectEqual(@as(u64, 317), report.counts.index_pages);
    try t.expectEqual(@as(u64, orphans), report.counts.orphan_index_pages);
    // One read for the rows, one for reachability; an orphan is read once.
    const line = 2 * report.counts.index_pages + orphans;
    std.debug.print("fsck page reads: pages={d} orphans={d} reads={d} line={d}\n", .{ report.counts.index_pages, orphans, report.counts.index_page_reads, line });
    try t.expect(report.counts.index_page_reads <= line);
}

test "RR-03 page file verdicts are those of the walk per file" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    // 157 leaves under two interior pages and a root.
    try fixture(tmp.dir, 20000, 20000);
    const c = try loadCommit(tmp.dir);
    defer c.deinit(a);
    const root = try loadPage(tmp.dir, c.index.digest);
    try t.expectEqual(@as(u8, 3), root.level);
    const first = try loadPage(tmp.dir, root.children()[0].digest);
    const last = try loadPage(tmp.dir, root.children()[root.count - 1].digest);
    const walk_failed = "reachable index page hash/identity/bounds";
    const orphan_failed = "orphan index page hash/identity";
    var buf: [112]u8 = undefined;
    try expectPages(tmp.dir, "clean", .{ .verdict = .clean, .complete = true });

    const orphan = try orphanLeaf(30001);
    defer a.free(orphan);
    const orphan_digest = try putPage(tmp.dir, orphan);
    try expectPages(tmp.dir, "orphan", .{ .verdict = .clean, .complete = true, .orphans = 1 });
    try write(tmp.dir, try pageAt(orphan_digest, &buf), "damaged orphan");
    try expectPages(tmp.dir, "orphan-damaged", .{ .verdict = .corrupt, .complete = true, .findings = 1, .invariant = orphan_failed });
    try tmp.dir.deleteFile(io, try pageAt(orphan_digest, &buf));

    // A page the walk cannot use hides what is below and after it. Its children are
    // not orphans and nothing is said about them: the report is not complete.
    const inside = [_]struct { digest: ix.Digest, label: []const u8, missing: []const u8 }{
        .{ .digest = c.index.digest, .label = "root-damaged", .missing = "root-missing" },
        .{ .digest = root.children()[0].digest, .label = "interior-damaged", .missing = "interior-missing" },
        .{ .digest = first.children()[64].digest, .label = "leaf-damaged", .missing = "leaf-missing" },
    };
    for (inside) |page| {
        const path = try pageAt(page.digest, &buf);
        const good = try read(tmp.dir, path);
        defer a.free(good);
        // Same length, one changed byte.
        const bad_bytes = try a.dupe(u8, good);
        defer a.free(bad_bytes);
        bad_bytes[bad_bytes.len / 2] ^= 1;
        try write(tmp.dir, path, bad_bytes);
        try expectPages(tmp.dir, page.label, .{ .verdict = .corrupt, .complete = false, .findings = 1, .invariant = walk_failed });
        try tmp.dir.deleteFile(io, path);
        try expectPages(tmp.dir, page.missing, .{ .verdict = .corrupt, .complete = false, .findings = 1, .invariant = walk_failed });
        // A damaged orphan beside it stays unnamed: it cannot be told from a lost page.
        try write(tmp.dir, try pageAt(orphan_digest, buf[0..]), "damaged orphan");
        try expectPages(tmp.dir, "orphan-beside-missing", .{ .verdict = .corrupt, .complete = false, .findings = 1, .invariant = walk_failed });
        try tmp.dir.deleteFile(io, try pageAt(orphan_digest, &buf));
        try write(tmp.dir, try pageAt(page.digest, &buf), good);
    }
    // The last page of the walk hides nothing: every file was already accounted for.
    {
        const digest = last.children()[last.count - 1].digest;
        const good = try read(tmp.dir, try pageAt(digest, &buf));
        defer a.free(good);
        try write(tmp.dir, try pageAt(digest, &buf), "damaged last leaf");
        try expectPages(tmp.dir, "last-leaf-damaged", .{ .verdict = .corrupt, .complete = true, .findings = 1, .invariant = walk_failed });
        try write(tmp.dir, try pageAt(digest, &buf), good);
    }
    const names = [_][]const u8{ "log/local/index/short.page", "log/local/index/" ++ "zz" ** 32 ++ ".page", "log/local/index/" ++ "AB" ** 32 ++ ".page" };
    for (names) |name| {
        try write(tmp.dir, name, orphan);
        defer tmp.dir.deleteFile(io, name) catch {};
        var report = try check(tmp.dir, 128, "wrong-name");
        defer report.deinit();
        report.counts.index_page_reads = 0;
        const json = try report.json(a);
        defer a.free(json);
        std.debug.print("page-report wrong-name {s}\n", .{json});
        try t.expect(!report.clean and hasFinding(report, "index page filename"));
    }
    try expectPages(tmp.dir, "clean-again", .{ .verdict = .clean, .complete = true });
}

test "RR-03 an empty index has orphans only" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 0);
    try expectPages(tmp.dir, "empty-index", .{ .verdict = .clean, .complete = true });
    try tmp.dir.createDirPath(io, "log/local/index");
    const orphan = try orphanLeaf(30001);
    defer a.free(orphan);
    const digest = try putPage(tmp.dir, orphan);
    try expectPages(tmp.dir, "empty-index-orphan", .{ .verdict = .clean, .complete = true, .orphans = 1 });
    var buf: [112]u8 = undefined;
    try write(tmp.dir, try pageAt(digest, &buf), "damaged orphan");
    try expectPages(tmp.dir, "empty-index-orphan-damaged", .{ .verdict = .corrupt, .complete = true, .findings = 1, .invariant = "orphan index page hash/identity" });
}

/// `length` interior pages, each the only child of the one before, above `below`.
fn chain(dir: std.Io.Dir, length: usize, below: ix.Digest) !ix.Digest {
    var digest = below;
    for (0..length) |_| {
        const bytes = try ix.encodeInterior(a, id, 2, &.{.{ .first_seq = 1, .last_seq = 1, .digest = digest }});
        defer a.free(bytes);
        digest = try putPage(dir, bytes);
    }
    return digest;
}

test "RR-03 the walk stops at depth 16 on every path and reads a shared page once" {
    const Shape = enum { chain16, chain17, shared, ladder };
    for ([_]Shape{ .chain16, .chain17, .shared, .ladder }) |shape| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 3, 3);
        var c = try loadCommit(tmp.dir);
        defer c.deinit(a);
        const orphan = try orphanLeaf(30001);
        defer a.free(orphan);
        _ = try putPage(tmp.dir, orphan);
        const leaf = c.index.digest;
        var pages: u64 = 0;
        switch (shape) {
            // The leaf at depth 15, then at depth 16.
            .chain16 => c.index.digest = try chain(tmp.dir, 15, leaf),
            .chain17 => c.index.digest = try chain(tmp.dir, 16, leaf),
            // The same page at depth 1 and again too deep: the second path refuses,
            // although nothing on it is read a second time.
            .shared => {
                const below = try chain(tmp.dir, 8, leaf);
                const long = try chain(tmp.dir, 7, below);
                const bytes = try ix.encodeInterior(a, id, 2, &.{ .{ .first_seq = 1, .last_seq = 1, .digest = below }, .{ .first_seq = 2, .last_seq = 2, .digest = long } });
                defer a.free(bytes);
                c.index.digest = try putPage(tmp.dir, bytes);
            },
            // Every page names the next one twice: 2^10 paths over 11 pages.
            .ladder => {
                for (0..10) |_| {
                    const bytes = try ix.encodeInterior(a, id, 2, &.{ .{ .first_seq = 1, .last_seq = 1, .digest = c.index.digest }, .{ .first_seq = 2, .last_seq = 2, .digest = c.index.digest } });
                    defer a.free(bytes);
                    c.index.digest = try putPage(tmp.dir, bytes);
                }
                pages = 11;
            },
        }
        c.index.height = 2;
        try putCommit(tmp.dir, c);
        const refused = shape == .chain17 or shape == .shared;
        try expectPages(tmp.dir, @tagName(shape), .{ .verdict = .corrupt, .complete = !refused, .findings = 1, .orphans = if (refused) 0 else 1, .invariant = "reachable index page hash/identity/bounds" });
        if (shape == .ladder) {
            var report = try check(tmp.dir, 1, "ladder-reads");
            defer report.deinit();
            // One read by the row walk, which refuses the range of the root; one orphan.
            try t.expectEqual(1 + pages + 1, report.counts.index_page_reads);
        }
    }
}

test "RR-03 a page that fails only in the reachability walk is never clean" {
    for ([_]usize{ 3, 300 }) |n| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, n, n);
        const pages: usize = if (n == 3) 1 else 4;
        defer Guard.page_opens_left = null;
        // The row walk reads every page; then the reachability walk loses each in turn.
        for (pages..2 * pages) |opens| {
            Guard.page_opens_left = opens;
            var report = try check(tmp.dir, 128, "late-page-loss");
            defer report.deinit();
            try t.expect(!report.clean and !report.complete and !report.coverage.index);
            try t.expectEqual(s.Verdict.incomplete, report.verdict);
            try t.expectEqual(@as(u64, 0), report.counts.orphan_index_pages);
        }
        Guard.page_opens_left = 2 * pages;
        var report = try check(tmp.dir, 128, "no-page-loss");
        defer report.deinit();
        try t.expectEqual(s.Verdict.clean, report.verdict);
    }
}
