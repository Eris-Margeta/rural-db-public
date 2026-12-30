//! Offline CLI, read-only guards and exhaustive rebuild publication cuts.
const std = @import("std");
const s = @import("subject");
const f = @import("grove_format");
const S = s.Codec(f);
const ix = S.index;
const t = std.testing;
const a = t.allocator;
const io = t.io;
const at = "2026-11-04T00:00:00Z";
const id = f.Format{ .store_id = .{1} ** 16, .node = "local" };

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
        const segment: u32 = @intCast(i / 100 + 1);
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
        if (options.mode != .read_only) {
            mutations += 1;
            return error.AccessDenied;
        }
        if (fail_page_open and std.mem.endsWith(u8, path, ".page")) return error.AccessDenied;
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

fn commit(dir: std.Io.Dir, node: []const u8) !f.Commit {
    var path: [96]u8 = undefined;
    const nd = try dir.openDir(io, try std.fmt.bufPrint(&path, "log/{s}", .{node}), .{});
    defer nd.close(io);
    return S.meta.load(a, io, nd, .{ .store_id = id.store_id, .node = node });
}
fn damage(dir: std.Io.Dir) !void {
    for ([_][]const u8{ "local", "peer" }, 0..) |node, i| {
        const c = try commit(dir, node);
        defer c.deinit(a);
        var fs = try ix.Filesystem.init(io, dir, .{ .store_id = id.store_id, .node = node });
        var path: [112]u8 = undefined;
        const root_path = try fs.pagePath(c.index.digest, &path);
        const bytes = try read(dir, root_path);
        defer a.free(bytes);
        const page = try ix.decode(bytes, c.index.digest, .{ .store_id = id.store_id, .node = node });
        const child = page.children()[0].digest;
        if (i == 0) try dir.deleteFile(io, root_path) else try write(dir, root_path, "broken root");
        try write(dir, try fs.pagePath(child, &path), "broken child");
    }
}
fn twoNodes(dir: std.Io.Dir) !void {
    try fixture(dir, 257, 257);
    try stream(dir, "peer", 257, 257);
}
fn unchangedHead(old: f.Commit, current: f.Commit) !void {
    try t.expect(f.sameBoundary(old.head, current.head));
    try t.expectEqualSlices(u8, &old.store_id, &current.store_id);
    try t.expectEqualStrings(old.node, current.node);
    try t.expect(current.generation == old.generation or current.generation == old.generation + 1);
}
// Oracle reads every source frame itself; it neither trusts builder rows nor
// uses the repair scanner. Every indexed location/hash is checked independently.
fn oracle(dir: std.Io.Dir, node: []const u8) !void {
    const c = try commit(dir, node);
    defer c.deinit(a);
    try t.expect(f.sameBoundary(c.head, c.index.boundary));
    var fs = try ix.Filesystem.init(io, dir, .{ .store_id = id.store_id, .node = node });
    var idx = try ix.Index.init(a, fs.reader(), .{ .store_id = id.store_id, .node = node }, c.index, 8 * f.index_page_bytes);
    defer idx.deinit();
    var seq: u64 = 0;
    var prev = f.genesis;
    for (1..@as(usize, c.head.segment) + 1) |seg| {
        var buf: [96]u8 = undefined;
        const bytes = try read(dir, try std.fmt.bufPrint(&buf, "log/{s}/seg-{d:0>6}.log", .{ node, seg }));
        defer a.free(bytes);
        var offset: usize = 0;
        while (offset < bytes.len) {
            const frame = try s.frames.decode(bytes[offset..], f.max_receipt);
            const rec = (try s.receipts.decode(frame.frame.payload)).receipt;
            seq += 1;
            try t.expect(s.receipts.v1.verifyNext(node, seq - 1, prev, rec));
            const row = try idx.lookup(seq);
            try t.expectEqual(seq, row.seq);
            try t.expectEqual(@as(u32, @intCast(seg)), row.segment);
            try t.expectEqual(@as(u64, offset), row.offset);
            try t.expectEqual(@as(u32, @intCast(frame.consumed)), row.frame_len);
            try t.expectEqualSlices(u8, &rec.hash, &row.receipt_hash);
            prev = rec.hash;
            offset += frame.consumed;
        }
    }
    try t.expectEqual(c.head.seq, seq);
    try t.expectEqualSlices(u8, &c.head.hash, &prev);
}
fn readOnly(dir: std.Io.Dir, apply_check: bool, label: []const u8) !void {
    const before = try manifest(dir);
    Guard.mutations = 0;
    const v = Guard.table();
    const guarded: std.Io = .{ .userdata = io.userdata, .vtable = &v };
    if (apply_check) {
        var report = try S.checker.check(a, guarded, dir, .{});
        defer report.deinit();
        if (std.mem.eql(u8, label, "valid_check")) {
            try t.expect(report.complete and report.clean);
            try t.expectEqual(s.fsck.Verdict.clean, report.verdict);
            try t.expectEqual(@as(u64, 0), report.counts.findings);
            try t.expectEqual(@as(u8, 0), S.checkExit(&report));
        } else {
            // The fixture retains missing/corrupt index roots; traversal is
            // incomplete. pending_check additionally has an unknown root file.
            try t.expect(!report.complete and !report.clean);
            try t.expectEqual(s.fsck.Verdict.corrupt, report.verdict);
            try t.expect(report.counts.corruptions > 0);
            try t.expectEqual(@as(u8, 6), S.checkExit(&report));
        }
    } else {
        _ = S.rebuild(a, guarded, dir, false, .{}) catch {};
    }
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    const after = try manifest(dir);
    try t.expectEqualSlices(u8, &before, &after);
    std.debug.print("readonly {s} before={s} after={s} mutations=0\n", .{ label, std.fmt.bytesToHex(before, .lower), std.fmt.bytesToHex(after, .lower) });
}
fn binary() ![]u8 {
    return t.environ.getAlloc(a, "RURAL_GROVE_FSCK_BIN") catch return error.RequiredCliBinaryMissing;
}
fn expectRefusal(result: S.Result, code: u8, err: anyerror) !void {
    try t.expectEqual(code, result.exit_code);
    const json = try std.json.parseFromSlice(std.json.Value, a, result.json, .{});
    defer json.deinit();
    const report = json.value.object;
    try t.expectEqualStrings("refused", report.get("operation_status").?.string);
    try t.expectEqualStrings(@errorName(err), report.get("error_name").?.string);
    try t.expect(!report.get("complete").?.bool);
    try t.expect(!report.get("clean").?.bool);
    try t.expect(!report.get("whole_store_verified").?.bool);
}
fn runCli(dir: std.Io.Dir, flags: []const []const u8) !std.process.RunResult {
    const exe = try binary();
    defer a.free(exe);
    var pathbuf: [4096]u8 = undefined;
    const path = pathbuf[0..try dir.realPath(io, &pathbuf)];
    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(a);
    try args.appendSlice(a, &.{ exe, "--store", path });
    try args.appendSlice(a, flags);
    return std.process.run(a, io, .{ .argv = args.items, .stdout_limit = .limited(65536), .stderr_limit = .limited(8192) });
}
fn cli(dir: std.Io.Dir, flags: []const []const u8, expected: u8, label: []const u8, readonly: bool) !void {
    const before = try manifest(dir);
    const result = try runCli(dir, flags);
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    try t.expectEqual(std.process.Child.Term{ .exited = expected }, result.term);
    const usage = "usage: rural-grove-fsck --store <dir> (--check | --rebuild-index [--apply]) --json\n";
    try t.expectEqualStrings(if (expected == 2) usage else "", result.stderr);
    const json = try std.json.parseFromSlice(std.json.Value, a, result.stdout, .{});
    defer json.deinit();
    const clean_check = std.mem.eql(u8, label, "clean_check");
    try t.expectEqual(clean_check, json.value.object.get("complete").?.bool);
    try t.expectEqual(clean_check, json.value.object.get("clean").?.bool);
    if (json.value.object.get("verdict") != null) try certification(expected, json.value.object.get("complete").?.bool, json.value.object.get("clean").?.bool);
    if (json.value.object.get("whole_store_verified")) |v| try t.expect(!v.bool);
    if (std.mem.eql(u8, label, "clean_check")) {
        try t.expectEqualStrings("clean", json.value.object.get("verdict").?.string);
        const coverage = json.value.object.get("coverage").?.object;
        for ([_][]const u8{ "blobs", "sealed_redaction_relations", "supplied_tree_roots", "recovery_proof_anchoring" }) |key| try t.expect(coverage.get(key).?.bool);
        try t.expect(coverage.get("receipts").?.bool);
    }
    if (expected == 0 and !clean_check) {
        try t.expectEqualStrings("rebuild_index", json.value.object.get("operation").?.string);
        try t.expectEqualStrings(if (readonly) "planned" else "rebuilt", json.value.object.get("operation_status").?.string);
    }
    if (readonly) {
        const after = try manifest(dir);
        try t.expectEqualSlices(u8, &before, &after);
        std.debug.print("cli {s} exit={d} before={s} after={s}\n", .{ label, expected, std.fmt.bytesToHex(before, .lower), std.fmt.bytesToHex(after, .lower) });
    } else std.debug.print("cli {s} exit={d}\n", .{ label, expected });
}

test "closed-store CLI retains 128 findings and flags truncation only at 129" {
    const Report = struct {
        counts: struct { findings: usize, unacknowledged: usize, orphan_temps: usize },
        findings: []const s.fsck.Finding,
        findings_truncated: bool,
        first_failure: ?s.fsck.Finding,
        coverage: s.fsck.Coverage,
        complete: bool,
        clean: bool,
        verdict: s.fsck.Verdict,
    };
    const hostile = "unpublished\n\x1b\".tmp";
    for ([_]usize{ 128, 129 }) |total| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 1, 1);
        var names: [129][24]u8 = undefined;
        var pending = std.StringHashMap(void).init(a);
        defer pending.deinit();
        for (names[0..total], 0..) |*buf, i| {
            const path = if (total == 128 and i == 0) hostile else try std.fmt.bufPrint(buf, "unpublished-{d}.tmp", .{i});
            try write(tmp.dir, path, "pending");
            try pending.put(path, {});
        }

        const before = try manifest(tmp.dir);
        const result = try runCli(tmp.dir, &.{ "--check", "--json" });
        defer a.free(result.stdout);
        defer a.free(result.stderr);
        try t.expectEqualDeep(before, try manifest(tmp.dir));
        try t.expectEqual(std.process.Child.Term{ .exited = 6 }, result.term);
        try t.expectEqual(0, result.stderr.len);
        try t.expect(std.mem.endsWith(u8, result.stdout, "\n"));
        const record = result.stdout[0 .. result.stdout.len - 1];
        for (record) |byte| try t.expect(!std.ascii.isControl(byte));
        const json = try std.json.parseFromSlice(Report, a, record, .{ .ignore_unknown_fields = true });
        defer json.deinit();
        const report = json.value;
        try t.expectEqual(total, report.counts.findings);
        try t.expectEqual(total, report.counts.unacknowledged);
        try t.expectEqual(total, report.counts.orphan_temps);
        try t.expectEqual(128, report.findings.len);
        try t.expectEqual(total > 128, report.findings_truncated);
        try t.expect(report.complete and !report.clean);
        try t.expectEqual(s.fsck.Verdict.unacknowledged, report.verdict);
        inline for (std.meta.fields(s.fsck.Coverage)) |field| try t.expect(@field(report.coverage, field.name));
        const first = report.first_failure orelse return error.MissingFirstFailure;
        try t.expectEqual(s.fsck.Category.unacknowledged, first.category);
        try t.expect(pending.contains(first.path));
        for (report.findings) |finding| {
            try t.expectEqual(s.fsck.Category.unacknowledged, finding.category);
            try t.expect(pending.remove(finding.path));
        }
        // At the cap every filename, including the hostile one, must round-trip.
        try t.expectEqual(total - 128, pending.count());
    }
}

test "actual CLI named argument exit and report cases require binary" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    const Case = struct { label: []const u8, flags: []const []const u8, code: u8 };
    const cases = [_]Case{
        .{ .label = "clean_check", .flags = &.{ "--check", "--json" }, .code = 0 },
        .{ .label = "readonly_plan", .flags = &.{ "--rebuild-index", "--json" }, .code = 0 },
        .{ .label = "missing_mode", .flags = &.{"--json"}, .code = 2 },
        .{ .label = "missing_json", .flags = &.{"--check"}, .code = 2 },
        .{ .label = "unknown_flag", .flags = &.{ "--check", "--json", "--bad" }, .code = 2 },
        .{ .label = "duplicate_check", .flags = &.{ "--check", "--check", "--json" }, .code = 2 },
        .{ .label = "duplicate_store", .flags = &.{ "--check", "--json", "--store", "elsewhere" }, .code = 2 },
        .{ .label = "duplicate_json", .flags = &.{ "--check", "--json", "--json" }, .code = 2 },
        .{ .label = "duplicate_apply", .flags = &.{ "--rebuild-index", "--apply", "--apply", "--json" }, .code = 2 },
        .{ .label = "incompatible_modes", .flags = &.{ "--check", "--rebuild-index", "--json" }, .code = 2 },
        .{ .label = "apply_check", .flags = &.{ "--check", "--apply", "--json" }, .code = 2 },
        .{ .label = "removed_upgrade_copy", .flags = &.{ "--upgrade-copy", "--json" }, .code = 2 },
        .{ .label = "removed_output", .flags = &.{ "--check", "--json", "--output", "absent" }, .code = 2 },
        .{ .label = "removed_local_node", .flags = &.{ "--check", "--json", "--local-node", "local" }, .code = 2 },
    };
    for (cases) |case| try cli(tmp.dir, case.flags, case.code, case.label, true);
    const lock = try tmp.dir.openFile(io, "LOCK", .{});
    defer lock.close(io);
    try lock.lock(io, .exclusive);
    try cli(tmp.dir, &.{ "--check", "--json" }, 3, "live_lock_check", true);
    try cli(tmp.dir, &.{ "--rebuild-index", "--apply", "--json" }, 3, "live_lock_apply", true);
    lock.unlock(io);
    try tmp.dir.deleteFile(io, "LOCK");
    try cli(tmp.dir, &.{ "--check", "--json" }, 3, "missing_lock_check", true);
    try cli(tmp.dir, &.{ "--rebuild-index", "--json" }, 3, "missing_lock_plan", true);
    try write(tmp.dir, "LOCK", "");
    try tmp.dir.deleteFile(io, "FORMAT");
    try cli(tmp.dir, &.{ "--check", "--json" }, 3, "legacy_unmarked", true);
    try cli(tmp.dir, &.{ "--rebuild-index", "--apply", "--json" }, 3, "legacy_rebuild", true);
    const bytes = try f.encodeFormat(a, id);
    defer a.free(bytes);
    bytes[8] = 3;
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
    try write(tmp.dir, "FORMAT", bytes);
    try cli(tmp.dir, &.{ "--check", "--json" }, 3, "unknown_format", true);
    try cli(tmp.dir, &.{ "--rebuild-index", "--json" }, 3, "unknown_format_plan", true);
    try tmp.dir.deleteFile(io, "FORMAT");
    try tmp.dir.symLink(io, "LOCK", "FORMAT", .{});
    try cli(tmp.dir, &.{ "--check", "--json" }, 6, "symlink_format", true);
    try cli(tmp.dir, &.{ "--rebuild-index", "--apply", "--json" }, 6, "symlink_apply", true);
    try tmp.dir.deleteFile(io, "FORMAT");
    try marker(tmp.dir, id);
    try write(tmp.dir, "log/local/COMMIT.A", "bad");
    try cli(tmp.dir, &.{ "--check", "--json" }, 6, "corrupt_commit_check", true);
    try cli(tmp.dir, &.{ "--rebuild-index", "--apply", "--json" }, 6, "corrupt_commit_apply", true);
    std.debug.print("cli named cases=26\n", .{});
}

test "actual CLI absent store and symlink path components never create a store" {
    const exe = try binary();
    defer a.free(exe);
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var pathbuf: [4096]u8 = undefined;
    const base = pathbuf[0..try tmp.dir.realPath(io, &pathbuf)];
    const missing = try std.fmt.allocPrint(a, "{s}/absent", .{base});
    defer a.free(missing);
    const before = try manifest(tmp.dir);
    const result = try std.process.run(a, io, .{ .argv = &.{ exe, "--store", missing, "--check", "--json" } });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    try t.expectEqual(std.process.Child.Term{ .exited = 3 }, result.term);
    const after = try manifest(tmp.dir);
    try t.expectEqualSlices(u8, &before, &after);
    try tmp.dir.createDir(io, "actual", .default_dir);
    try tmp.dir.symLink(io, "actual", "link", .{ .is_directory = true });
    const linked = try std.fmt.allocPrint(a, "{s}/link", .{base});
    defer a.free(linked);
    const r = try S.run(a, io, &.{ "--store", linked, "--check", "--json" });
    defer r.deinit(a);
    try t.expectEqual(@as(u8, 6), r.exit_code);
    const child = try tmp.dir.openDir(io, "actual", .{ .iterate = true });
    defer child.close(io);
    // Exercise the same store symlink in an actual child process as well.
    const symlink_result = try std.process.run(a, io, .{ .argv = &.{ exe, "--store", linked, "--check", "--json" } });
    defer a.free(symlink_result.stdout);
    defer a.free(symlink_result.stderr);
    try t.expectEqual(std.process.Child.Term{ .exited = 6 }, symlink_result.term);
    std.debug.print("cli absent_store exit=3; symlink_store exit=6\n", .{});
}

test "check and rebuild plan make zero mutation calls with identical manifests" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try twoNodes(tmp.dir);
    try readOnly(tmp.dir, true, "valid_check");
    try readOnly(tmp.dir, false, "valid_plan");
    try damage(tmp.dir);
    try readOnly(tmp.dir, true, "damaged_index_check");
    try readOnly(tmp.dir, false, "damaged_index_plan");
    try write(tmp.dir, "recovery.intent", "pending");
    try readOnly(tmp.dir, true, "pending_check");
    try readOnly(tmp.dir, false, "pending_plan");
}

fn embedderManifest(store: std.Io.Dir) ![32]u8 {
    const dir = try store.openDir(io, ".embedder", .{ .iterate = true, .follow_symlinks = false });
    defer dir.close(io);
    return manifest(dir);
}

fn expectInventoryRefusal(store: std.Io.Dir, expected: anyerror) !void {
    const before = try manifest(store);
    const v = Guard.table();
    const guarded: std.Io = .{ .userdata = io.userdata, .vtable = &v };
    Guard.mutations = 0;
    for ([_]bool{ false, true }) |apply| {
        try t.expectError(expected, S.rebuild(a, guarded, store, apply, .{}));
    }
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    try t.expectEqualDeep(before, try manifest(store));
}

test "rebuild leaves the root embedder subtree opaque and inspects a nested lookalike" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    try tmp.dir.createDirPath(io, ".embedder/jobs");
    try write(tmp.dir, ".embedder/jobs/recovery.intent", "\x00private\xff");
    const private_before = try embedderManifest(tmp.dir);
    try cli(tmp.dir, &.{ "--rebuild-index", "--json" }, 0, "opaque_plan", true);
    try cli(tmp.dir, &.{ "--rebuild-index", "--apply", "--json" }, 0, "opaque_apply", false);
    try t.expectEqualDeep(private_before, try embedderManifest(tmp.dir));
    try oracle(tmp.dir, "local");

    const nested = "log/local/.embedder";
    try tmp.dir.createDirPath(io, nested);
    try write(tmp.dir, nested ++ "/recovery.intent", "pending");
    try expectInventoryRefusal(tmp.dir, error.PendingRecovery);
    try tmp.dir.deleteFile(io, nested ++ "/recovery.intent");
    try tmp.dir.symLink(io, "../COMMIT.A", nested ++ "/link", .{});
    try expectInventoryRefusal(tmp.dir, error.Corrupt);
}

test "rebuild refuses a file or directory symlink named .embedder at the root" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    try write(tmp.dir, ".embedder", "file");
    try expectInventoryRefusal(tmp.dir, error.Corrupt);
    try tmp.dir.deleteFile(io, ".embedder");
    try tmp.dir.symLink(io, "log", ".embedder", .{ .is_directory = true });
    try expectInventoryRefusal(tmp.dir, error.Corrupt);
}

test "rebuild missing and corrupt pages across two nodes preserves acknowledged heads" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try twoNodes(tmp.dir);
    const old = try commit(tmp.dir, "local");
    defer old.deinit(a);
    const peer = try commit(tmp.dir, "peer");
    defer peer.deinit(a);
    try damage(tmp.dir);
    try cli(tmp.dir, &.{ "--rebuild-index", "--json" }, 0, "damaged_index_plan", true);
    const stats = try S.rebuild(a, io, tmp.dir, true, .{});
    try t.expectEqual(@as(u64, 2), stats.nodes);
    try t.expectEqual(@as(u64, 514), stats.frames);
    try t.expectEqual(@as(u64, 2), stats.commit_replacements);
    try t.expectEqual(@as(u64, 8), stats.pages);
    for ([_]f.Commit{ old, peer }) |before| {
        const current = try commit(tmp.dir, before.node);
        defer current.deinit(a);
        try unchangedHead(before, current);
        try t.expectEqual(before.generation + 1, current.generation);
        try oracle(tmp.dir, before.node);
    }
    var report = try S.checker.check(a, io, tmp.dir, .{});
    defer report.deinit();
    try t.expectEqual(s.fsck.Verdict.clean, report.verdict);
    try t.expect(report.complete and report.clean);
    try t.expectEqual(@as(u64, 0), report.counts.findings);
    try cli(tmp.dir, &.{ "--rebuild-index", "--apply", "--json" }, 0, "apply_rebuild", false);
    try oracle(tmp.dir, "local");
    try oracle(tmp.dir, "peer");
}

const Faults = struct {
    const Event = struct { kind: S.Cut, after: bool };
    events: [1024]Event = undefined,
    count: usize = 0,
    fail_at: ?usize = null,
    page_synced: bool = true,
    page_installed: bool = false,
    page_directory_synced: bool = true,
    commit_synced: bool = false,
    fn visit(ctx: *anyopaque, kind: S.Cut, after: bool) !void {
        const self: *Faults = @ptrCast(@alignCast(ctx));
        if (kind == .page_create and !after) self.page_synced = false;
        if (kind == .page_sync and after) self.page_synced = true;
        if (kind == .page_install and !after and !self.page_synced) return error.UnsyncedPage;
        if (kind == .page_install and after) {
            self.page_installed = true;
            self.page_directory_synced = false;
        }
        if (kind == .directory_sync and after and self.page_installed) self.page_directory_synced = true;
        if (kind == .commit_create and !after) {
            self.commit_synced = false;
            if (!self.page_synced or !self.page_directory_synced) return error.UnsyncedPages;
        }
        if (kind == .commit_sync and after) self.commit_synced = true;
        if (kind == .commit_install and !after and (!self.commit_synced or !self.page_synced or !self.page_directory_synced)) return error.UnsyncedCommit;
        const ordinal = self.count;
        self.events[ordinal] = .{ .kind = kind, .after = after };
        self.count += 1;
        if (self.fail_at == ordinal) return error.InjectedFailure;
    }
    fn options(self: *Faults) S.Options {
        return .{ .hook = .{ .context = self, .visit = visit } };
    }
};

test "all page installation and COMMIT cuts restart with exact heads or explicit refusal" {
    var base = t.tmpDir(.{ .iterate = true });
    defer base.cleanup();
    try twoNodes(base.dir);
    try damage(base.dir);
    var trace: Faults = .{};
    _ = try S.rebuild(a, io, base.dir, true, trace.options());
    var seen = std.EnumArray(S.Cut, [2]usize).initFill(.{ 0, 0 });
    var empty_slots = [_]usize{ 0, 0 };
    for (trace.events[0..trace.count], 0..) |event, ordinal| {
        seen.getPtr(event.kind)[@intFromBool(event.after)] += 1;
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try twoNodes(tmp.dir);
        try damage(tmp.dir);
        const old = try commit(tmp.dir, "local");
        defer old.deinit(a);
        const peer = try commit(tmp.dir, "peer");
        defer peer.deinit(a);
        var faults = Faults{ .fail_at = ordinal };
        try t.expectError(error.InjectedFailure, auditedRebuild(tmp.dir, faults.options()));
        try t.expectEqual(ordinal + 1, faults.count);
        for ([_]f.Commit{ old, peer }) |before| {
            const current = try commit(tmp.dir, before.node);
            defer current.deinit(a);
            try unchangedHead(before, current);
            if (current.generation == before.generation + 1) try oracle(tmp.dir, before.node);
        }
        // A fresh checker never selects an older generation or hides damage.
        var report = try S.checker.check(a, io, tmp.dir, .{});
        defer report.deinit();
        // A COMMIT slot that exists but was not written yet, beside a valid slot, is an interrupted write
        //: the checker says so, and only at these cuts.
        const empty_slot = (event.kind == .commit_create and event.after) or (event.kind == .commit_write and !event.after);
        if (empty_slot) {
            // The nodes are rebuilt one after the other: while the second one is still damaged the verdict stays
            // corrupt, and the interrupted slot of the first is reported beside it.
            const pending = report.counts.corruptions != 0;
            empty_slots[@intFromBool(pending)] += 1;
            try t.expectEqual(if (pending) s.fsck.Verdict.corrupt else s.fsck.Verdict.unacknowledged, report.verdict);
            try t.expectEqual(@as(u64, 0), report.counts.io_failures);
            var interrupted: usize = 0;
            for (report.findings.items) |finding| {
                if (std.mem.startsWith(u8, finding.invariant, "interrupted COMMIT slot write")) interrupted += 1;
            }
            try t.expectEqual(@as(usize, 1), interrupted);
        } else try t.expect(report.verdict == .clean or report.verdict == .corrupt);
        try t.expectEqual(report.verdict == .clean, report.clean);
        if (report.verdict == .clean) {
            try t.expect(report.complete);
            try t.expectEqual(@as(u64, 0), report.counts.findings);
            try oracle(tmp.dir, "local");
            try oracle(tmp.dir, "peer");
        }
        // Fresh fenced explicit retry can use retained, unreachable staging.
        const retry = try S.rebuild(a, io, tmp.dir, true, .{});
        try t.expectEqual(@as(u64, 2), retry.commit_replacements);
        try oracle(tmp.dir, "local");
        try oracle(tmp.dir, "peer");
        std.debug.print("fault ordinal={d} kind={s} after={} restart={s} heads=preserved retry=verified\n", .{ ordinal, @tagName(event.kind), event.after, @tagName(report.verdict) });
    }
    try t.expectEqual(@as(usize, 132), trace.count);
    try t.expectEqual([_]usize{ 2, 2 }, empty_slots);
    for (std.enums.values(S.Cut)) |kind| {
        const counts = seen.get(kind);
        const expected: usize = switch (kind) {
            .directory_sync => 12,
            .page_create, .page_write, .page_sync, .page_verify, .page_install => 8,
            else => 2,
        };
        try t.expectEqual(expected, counts[0]);
        try t.expectEqual(expected, counts[1]);
        std.debug.print("cut {s} before={d} after={d}\n", .{ @tagName(kind), counts[0], counts[1] });
    }
    std.debug.print("fault exercised={d} expected={d} omissions=0\n", .{ trace.count, trace.count });
}

test "corrupt COMMIT or any committed node frame refuses before repair writes" {
    for (0..4) |kind| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try twoNodes(tmp.dir);
        try damage(tmp.dir);
        if (kind == 0) try write(tmp.dir, "log/peer/COMMIT.A", "corrupt") else if (kind == 1) try write(tmp.dir, "log/peer/seg-000003.log", "corrupt") else if (kind == 2) try write(tmp.dir, "log/peer/seg-000004.log", "") else try write(tmp.dir, "recovery.intent", "pending");
        const before = try manifest(tmp.dir);
        const v = Guard.table();
        Guard.mutations = 0;
        const err: anyerror = if (S.rebuild(a, .{ .userdata = io.userdata, .vtable = &v }, tmp.dir, true, .{})) |_| error.UnexpectedSuccess else |e| e;
        try t.expect(err == error.Corrupt or err == error.PendingRecovery);
        try t.expectEqual(@as(usize, 0), Guard.mutations);
        const after = try manifest(tmp.dir);
        try t.expectEqualSlices(u8, &before, &after);
        std.debug.print("preflight kind={d} error={s} mutations=0\n", .{ kind, @errorName(err) });
    }
}

test "rebuild accepts the exact committed end and refuses one trailing byte before writes" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    try stream(tmp.dir, "peer", 2, 2);
    const local = try commit(tmp.dir, "local");
    defer local.deinit(a);
    const peer = try commit(tmp.dir, "peer");
    defer peer.deinit(a);
    const segment = "log/peer/seg-000001.log";
    try t.expectEqual(@as(u32, 1), peer.head.segment);
    try t.expectEqual(peer.head.end, (try tmp.dir.statFile(io, segment, .{})).size);

    const v = Guard.table();
    const guarded: std.Io = .{ .userdata = io.userdata, .vtable = &v };
    Guard.mutations = 0;
    const exact_end = try manifest(tmp.dir);
    const plan = try S.rebuild(a, guarded, tmp.dir, false, .{});
    try t.expectEqual(@as(u64, 2), plan.nodes);
    try t.expectEqual(local.head.seq + peer.head.seq, plan.frames);
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    try t.expectEqualDeep(exact_end, try manifest(tmp.dir));

    {
        const file = try tmp.dir.openFile(io, segment, .{ .mode = .write_only });
        defer file.close(io);
        try file.writePositionalAll(io, "\xa5", peer.head.end);
        try t.expectEqual(peer.head.end + 1, (try file.stat(io)).size);
    }
    const with_tail = try manifest(tmp.dir);
    for ([_]bool{ false, true }) |apply| {
        try t.expectError(error.PendingRecovery, S.rebuild(a, guarded, tmp.dir, apply, .{}));
    }
    var pathbuf: [4096]u8 = undefined;
    const path = pathbuf[0..try tmp.dir.realPath(io, &pathbuf)];
    const result = try S.run(a, guarded, &.{ "--store", path, "--rebuild-index", "--apply", "--json" });
    defer result.deinit(a);
    try expectRefusal(result, 6, error.PendingRecovery);
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    try t.expectEqualDeep(with_tail, try manifest(tmp.dir));
    for ([_]f.Commit{ local, peer }) |old| {
        const current = try commit(tmp.dir, old.node);
        defer current.deinit(a);
        try t.expectEqualDeep(old, current);
    }
}

test "negative controls catch lock creation incomplete certification and early COMMIT" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const v = Guard.table();
    Guard.mutations = 0;
    const guarded: std.Io = .{ .userdata = io.userdata, .vtable = &v };
    try t.expectError(error.AccessDenied, tmp.dir.createFile(guarded, "LOCK", .{}));
    try t.expectEqual(@as(usize, 1), Guard.mutations);
    var report = s.fsck.Report{ .allocator = a, .limit = 0 };
    defer report.deinit();
    try t.expectEqual(@as(u8, 3), S.checkExit(&report));
    try t.expectError(error.IncompleteCertified, certification(0, report.complete, report.clean));
    report.verdict = .clean;
    try t.expectEqual(@as(u8, 3), S.checkExit(&report));
    report.complete = true;
    try t.expectEqual(@as(u8, 3), S.checkExit(&report));
    report.clean = true;
    try t.expectEqual(@as(u8, 0), S.checkExit(&report));
    report.counts.findings = 1;
    try t.expectEqual(@as(u8, 3), S.checkExit(&report));
    // The same page/publication-order oracle rejects the intentionally wrong order.
    var order: Faults = .{};
    try Faults.visit(&order, .page_create, false);
    try t.expectError(error.UnsyncedPage, Faults.visit(&order, .page_install, false));
    order.page_directory_synced = false;
    try t.expectError(error.UnsyncedPages, Faults.visit(&order, .commit_create, false));
    order.commit_synced = true;
    try t.expectError(error.UnsyncedCommit, Faults.visit(&order, .commit_install, false));
    std.debug.print("negative controls rejected=3 expected=3\n", .{});
}

// Allow writes/sync only to freshly created rebuild staging inodes and
// directories. Read-only segment/heads/FORMAT/intent handles cannot be mutated.
const Audit = struct {
    const Kind = enum { slot, read_only, directory, staging };
    var handles: [4096]Kind = .{.read_only} ** 4096;
    var commit_replacements: usize = 0;
    var page_installs: usize = 0;
    fn record(file: std.Io.File, kind: Kind) void {
        handles[@intCast(file.handle)] = kind;
    }
    fn stage(path: []const u8) bool {
        return path.len == 46 and std.mem.startsWith(u8, path, "rebuild-") and std.mem.endsWith(u8, path, ".stage");
    }
    fn create(ctx: ?*anyopaque, dir: std.Io.Dir, path: []const u8, opts: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
        const slot = std.mem.eql(u8, path, "COMMIT.A") or std.mem.eql(u8, path, "COMMIT.B");
        if ((!slot and !stage(path)) or !opts.exclusive or (slot and opts.truncate)) {
            Guard.mutations += 1;
            return error.AccessDenied;
        }
        const file = try io.vtable.dirCreateFile(ctx, dir, path, opts);
        record(file, if (slot) .slot else .staging);
        return file;
    }
    fn open(ctx: ?*anyopaque, dir: std.Io.Dir, path: []const u8, opts: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        const slot = std.mem.eql(u8, path, "COMMIT.A") or std.mem.eql(u8, path, "COMMIT.B");
        if (opts.mode != .read_only and !slot) {
            Guard.mutations += 1;
            return error.AccessDenied;
        }
        const file = try io.vtable.dirOpenFile(ctx, dir, path, opts);
        record(file, if (slot and opts.mode != .read_only) .slot else if (opts.allow_directory and std.mem.eql(u8, path, ".")) .directory else .read_only);
        return file;
    }
    fn writeAt(ctx: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        if (handles[@intCast(file.handle)] != .staging and handles[@intCast(file.handle)] != .slot) {
            Guard.mutations += 1;
            return error.AccessDenied;
        }
        const written = try io.vtable.fileWritePositional(ctx, file, header, data, splat, offset);
        if (handles[@intCast(file.handle)] == .slot) commit_replacements += 1;
        return written;
    }
    fn syncFile(ctx: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (handles[@intCast(file.handle)] == .read_only) {
            Guard.mutations += 1;
            return error.InputOutput;
        }
        return io.vtable.fileSync(ctx, file);
    }
    fn rename(ctx: ?*anyopaque, dir: std.Io.Dir, src: []const u8, dest_dir: std.Io.Dir, dest: []const u8) std.Io.Dir.RenameError!void {
        if (!stage(src) or dest.len != 69 or !std.mem.endsWith(u8, dest, ".page")) {
            Guard.mutations += 1;
            return error.AccessDenied;
        }
        try io.vtable.dirRename(ctx, dir, src, dest_dir, dest);
        page_installs += 1;
    }
    fn mkdir(ctx: ?*anyopaque, dir: std.Io.Dir, path: []const u8, perms: std.Io.Dir.Permissions) std.Io.Dir.CreateDirError!void {
        if (!std.mem.eql(u8, path, "index")) {
            Guard.mutations += 1;
            return error.AccessDenied;
        }
        return io.vtable.dirCreateDir(ctx, dir, path, perms);
    }
    fn table() std.Io.VTable {
        handles = .{.read_only} ** 4096;
        commit_replacements = 0;
        page_installs = 0;
        Guard.mutations = 0;
        var v = Guard.table();
        v.dirCreateFile = create;
        v.dirOpenFile = open;
        v.fileWritePositional = writeAt;
        v.fileSync = syncFile;
        v.dirRename = rename;
        v.dirCreateDir = mkdir;
        return v;
    }
};
fn auditedRebuild(dir: std.Io.Dir, options: S.Options) !S.Stats {
    const v = Audit.table();
    const outcome = S.rebuild(a, .{ .userdata = io.userdata, .vtable = &v }, dir, true, options);
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    return outcome;
}

test "apply I/O guard proves zero segment heads FORMAT or repair-intent writes and syncs" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try twoNodes(tmp.dir);
    try damage(tmp.dir);
    const stats = try auditedRebuild(tmp.dir, .{});
    try t.expectEqual(@as(u64, 2), stats.commit_replacements);
    try t.expectEqual(@as(usize, 2), Audit.commit_replacements);
    try t.expectEqual(@as(usize, 8), Audit.page_installs);
    std.debug.print("apply audit forbidden_mutations=0 COMMIT_replacements=2 page_installs=8\n", .{});
}

test "empty store and fanout boundaries rebuild without historical row storage" {
    for ([_]usize{ 0, 1, 128, 129, 16384, 16385 }) |n| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, n, n);
        const old = try commit(tmp.dir, "local");
        defer old.deinit(a);
        const stats = try auditedRebuild(tmp.dir, .{});
        try t.expectEqual(@as(u64, 1), stats.commit_replacements);
        try t.expectEqual(@as(usize, 128), stats.batch_rows);
        const current = try commit(tmp.dir, "local");
        defer current.deinit(a);
        try unchangedHead(old, current);
        if (n > 0) try oracle(tmp.dir, "local") else try t.expectEqual(@as(u8, 0), current.index.height);
        std.debug.print("frontier n={d} height={d} pages={d} batch_rows={d}\n", .{ n, current.index.height, stats.pages, stats.batch_rows });
    }
}

fn certification(exit_code: u8, complete: bool, clean: bool) !void {
    if (exit_code == 0 and (!complete or !clean)) return error.IncompleteCertified;
}

test "physical early COMMIT publication is rejected by the same sync-order oracle" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 1, 1);
    var c = try commit(tmp.dir, "local");
    defer c.deinit(a);
    var fs = try ix.Filesystem.init(io, tmp.dir, id);
    var pathbuf: [112]u8 = undefined;
    const path = try fs.pagePath(c.index.digest, &pathbuf);
    const page = try read(tmp.dir, path);
    defer a.free(page);
    // Re-create the referenced page without syncing its new inode, then
    // physically publish COMMIT. Page bytes being readable is insufficient.
    try tmp.dir.deleteFile(io, path);
    var order: Faults = .{};
    try Faults.visit(&order, .page_create, false);
    try write(tmp.dir, path, page);
    try Faults.visit(&order, .page_create, true);
    try Faults.visit(&order, .page_write, false);
    try Faults.visit(&order, .page_write, true);
    c.generation += 1;
    const bytes = try f.encodeCommitSlot(a, c);
    defer a.free(bytes);
    try write(tmp.dir, "log/local/COMMIT.B", bytes);
    // The oracle used for every production cut refuses the observed ordering.
    try t.expectError(error.UnsyncedPages, Faults.visit(&order, .commit_create, false));
    try oracle(tmp.dir, "local");
    std.debug.print("negative physical early COMMIT rejected despite readable valid index\n", .{});
}

test "existing fence spans publication and a changed generation refuses COMMIT replacement" {
    const Change = struct {
        dir: std.Io.Dir,
        changed: bool = false,
        checks: usize = 0,
        fn visit(ctx: *anyopaque, kind: S.Cut, after: bool) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const lock = try self.dir.openFile(io, "LOCK", .{});
            defer lock.close(io);
            try t.expect(!try lock.tryLock(io, .exclusive));
            self.checks += 1;
            if (kind == .generation_check and !after and !self.changed) {
                var c = try commit(self.dir, "local");
                defer c.deinit(a);
                c.generation += 1;
                try putCommit(self.dir, c);
                self.changed = true;
            }
        }
    };
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    const old = try commit(tmp.dir, "local");
    defer old.deinit(a);
    var change = Change{ .dir = tmp.dir };
    try t.expectError(error.GenerationChanged, S.rebuild(a, io, tmp.dir, true, .{ .hook = .{ .context = &change, .visit = Change.visit } }));
    try t.expect(change.changed and change.checks > 0);
    const current = try commit(tmp.dir, "local");
    defer current.deinit(a);
    try t.expectEqual(old.generation + 1, current.generation);
    try t.expect(f.sameBoundary(old.head, current.head));
    try t.expect(std.meta.eql(old.index, current.index));
    std.debug.print("fence checks={d} generation_changed refused before COMMIT replacement\n", .{change.checks});
}

test "usage missing store value and all read failures remain typed nonzero reports" {
    for ([_][]const []const u8{ &.{ "--check", "--json" }, &.{"--store"}, &.{ "--store", "--check", "--json" }, &.{ "--store", "", "--check", "--json" } }) |args| {
        try t.expectError(error.Usage, S.parse(args));
    }
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    const before = try manifest(tmp.dir);
    Guard.fail_read = true;
    defer Guard.fail_read = false;
    Guard.mutations = 0;
    const v = Guard.table();
    var report = try S.checker.check(a, .{ .userdata = io.userdata, .vtable = &v }, tmp.dir, .{});
    defer report.deinit();
    try t.expectEqual(s.fsck.Verdict.io_error, report.verdict);
    try t.expectEqual(@as(u8, 3), S.checkExit(&report));
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    const after = try manifest(tmp.dir);
    try t.expectEqualSlices(u8, &before, &after);
}

test "store path entry points reject empty and embedded NUL paths and accept a valid sibling" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "sibling", .default_dir);
    const sibling = try tmp.dir.openDir(io, "sibling", .{});
    defer sibling.close(io);
    try fixture(sibling, 3, 3);
    var pathbuf: [4096]u8 = undefined;
    const base = pathbuf[0..try tmp.dir.realPath(io, &pathbuf)];
    const valid = try std.fmt.allocPrint(a, "{s}/sibling", .{base});
    defer a.free(valid);
    const embedded_nul = try std.fmt.allocPrint(a, "{s}\x00/invalid", .{valid});
    defer a.free(embedded_nul);

    const before = try manifest(tmp.dir);
    const v = Guard.table();
    const guarded: std.Io = .{ .userdata = io.userdata, .vtable = &v };
    Guard.mutations = 0;
    for ([_][]const u8{ "", embedded_nul }) |path| {
        try t.expectError(error.Usage, S.openStore(guarded, path));
        const result = try S.run(a, guarded, &.{ "--store", path, "--check", "--json" });
        defer result.deinit(a);
        try expectRefusal(result, 2, error.Usage);
    }
    const result = try S.run(a, guarded, &.{ "--store", valid, "--check", "--json" });
    defer result.deinit(a);
    try t.expectEqual(@as(u8, 0), result.exit_code);
    try t.expectEqual(@as(usize, 0), Guard.mutations);
    try t.expectEqualDeep(before, try manifest(tmp.dir));
}

test "missing index directory creation and parent sync cuts never change committed heads" {
    for (0..4) |ordinal| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir, 3, 3);
        const old = try commit(tmp.dir, "local");
        defer old.deinit(a);
        try tmp.dir.deleteTree(io, "log/local/index");
        var faults = Faults{ .fail_at = ordinal };
        try t.expectError(error.InjectedFailure, auditedRebuild(tmp.dir, faults.options()));
        const current = try commit(tmp.dir, "local");
        defer current.deinit(a);
        try t.expectEqual(old.generation, current.generation);
        try unchangedHead(old, current);
        _ = try auditedRebuild(tmp.dir, .{});
        try t.expectEqual(@as(usize, 1), Audit.commit_replacements);
        try oracle(tmp.dir, "local");
        std.debug.print("missing-directory fault={d} kind={s} after={} heads=preserved retry=verified\n", .{ ordinal, @tagName(faults.events[ordinal].kind), faults.events[ordinal].after });
    }
    std.debug.print("missing-directory cuts exercised=4 expected=4 omissions=0\n", .{});
}
test "rebuild follows swapped slots and preserves current slot on publication" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir, 3, 3);
    var old = try commit(tmp.dir, "local");
    defer old.deinit(a);
    // A newer authoritative B, with an arbitrarily stale A, must publish to A.
    old.generation = 9;
    const bytes = try f.encodeCommitSlot(a, old);
    defer a.free(bytes);
    try write(tmp.dir, "log/local/COMMIT.B", bytes);
    const current_file = try tmp.dir.openFile(io, "log/local/COMMIT.B", .{});
    defer current_file.close(io);
    _ = try auditedRebuild(tmp.dir, .{});
    const latest = try commit(tmp.dir, "local");
    defer latest.deinit(a);
    try t.expectEqual(@as(u64, 10), latest.generation);
    try t.expect(f.sameBoundary(old.head, latest.head));
    const retained = try read(tmp.dir, "log/local/COMMIT.B");
    defer a.free(retained);
    try t.expectEqualSlices(u8, bytes, retained);
    // Rebuild again to exercise an existing target's truncate-free open.
    _ = try auditedRebuild(tmp.dir, .{});
    const next = try commit(tmp.dir, "local");
    defer next.deinit(a);
    try t.expectEqual(@as(u64, 11), next.generation);
    try oracle(tmp.dir, "local");
    try write(tmp.dir, "log/local/COMMIT", "legacy");
    const before = try manifest(tmp.dir);
    try t.expectError(error.Corrupt, S.rebuild(a, io, tmp.dir, true, .{}));
    try t.expectEqualDeep(before, try manifest(tmp.dir));
    std.debug.print("R-02c maintenance: A1 B9 -> A10 -> B11; current preserved; existing slot overwrite guarded; legacy refused without writes\n", .{});
}
