//! A successful index retry can leave a private peer stage visible to offline check.
const std = @import("std");
const subject = @import("subject");
const f = @import("grove_format");
const S = subject.Codec(f);
const ix = S.index;
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Dir = std.Io.Dir;
const nodes = .{ "local", "peer" };
const row_count = 257;

fn identity(node: []const u8) f.Format {
    return .{ .store_id = .{1} ** 16, .node = node };
}

fn write(dir: Dir, path: []const u8, bytes: []const u8) !void {
    try dir.writeFile(io, .{ .sub_path = path, .data = bytes });
}

fn read(dir: Dir, path: []const u8) ![]u8 {
    return dir.readFileAlloc(io, path, a, .unlimited);
}

fn stream(store: Dir, comptime node: []const u8) !void {
    const nd = try store.createDirPathOpen(io, "log/" ++ node, .{});
    defer nd.close(io);
    var rows: [row_count]ix.Location = undefined;
    var head: f.Boundary = .{};
    for (0..3) |segment_idx| {
        var name: [14]u8 = undefined;
        const segment: u32 = @intCast(segment_idx + 1);
        const file = try nd.createFile(io, try std.fmt.bufPrint(&name, "seg-{d:0>6}.log", .{segment}), .{});
        defer file.close(io);
        var offset: u64 = 0;
        for (segment_idx * 100..@min((segment_idx + 1) * 100, rows.len)) |i| {
            const seq = i + 1;
            const at = "2026-11-04T00:00:00Z";
            const hash = try subject.receipts.v1.chainHash(a, node, seq, head.hash, "t", at, "{}");
            const payload = try subject.receipts.encode(a, .{ .seq = seq, .prev = head.hash, .hash = hash, .kind = "t", .at = at, .body = "{}" });
            defer a.free(payload);
            const frame = try subject.frames.encode(a, .{ .kind = .transaction, .sequence = seq, .payload = payload }, f.max_receipt);
            defer a.free(frame);
            try file.writePositionalAll(io, frame, offset);
            rows[i] = .{ .seq = seq, .receipt_hash = hash, .segment = segment, .offset = offset, .frame_len = @intCast(frame.len) };
            head = try rows[i].boundary();
            offset = head.end;
        }
    }
    const id = identity(node);
    var fs = try ix.Filesystem.init(io, store, id);
    const root = try ix.extend(a, &fs, id, .{}, &rows);
    const slot = try f.encodeCommitSlot(a, .{ .store_id = id.store_id, .node = node, .generation = 1, .head = head, .index = root });
    defer a.free(slot);
    try write(nd, "COMMIT.A", slot);
}

fn fixture(store: Dir) !void {
    try write(store, "LOCK", "");
    const marker = try f.encodeFormat(a, identity("local"));
    defer a.free(marker);
    try write(store, "FORMAT", marker);
    inline for (nodes) |node| try stream(store, node);
    try write(store, "log/heads.bin", &f.legacyRefusalSentinel());
}

fn selected(store: Dir, comptime node: []const u8) !f.Commit {
    const nd = try store.openDir(io, "log/" ++ node, .{});
    defer nd.close(io);
    return S.meta.load(a, io, nd, identity(node));
}

// Preserve both original receipt boundaries before damaging the selected pages.
fn damage(store: Dir) ![2]f.Boundary {
    var heads: [2]f.Boundary = undefined;
    inline for (nodes, 0..) |node, i| {
        const c = try selected(store, node);
        defer c.deinit(a);
        heads[i] = c.head;
        var fs = try ix.Filesystem.init(io, store, identity(node));
        var buf: [112]u8 = undefined;
        const root_path = try fs.pagePath(c.index.digest, &buf);
        const bytes = try read(store, root_path);
        defer a.free(bytes);
        const page = try ix.decode(bytes, c.index.digest, identity(node));
        if (i == 0) try store.deleteFile(io, root_path) else try write(store, root_path, "broken root");
        try write(store, try fs.pagePath(page.children()[0].digest, &buf), "broken child");
    }
    return heads;
}

fn verifyRows(store: Dir, comptime node: []const u8, original: f.Boundary, generation: u64) !void {
    const c = try selected(store, node);
    defer c.deinit(a);
    try t.expectEqual(generation, c.generation);
    try t.expect(f.sameBoundary(original, c.head));
    try t.expect(f.sameBoundary(original, c.index.boundary));
    var fs = try ix.Filesystem.init(io, store, identity(node));
    var index = try ix.Index.init(a, fs.reader(), identity(node), c.index, 8 * f.index_page_bytes);
    defer index.deinit();

    var actual: f.Boundary = .{};
    for (1..@as(usize, original.segment) + 1) |seg| {
        var buf: [96]u8 = undefined;
        const bytes = try read(store, try std.fmt.bufPrint(&buf, "log/{s}/seg-{d:0>6}.log", .{ node, seg }));
        defer a.free(bytes);
        var offset: usize = 0;
        while (offset < bytes.len) {
            const frame = try subject.frames.decode(bytes[offset..], f.max_receipt);
            const decoded = try subject.receipts.decode(frame.frame.payload);
            const rec = decoded.receipt;
            try t.expect(frame.frame.kind == .transaction);
            try t.expectEqual(rec.seq, frame.frame.sequence);
            try t.expectEqual(frame.frame.payload.len, decoded.consumed);
            try t.expect(subject.receipts.v1.verifyNext(node, actual.seq, actual.hash, rec));
            const expected = ix.Location{
                .seq = rec.seq,
                .segment = @intCast(seg),
                .offset = offset,
                .frame_len = @intCast(frame.consumed),
                .receipt_hash = rec.hash,
            };
            try t.expectEqualDeep(expected, try index.lookup(rec.seq));
            actual = try expected.boundary();
            offset += frame.consumed;
        }
    }
    try t.expect(f.sameBoundary(original, actual));
}

const Stage = struct {
    path: []u8,
    bytes: []u8,

    fn deinit(stage: Stage) void {
        a.free(stage.path);
        a.free(stage.bytes);
    }

    fn expectPresent(stage: Stage, store: Dir) !void {
        const stat = try store.statFile(io, stage.path, .{ .follow_symlinks = false });
        try t.expect(stat.kind == .file);
        const bytes = try read(store, stage.path);
        defer a.free(bytes);
        try t.expect(std.mem.eql(u8, stage.bytes, bytes));
    }
};

const PeerCut = struct {
    store: Dir,
    stage: ?Stage = null,

    // The hook has no node argument. Observe the actual peer directory on each
    // after-create visit so the cut is independent of page counts and ordinals.
    fn visit(context: *anyopaque, cut: S.Cut, after: bool) !void {
        if (cut != .page_create or !after) return;
        const self: *PeerCut = @ptrCast(@alignCast(context));
        const prefix = "log/peer/index";
        const dir = try self.store.openDir(io, prefix, .{ .iterate = true });
        defer dir.close(io);
        var it = dir.iterate();
        while (try it.next(io)) |entry| {
            if (!std.mem.endsWith(u8, entry.name, ".stage")) continue;
            try t.expect(entry.kind == .file);
            try t.expect(std.mem.startsWith(u8, entry.name, "rebuild-"));
            try t.expectEqual("rebuild-".len + 32 + ".stage".len, entry.name.len);
            for (entry.name["rebuild-".len..][0..32]) |ch| try t.expect(std.ascii.isHex(ch));
            const path = try std.fs.path.join(a, &.{ prefix, entry.name });
            const bytes = read(dir, entry.name) catch |err| {
                a.free(path);
                return err;
            };
            self.stage = .{ .path = path, .bytes = bytes };
            return error.PeerStageCreated;
        }
    }
};

fn pathLess(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.order(u8, lhs, rhs) == .lt;
}

// Hash the entire tree in path order, including empty files and directories.
// Use length-delimited names and file contents. Reads can change access times.
fn manifest(store: Dir) ![32]u8 {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    var paths: std.ArrayList([]const u8) = .empty;
    try paths.append(scratch, ".");
    var walker = try store.walk(a);
    defer walker.deinit();
    while (try walker.next(io)) |entry| try paths.append(scratch, try scratch.dupe(u8, entry.path));
    std.mem.sort([]const u8, paths.items, {}, pathLess);

    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    for (paths.items) |path| {
        const stat = try store.statFile(io, path, .{ .follow_symlinks = false });
        const length: u64 = path.len;
        hash.update(std.mem.asBytes(&length));
        hash.update(path);
        hash.update(&.{@intFromEnum(stat.kind)});
        hash.update(std.mem.asBytes(&stat.size));
        hash.update(std.mem.asBytes(&stat.inode));
        hash.update(std.mem.asBytes(&stat.mtime.nanoseconds));
        hash.update(std.mem.asBytes(&stat.ctime.nanoseconds));
        switch (stat.kind) {
            .directory => {},
            .file => {
                const bytes = try read(store, path);
                defer a.free(bytes);
                hash.update(bytes);
            },
            else => return error.UnexpectedFixtureEntry,
        }
    }
    return hash.finalResult();
}

const CheckReport = struct {
    verdict: subject.fsck.Verdict,
    complete: bool,
    clean: bool,
    counts: struct { findings: u64, nodes: u64, committed_frames: u64, index_rows: u64 },
    findings: []const subject.fsck.Finding,
};

fn inspect(store: Dir, store_path: []const u8, unsupported_path: ?[]const u8) !void {
    const exe = t.environ.getAlloc(a, "RURAL_GROVE_FSCK_BIN") catch |err| switch (err) {
        error.EnvironmentVariableMissing => try a.dupe(u8, "zig-out/bin/rural-grove-fsck"),
        else => return err,
    };
    defer a.free(exe);
    const before = try manifest(store);
    const child = try std.process.run(a, io, .{ .argv = &.{ exe, "--store", store_path, "--check", "--json" } });
    defer a.free(child.stdout);
    defer a.free(child.stderr);
    try t.expectEqualDeep(before, try manifest(store));
    const clean = unsupported_path == null;
    try t.expectEqual(std.process.Child.Term{ .exited = if (clean) 0 else 3 }, child.term);
    try t.expect(child.stderr.len == 0);
    try t.expect(std.mem.endsWith(u8, child.stdout, "\n"));
    for (child.stdout[0 .. child.stdout.len - 1]) |byte| try t.expect(!std.ascii.isControl(byte));
    const json = try std.json.parseFromSlice(CheckReport, a, child.stdout, .{ .ignore_unknown_fields = true });
    defer json.deinit();
    const report = json.value;
    try t.expectEqual(clean, report.complete);
    try t.expectEqual(clean, report.clean);
    try t.expectEqual(if (clean) subject.fsck.Verdict.clean else .unsupported, report.verdict);
    try t.expectEqual(2, report.counts.nodes);
    try t.expectEqual(2 * row_count, report.counts.committed_frames);
    try t.expectEqual(2 * row_count, report.counts.index_rows);
    const count: usize = @intFromBool(!clean);
    try t.expectEqual(count, report.counts.findings);
    try t.expectEqual(count, report.findings.len);
    if (unsupported_path) |path| {
        const finding = report.findings[0];
        try t.expect(std.mem.eql(u8, path, finding.path));
        try t.expect(std.mem.eql(u8, "unsupported object class", finding.invariant));
        try t.expect(finding.category == .unsupported and finding.severity == .@"error");
        try t.expect(finding.offset == null);
    }
}

test "retry restores both selected indexes but the abandoned peer stage prevents certification" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "store", .default_dir);
    const path = try tmp.dir.realPathFileAlloc(io, "store", a);
    defer a.free(path);
    var heads: [2]f.Boundary = undefined;
    const stage = cut: {
        const store = try S.openStore(io, path);
        defer store.close(io);
        try fixture(store);
        heads = try damage(store);
        var cut = PeerCut{ .store = store };
        try t.expectError(error.PeerStageCreated, S.rebuild(a, io, store, true, .{
            .hook = .{ .context = &cut, .visit = PeerCut.visit },
        }));
        break :cut cut.stage orelse return error.MissingPeerStage;
    };
    defer stage.deinit();
    try t.expectEqual(0, stage.bytes.len);

    const store = try S.openStore(io, path);
    defer store.close(io);
    try stage.expectPresent(store);
    const stats = try S.rebuild(a, io, store, true, .{});
    try t.expectEqual(2, stats.commit_replacements);
    try t.expectEqual(2 * row_count, stats.frames);
    try verifyRows(store, "local", heads[0], 3);
    try verifyRows(store, "peer", heads[1], 2);
    try stage.expectPresent(store);
    try inspect(store, path, stage.path);
    try stage.expectPresent(store);
}

test "uninterrupted two-node repair earns clean offline certification" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir);
    _ = try damage(tmp.dir);
    const stats = try S.rebuild(a, io, tmp.dir, true, .{});
    try t.expectEqual(2, stats.commit_replacements);
    const path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(path);
    try inspect(tmp.dir, path, null);
}

test "offline report escapes newline, terminal escape and quote in a finding path" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const hostile = "log/peer/index/unknown\n\x1b\"";
    try write(tmp.dir, hostile, "");
    const path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(path);
    try inspect(tmp.dir, path, hostile);
}
