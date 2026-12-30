//! Reopen the store between the local and peer rebuild publications.
//! Run from the worktree root (build-promise-root enables Grove v1):
//!   zsh scripts/zig.sh build -j2 build-grove-fsck build-promise-root \
//!     --cache-dir "$XDG_CACHE_HOME/zig-local" --prefix "$XDG_CACHE_HOME/grove"
//!   RURAL_GROVE_FSCK_BIN="$XDG_CACHE_HOME/grove/bin/rural-grove-fsck" \
//!     zsh scripts/zig.sh test -j2 --cache-dir "$XDG_CACHE_HOME/zig-local" \
//!     -Iinclude -lc "$XDG_CACHE_HOME/grove/lib/librural_grove_candidate.a" \
//!     --dep subject --dep grove_format -Mroot=tests/grove_next/rebuild_mixed_pair.zig \
//!     -Msubject=src/storage/grove_maintenance.zig -Mgrove_format=src/storage/grove_format.zig
const std = @import("std");
const subject = @import("subject");
const format = @import("grove_format");
const abi = @cImport(@cInclude("rural_grove.h"));
const maintenance = subject.Codec(format);
const index = maintenance.index;
const Dir = std.Io.Dir;
const t = std.testing;
const io = t.io;
const a = t.allocator;

fn identity(node: []const u8) format.Format {
    return .{ .store_id = .{1} ** 16, .node = node };
}

const segment_names = [_][]const u8{ "seg-000001.log", "seg-000002.log", "seg-000003.log" };
const Original = struct {
    head: format.Boundary,
    root: format.IndexRoot,
    segments: [segment_names.len][]const u8,
};

// Retain the exact framed bytes across the cut, independently of any index.
fn seedNode(store: Dir, comptime node: []const u8, arena: std.mem.Allocator) !Original {
    const dir = try store.createDirPathOpen(io, "log/" ++ node, .{});
    defer dir.close(io);
    const id = identity(node);
    var rows: [257]index.Location = undefined;
    var head: format.Boundary = .{};
    var segments: [segment_names.len][]const u8 = undefined;
    for (segment_names, 0..) |name, i| {
        var bytes: std.ArrayList(u8) = .empty;
        for (rows[i * 100 .. @min((i + 1) * 100, rows.len)]) |*row| {
            const seq = head.seq + 1;
            const at = "2026-11-04T00:00:00Z";
            const hash = try subject.receipts.v1.chainHash(a, node, seq, head.hash, "t", at, "{}");
            const payload = try subject.receipts.encode(a, .{
                .seq = seq,
                .prev = head.hash,
                .hash = hash,
                .kind = "t",
                .at = at,
                .body = "{}",
            });
            defer a.free(payload);
            const frame = try subject.frames.encode(a, .{ .kind = .transaction, .sequence = seq, .payload = payload }, format.max_receipt);
            defer a.free(frame);
            row.* = .{ .seq = seq, .receipt_hash = hash, .segment = @intCast(i + 1), .offset = bytes.items.len, .frame_len = @intCast(frame.len) };
            try bytes.appendSlice(arena, frame);
            head = .{ .seq = seq, .hash = hash, .segment = @intCast(i + 1), .end = bytes.items.len };
        }
        segments[i] = bytes.items;
        try dir.writeFile(io, .{ .sub_path = name, .data = bytes.items });
    }

    var fs = try index.Filesystem.init(io, store, id);
    const root = try index.extend(a, &fs, id, .{}, &rows);
    const slot = try format.encodeCommitSlot(a, .{ .store_id = id.store_id, .node = node, .generation = 1, .head = head, .index = root });
    defer a.free(slot);
    try dir.writeFile(io, .{ .sub_path = "COMMIT.A", .data = slot });

    var buf: [112]u8 = undefined;
    const root_path = try fs.pagePath(root.digest, &buf);
    const raw = try store.readFileAlloc(io, root_path, a, .limited(format.index_page_bytes));
    defer a.free(raw);
    const page = try index.decode(raw, root.digest, id);
    try t.expect(page.level > 1);
    const child = page.children()[0].digest;
    if (comptime std.mem.eql(u8, node, "local"))
        try store.deleteFile(io, root_path)
    else
        try store.writeFile(io, .{ .sub_path = root_path, .data = "broken root" });
    try store.writeFile(io, .{ .sub_path = try fs.pagePath(child, &buf), .data = "broken child" });
    return .{ .head = head, .root = root, .segments = segments };
}

fn stopAfterFirstPublication(_: *anyopaque, kind: maintenance.Cut, after: bool) !void {
    if (kind == .commit_directory_sync and after) return error.BetweenPublications;
}

// Read every frame independently of the repair scanner and its row builder.
fn checkRows(dir: Dir, tree: *index.Index, node: []const u8, original: Original) !void {
    var head: format.Boundary = .{};
    for (segment_names, original.segments, 1..) |name, expected, segment| {
        const bytes = try dir.readFileAlloc(io, name, a, .limited(expected.len + 1));
        defer a.free(bytes);
        try t.expect(std.mem.eql(u8, expected, bytes));
        var offset: usize = 0;
        while (offset < bytes.len) {
            const frame = try subject.frames.decode(bytes[offset..], format.max_receipt);
            const decoded = try subject.receipts.decode(frame.frame.payload);
            const r = decoded.receipt;
            try t.expectEqual(.transaction, frame.frame.kind);
            try t.expectEqual(head.seq + 1, frame.frame.sequence);
            try t.expectEqual(frame.frame.payload.len, decoded.consumed);
            try t.expect(subject.receipts.v1.verifyNext(node, head.seq, head.hash, r));
            const row = try tree.lookup(r.seq);
            try t.expectEqualDeep(index.Location{
                .seq = r.seq,
                .receipt_hash = r.hash,
                .segment = @intCast(segment),
                .offset = offset,
                .frame_len = @intCast(frame.consumed),
            }, row);
            offset += frame.consumed;
            head = .{ .seq = r.seq, .hash = r.hash, .segment = @intCast(segment), .end = offset };
        }
    }
    try t.expectEqualDeep(original.head, head);
}

fn checkSelected(store: Dir, comptime node: []const u8, original: Original, slot: []const u8, generation: u64) !void {
    const dir = try store.openDir(io, "log/" ++ node, .{});
    defer dir.close(io);
    const id = identity(node);
    const selected = try maintenance.meta.select(a, io, dir, id) orelse return error.MissingCommit;
    defer selected.value.deinit(a);
    try t.expect(std.mem.eql(u8, slot, selected.name));
    try t.expectEqual(generation, selected.value.generation);
    try t.expectEqualDeep(original.head, selected.value.head);
    try t.expectEqualDeep(original.head, selected.value.index.boundary);
    if (generation == 1) {
        try t.expectEqualDeep(original.root, selected.value.index);
        try t.expectError(error.FileNotFound, dir.access(io, "COMMIT.B", .{}));
        return;
    }
    var fs = try index.Filesystem.init(io, store, id);
    var tree = try index.Index.init(a, fs.reader(), id, selected.value.index, 8 * format.index_page_bytes);
    defer tree.deinit();
    try checkRows(dir, &tree, node, original);
}

fn checkPeerRootFinding(store: Dir, root: format.IndexRoot) !void {
    var report = try maintenance.checker.check(a, io, store, .{});
    defer report.deinit();
    try t.expectEqual(.corrupt, report.verdict);
    const fs = try index.Filesystem.init(io, store, identity("peer"));
    var buf: [112]u8 = undefined;
    const root_path = try fs.pagePath(root.digest, &buf);
    for (report.findings.items) |finding| {
        if (finding.category == .corruption and std.mem.eql(u8, finding.path, root_path) and
            std.mem.eql(u8, finding.invariant, "reachable index page hash/identity/bounds")) return;
    }
    return error.MissingPeerRootFinding;
}

fn checkServing(path: []const u8, expected: i32) !void {
    var engine: ?*abi.rural_grove_engine = null;
    const status = abi.rural_grove_open_v1(path.ptr, path.len, "local", "local".len, &engine);
    defer abi.rural_grove_close(engine);
    try t.expectEqual(expected, status);
    try t.expectEqual(expected == abi.RURAL_GROVE_OK, engine != null);
}

fn checkerDiagnostic(writer: *std.Io.Writer, stdout: []const u8, stderr: []const u8) !void {
    try writer.print("checker stdout=\"{f}\" stderr=\"{f}\"\n", .{ std.zig.fmtString(stdout), std.zig.fmtString(stderr) });
}

fn checkOffline(path: []const u8) !void {
    const exe = try t.environ.getAlloc(a, "RURAL_GROVE_FSCK_BIN");
    defer a.free(exe);
    const result = try std.process.run(a, io, .{
        .argv = &.{ exe, "--store", path, "--check", "--json" },
        .stdout_limit = .limited(65536),
        .stderr_limit = .limited(8192),
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    errdefer {
        var buf: [1024]u8 = undefined;
        var stderr = std.Io.File.stderr().writerStreaming(io, &buf);
        checkerDiagnostic(&stderr.interface, result.stdout, result.stderr) catch {};
        stderr.interface.flush() catch {};
    }
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, result.term);
    const Report = struct {
        verdict: subject.fsck.Verdict,
        complete: bool,
        clean: bool,
        counts: struct { findings: u64 },
        findings: []const std.json.Value,
    };
    const report = try std.json.parseFromSlice(Report, a, result.stdout, .{ .ignore_unknown_fields = true });
    defer report.deinit();
    try t.expectEqual(.clean, report.value.verdict);
    try t.expect(report.value.complete and report.value.clean);
    try t.expectEqual(0, report.value.counts.findings);
    try t.expectEqual(0, report.value.findings.len);
}

test "reopen local B2 and peer A1, retry to A3 and B2, then certify offline" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "store", .default_dir);
    const path = try tmp.dir.realPathFileAlloc(io, "store", a);
    defer a.free(path);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();

    const originals = blk: {
        const store = try maintenance.openStore(io, path);
        defer store.close(io);
        const marker = try format.encodeFormat(a, identity("local"));
        defer a.free(marker);
        try store.writeFile(io, .{ .sub_path = "FORMAT", .data = marker });
        try store.writeFile(io, .{ .sub_path = "LOCK", .data = "" });
        try store.createDir(io, "arena", .default_dir);
        try store.createDir(io, "log", .default_dir);
        try store.writeFile(io, .{ .sub_path = "log/heads.bin", .data = &format.legacyRefusalSentinel() });
        const local = try seedNode(store, "local", arena.allocator());
        const peer = try seedNode(store, "peer", arena.allocator());
        var context: void = {};
        try t.expectError(error.BetweenPublications, maintenance.rebuild(a, io, store, true, .{
            .hook = .{ .context = &context, .visit = stopAfterFirstPublication },
        }));
        break :blk .{ .local = local, .peer = peer };
    };
    {
        const store = try maintenance.openStore(io, path);
        defer store.close(io);
        try checkSelected(store, "local", originals.local, "COMMIT.B", 2);
        try checkSelected(store, "peer", originals.peer, "COMMIT.A", 1);
        try checkPeerRootFinding(store, originals.peer.root);
    }
    try checkServing(path, abi.RURAL_GROVE_CORRUPT);
    {
        const store = try maintenance.openStore(io, path);
        defer store.close(io);
        const stats = try maintenance.rebuild(a, io, store, true, .{});
        try t.expectEqual(2, stats.commit_replacements);
    }
    {
        const store = try maintenance.openStore(io, path);
        defer store.close(io);
        try checkSelected(store, "local", originals.local, "COMMIT.A", 3);
        try checkSelected(store, "peer", originals.peer, "COMMIT.B", 2);
    }
    try checkServing(path, abi.RURAL_GROVE_OK);
    try checkOffline(path);
}

test "checker diagnostics quote hostile subprocess output on one line" {
    var buf: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    const hostile = "line\n\x1b\"";
    try checkerDiagnostic(&writer, hostile, hostile);
    try t.expect(std.mem.eql(u8, "checker stdout=\"line\\n\\x1b\\\"\" stderr=\"line\\n\\x1b\\\"\"\n", writer.buffered()));
}
