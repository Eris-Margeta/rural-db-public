const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
const merge = rural.branch_merge;
const Database = rural.database.Database;
const a = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;

const cap = 1024 * 1024;
const limits: merge.Limits = .{ .max_records = 3, .max_id_bytes = 16, .max_value_bytes = 32 };
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = cap },
    .state = .{ .max_branches = 2, .max_records_per_branch = limits.max_records, .max_receipts = 1024 },
};
const edited = "fork\n\x1b\"";
const Values = struct { item: []const u8, local: ?[]const u8 = null, obsolete: ?[]const u8 = "keep" };
const seed: Values = .{ .item = "base" };
const forked: Values = .{ .item = edited };
const divergent: Values = .{ .item = "parent", .local = "main" };
const merged: Values = .{ .item = edited, .local = "main" };
const deleted: Values = .{ .item = edited, .local = "main", .obsolete = null };

fn json(value: anytype) @TypeOf(std.json.fmt(value, .{})) {
    return std.json.fmt(value, .{ .escape_unicode = true });
}

const Report = struct {
    rows: usize = 0,

    fn check(self: *Report, phase: []const u8, view: *const state.Snapshot, branch: u64, head: u64, want: Values) !void {
        try expect(view.branch_id == branch and view.head == head);
        var count: usize = 0;
        inline for (std.meta.fields(Values)) |field| {
            const actual = view.get(field.name);
            const expected: ?[]const u8 = @field(want, field.name);
            if (expected) |value| {
                count += 1;
                try expect(std.mem.eql(u8, value, actual orelse return error.MissingValue));
            } else try expect(actual == null);
        }
        try expect(view.count() == count);
        std.debug.print("\nROW {f}\n", .{json(.{
            .phase = phase,
            .branch = view.branch_id,
            .head = view.head,
            .records = view.count(),
            .item = view.get("item"),
            .local = view.get("local"),
            .obsolete = view.get("obsolete"),
        })});
        self.rows += 1;
    }

    fn both(self: *Report, phase: []const u8, db: *Database) !void {
        var pair = try db.snapshotPair(1, 2, (try db.status()).context);
        defer pair.deinit();
        try self.check(phase, &pair.first, 1, 6, deleted);
        try self.check(phase, &pair.second, 2, 3, forked);
    }
};

fn batch(branch: u64, head: u64, mutations: []const state.Mutation) state.Command {
    return .{ .batch = .{ .branch_id = branch, .expected_head = head, .mutations = mutations } };
}

fn commit(db: *Database, sequence: u8, command: state.Command) !void {
    const status = try db.status();
    const result = try db.transact(status.store_id, .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = .{sequence} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    try expect(!result.replayed and result.receipt.sequence == sequence);
}

// The iterated keys and values remain borrowed from the caller's retained root.
fn records(view: *const state.Snapshot, buffer: *[limits.max_records]merge.Record) !merge.Snapshot {
    var iter = view.iterator();
    defer iter.deinit();
    var n: usize = 0;
    while (iter.next()) |entry| {
        if (n == buffer.len) return error.MergeInputTooLarge;
        buffer[n] = .{ .id = entry.key, .value = entry.value };
        n += 1;
    }
    return .{ .branch_id = view.branch_id, .head = view.head, .records = buffer[0..n] };
}

fn mergeBranches(db: *Database, base: *const state.Snapshot, report: *Report) !void {
    var pair = try db.snapshotPair(2, 1, (try db.status()).context);
    defer pair.deinit();
    try report.check("diverged", &pair.first, 2, 3, forked);
    try report.check("diverged", &pair.second, 1, 4, divergent);
    var buffers: [3][limits.max_records]merge.Record = undefined;
    var plan = try merge.diff(a, limits, try records(base, &buffers[0]), try records(&pair.first, &buffers[1]), try records(&pair.second, &buffers[2]));
    defer plan.deinit();
    try expect(plan.changes.len == 1 and plan.changes[0] == .conflict);
    try expect(std.mem.eql(u8, plan.changes[0].conflict.id, "item"));
    const live = try db.statusWithBranches(2, 1);
    try expect(live.first.parent_id == base.branch_id and live.first.base_head == base.head);
    var resolved = try merge.resolve(a, limits, &plan, live.first.head, live.second.head, &.{.{ .id = "item", .choice = .source }});
    defer resolved.deinit();
    // This merge changes values only. Publish the complete three-record result in one batch.
    try expect(resolved.records.len == limits.max_records);
    var puts: [limits.max_records]state.Mutation = undefined;
    for (resolved.records, &puts) |record, *mutation| mutation.* = .{ .put = .{ .key = record.id, .value = record.value } };
    try commit(db, 5, batch(1, live.second.head, &puts));
    std.debug.print("MERGE changes={d} conflicts=1 published_records={d}\n", .{ plan.changes.len, puts.len });
}

// Only the delete thread arms this adapter. Its WAL sync completes, then publication
// waits for the reader. All other file I/O goes straight to the normal implementation.
const DeleteWriter = struct {
    threadlocal var active: ?*DeleteWriter = null;
    db: *Database,
    ready: std.Io.Event = .unset,
    release: std.Io.Event = .unset,
    reached_sync: bool = false,
    failure: ?anyerror = null,

    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        try io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        self.reached_sync = true;
        self.ready.set(io);
        self.release.waitUncancelable(io);
    }

    fn run(self: *DeleteWriter) void {
        active = self;
        defer active = null;
        defer self.ready.set(io); // Also unblock the reader on an early error or a missed sync.
        commit(self.db, 6, batch(1, 5, &.{.{ .delete = "obsolete" }})) catch |err| {
            self.failure = err;
        };
    }
};

fn readDuringDelete(db: *Database, base: *const state.Snapshot, report: *Report) !void {
    var writer = DeleteWriter{ .db = db };
    {
        const thread = try std.Thread.spawn(.{}, DeleteWriter.run, .{&writer});
        defer thread.join();
        defer writer.release.set(io);
        writer.ready.waitUncancelable(io);
        if (!writer.reached_sync) return writer.failure orelse error.MissingWriterSync;
        try report.check("during-delete", base, 1, 1, seed);
        var current = try db.snapshot(1, (try db.status()).context);
        defer current.deinit();
        try report.check("during-delete", &current, 1, 5, merged);
    }
    if (writer.failure) |err| return err;
    try report.check("after-delete", base, 1, 1, seed);
    try report.both("after-delete", db);
}

const Files = std.StringHashMap([]const u8);

fn sourceFiles(dir: std.Io.Dir, alloc: std.mem.Allocator) !Files {
    var source = try dir.openDir(io, "source", .{ .iterate = true });
    defer source.close(io);
    var walk = try source.walk(alloc);
    defer walk.deinit();
    var files = Files.init(alloc);
    while (try walk.next(io)) |entry| {
        if (entry.kind == .directory) continue;
        try expect(entry.kind == .file);
        try files.put(try alloc.dupe(u8, entry.path), try entry.dir.readFileAlloc(io, entry.basename, alloc, .limited(cap)));
    }
    return files;
}

test "bounded mixed workload across restore and reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = io.vtable.*;
    vtable.fileSync = DeleteWriter.sync;
    var db = try Database.open(a, .{ .userdata = io.userdata, .vtable = &vtable }, tmp.dir, "source", options);
    defer db.close();
    var report: Report = .{};
    try commit(&db, 1, batch(1, 0, &.{
        .{ .create = .{ .key = "item", .value = "base" } }, .{ .create = .{ .key = "obsolete", .value = "keep" } },
    }));
    {
        var base = try db.snapshot(1, (try db.status()).context);
        defer base.deinit();
        try report.check("base", &base, 1, 1, seed);
        try commit(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = base.head } });
        try commit(&db, 3, batch(2, 2, &.{.{ .put = .{ .key = "item", .value = edited } }}));
        try commit(&db, 4, batch(1, 1, &.{
            .{ .put = .{ .key = "item", .value = "parent" } }, .{ .create = .{ .key = "local", .value = "main" } },
        }));
        try mergeBranches(&db, &base, &report);
        try readDuringDelete(&db, &base, &report);
    }

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const before = try sourceFiles(tmp.dir, arena.allocator());
    const status = try db.status();
    const manifest = try rural.backup.create(a, io, &db, tmp.dir, "capture.rural", .{ .max_backup_bytes = cap });
    try expect(status.sequence == 6 and manifest.last_sequence == status.sequence and manifest.journal_bytes > 0);
    try expect(std.meta.eql(status.store_id, manifest.store_id));
    const fresh_id = blk: {
        var target = try rural.restore.intoNewDirectory(a, io, tmp.dir, "capture.rural", "target", options, cap);
        defer target.database.close();
        try expect(std.meta.eql(manifest, target.manifest));
        const restored = try target.database.status();
        try expect(!std.meta.eql(status.store_id, restored.store_id) and restored.sequence == status.sequence);
        try report.both("restored", &target.database);
        break :blk restored.store_id;
    };
    {
        var reopened = try Database.open(a, io, tmp.dir, "target", options);
        defer reopened.close();
        const current = try reopened.status();
        try expect(std.meta.eql(current.store_id, fresh_id) and current.sequence == status.sequence);
        try report.both("reopened", &reopened);
    }
    const after = try sourceFiles(tmp.dir, arena.allocator());
    try expect(before.count() > 0 and before.count() == after.count());
    var it = before.iterator();
    while (it.next()) |entry| {
        try expect(std.mem.eql(u8, entry.value_ptr.*, after.get(entry.key_ptr.*) orelse return error.SourceFileMissing));
    }
    try expect(std.meta.eql(status, try db.status()));
    try report.both("source-after-reopen", &db);
    try expect(report.rows == 14);
    std.debug.print("ACCEPT rows={d} commits={d} backup_journal_bytes={d} identical_source_files={d} source_id=\"{x}\" target_id=\"{x}\"\n", .{
        report.rows, manifest.last_sequence, manifest.journal_bytes, before.count(), &status.store_id, &fresh_id,
    });
}

test "report escapes hostile fixture text on one line" {
    const rendered = try std.fmt.allocPrint(a, "{f}", .{json(edited)});
    defer a.free(rendered);
    try expect(std.mem.eql(u8, rendered, "\"fork\\n\\u001b\\\"\""));
}
