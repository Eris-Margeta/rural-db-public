//! Selected nm2_main_batch run export. Same-process reopen is not power-loss proof.
const std = @import("std");
const rural = @import("rural");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const dbmod = rural.database;
const native = rural.native_backend;
const state = rural.state_engine;
const ledger = rural.paged_receipts;
const codec = rural.nm2_catalog_codec;
const history = rural.paged_history;

fn options(mode: native.OpenMode, profile: native.CatalogProfile) native.Options {
    return .{ .mode = mode, .catalog_profile = profile, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024 };
}
fn request(id: u8, head: u64, mutations: []const state.Mutation) state.Request {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations } };
    return .{ .receipt_epoch = 1, .context = .{ .authorization_epoch = 1, .catalog_version = 1 },
        .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = null, .command = command };
}
const Fault = struct {
    point: native.PublicationPoint,
    fn inject(raw: *anyopaque, point: native.PublicationPoint) !void {
        const self: *Fault = @ptrCast(@alignCast(raw));
        if (point == self.point) return error.InjectedPublication;
    }
};
fn absent(dir: std.Io.Dir, path: []const u8) !void {
    if (dir.statFile(io, path, .{ .follow_symlinks = false })) |_| return error.UnexpectedName else |err| {
        try t.expectEqual(error.FileNotFound, err);
    }
}
fn readAll(dir: std.Io.Dir, path: []const u8, buffer: []u8) !usize {
    const file = try dir.openFile(io, path, .{ .follow_symlinks = false });
    defer file.close(io);
    return file.readPositionalAll(io, buffer, 0);
}
fn readFile(dir: std.Io.Dir, path: []const u8) ![]u8 {
    const file = try dir.openFile(io, path, .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    const body = try a.alloc(u8, stat.size);
    errdefer a.free(body);
    if (try file.readPositionalAll(io, body, 0) != body.len) return error.ShortRead;
    return body;
}
fn modeBits(dir: std.Io.Dir, path: []const u8, directory: bool) !u32 {
    const file = try dir.openFile(io, path, .{ .allow_directory = directory, .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    try t.expectEqual(if (directory) std.Io.File.Kind.directory else std.Io.File.Kind.file, stat.kind);
    if (!directory) try t.expectEqual(@as(std.Io.File.NLink, 1), stat.nlink);
    return @intCast(stat.permissions.toMode() & 0o777);
}
const Names = struct { runs: usize = 0, current: bool = false, lock: bool = false, stage: usize = 0, current_temp: usize = 0, other: usize = 0 };
fn names(dir: std.Io.Dir) !Names {
    var it = dir.iterate();
    var out: Names = .{};
    while (try it.next(io)) |entry| {
        if (std.mem.eql(u8, entry.name, "CURRENT")) out.current = true
        else if (std.mem.eql(u8, entry.name, "owner.lock")) out.lock = true
        else if (std.mem.eql(u8, entry.name, "current-export")) out.current_temp += 1
        else if (std.mem.startsWith(u8, entry.name, "stage-")) out.stage += 1
        else if (std.mem.startsWith(u8, entry.name, "run-")) out.runs += 1
        else out.other += 1;
    }
    return out;
}
fn runName(root: rural.paged_manifest.RootId, buffer: *[96]u8) ![]const u8 {
    const hex = std.fmt.bytesToHex(root.digest, .lower);
    return std.fmt.bufPrint(buffer, "run-{d}-{s}", .{ root.generation, hex });
}
fn openMain(parent: std.Io.Dir, name: []const u8) !dbmod.Database {
    try parent.createDir(io, name, .fromMode(0o700));
    return dbmod.Database.openNative(a, io, parent, name, options(.create, .nm2_main_batch));
}

test "H0 nm1 export is refused before a destination inode" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "nm1", .fromMode(0o700));
    var db = try dbmod.Database.openNative(a, io, tmp.dir, "nm1", options(.create, .nm1));
    defer db.closeChecked() catch {};
    try t.expectError(error.UnsupportedNativeOperation, db.backend.paged.exportSelected(tmp.dir, "out", null));
    try absent(tmp.dir, "out");
}

fn diag(comptime site: []const u8, value: anytype) @TypeOf(value) {
    return value catch |err| {
        std.debug.print("prd {s} {s}\n", .{ site, @errorName(err) });
        return err;
    };
}

test "H1 export reopens metadata receipt index history and H5 replays one effect" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var db = try diag("h1-093", openMain(tmp.dir, "main"));
    defer db.closeChecked() catch {};
    const puts = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "A" } }};
    const first = request(0x01, 0, &puts);
    const committed = try diag("h1-097", db.backend.paged.transact(.{2} ** 16, first));
    try diag("h1-098", t.expect(!committed.replay));
    const owner = db.backend.paged;
    try t.expectEqual(@as(usize, 2), owner.run_count);
    const stage = owner.stage_counter;
    const before = try diag("h1-102", owner.status());
    var source_run: [96]u8 = undefined;
    const source_run_name = try diag("h1-104", runName(before.root, &source_run));
    var source_current: [256]u8 = undefined;
    try t.expectEqual(source_current.len, try diag("h1-106", readAll(owner.dir, "CURRENT", &source_current)));
    var source_history: [8192]u8 = undefined;
    var source_history_len: usize = 0;
    var source_sequence: [128]u8 = undefined;
    var source_identity: [128]u8 = undefined;
    var source_branch: [64]u8 = undefined;
    var source_meta: [256]u8 = undefined;
    {
        var read = try diag("h1-114", db.nativeRead(1));
        defer read.deinit();
        try t.expectEqual(@as(u64, 6), read.view.recordCount());
        var key: [256]u8 = undefined;
        var value: [8192]u8 = undefined;
        const data = (try diag("h1-119", read.view.getInto(try diag("h1-119k", ledger.logicalKey(1, "a", &key)), &value, null))).?;
        try t.expectEqualStrings("A", data);
        const sequence_key = ledger.sequenceKey(1);
        const sequence = (try diag("h1-122", read.view.getInto(&sequence_key, &value, null))).?;
        try t.expectEqual(@as(usize, 128), sequence.len);
        @memcpy(&source_sequence, sequence[0..128]);
        const identity_key = ledger.identityKey(1, first.request_id);
        const identity = (try diag("h1-126", read.view.getInto(&identity_key, &value, null))).?;
        try t.expectEqual(@as(usize, 128), identity.len);
        @memcpy(&source_identity, identity[0..128]);
        try t.expectEqualSlices(u8, &source_sequence, &source_identity);
        const branch_key = codec.branchKey(1);
        const branch = (try diag("h1-130", read.view.getInto(&branch_key, &value, null))).?;
        try t.expectEqual(@as(usize, 64), branch.len);
        @memcpy(&source_branch, branch[0..64]);
        const meta = (try diag("h1-133", read.view.getInto(&native.metadata_key, &value, null))).?;
        try t.expectEqual(@as(usize, 256), meta.len);
        @memcpy(&source_meta, meta[0..256]);
        const history_key = history.key(1, 0);
        const chunk = (try diag("h1-137", read.view.getInto(&history_key, &value, null))).?;
        try diag("h1-138", t.expect(std.mem.startsWith(u8, chunk, "RURALHI1")));
        source_history_len = chunk.len;
        @memcpy(source_history[0..source_history_len], chunk);
        const receipt = try diag("h1-141", ledger.decode(&source_sequence));
        const canonical = try diag("h1-142", a.alloc(u8, history.max_encoded));
        defer a.free(canonical);
        var page: [8192]u8 = undefined;
        const payload = try diag("h1-145", history.readInto(&read.view, receipt, canonical, &page, null));
        var decoded = try diag("h1-146", history.decodeValidated(a, payload, receipt));
        defer decoded.deinit();
        switch (decoded.request.command) {
            .batch => |batch| {
                try t.expectEqual(@as(usize, 1), batch.mutations.len);
                switch (batch.mutations[0]) {
                    .put => |row| {
                        try t.expectEqualStrings("a", row.key);
                        try t.expectEqualStrings("A", row.value);
                    },
                    else => {
                        std.debug.print("prd {s} {s}\n", .{ "h1-156", "UnexpectedHistory" });
                        return error.UnexpectedHistory;
                    },
                }
            },
            else => {
                std.debug.print("prd {s} {s}\n", .{ "h1-159", "UnexpectedHistory" });
                return error.UnexpectedHistory;
            },
        }
    }
    try diag("h1-162", owner.exportSelected(tmp.dir, "copy", null));
    try t.expectEqual(stage, owner.stage_counter);
    try t.expectEqual(@as(usize, 2), owner.run_count);
    try t.expectEqualDeep(before, try diag("h1-165", owner.status()));
    const copy = try diag("h1-166", tmp.dir.openDir(io, "copy", .{ .iterate = true, .follow_symlinks = false }));
    defer copy.close(io);
    try t.expectEqual(@as(u32, 0o700), try diag("h1-168", modeBits(tmp.dir, "copy", true)));
    const exported = try diag("h1-169", names(copy));
    try t.expectEqual(@as(usize, 1), exported.runs);
    try diag("h1-171", t.expect(exported.current));
    try diag("h1-172", t.expect(!exported.lock));
    try t.expectEqual(@as(usize, 0), exported.stage);
    try t.expectEqual(@as(usize, 0), exported.current_temp);
    try t.expectEqual(@as(usize, 0), exported.other);
    var dest_run: [96]u8 = undefined;
    const dest_run_name = try diag("h1-177", runName(before.root, &dest_run));
    try t.expectEqual(@as(u32, 0o600), try diag("h1-178", modeBits(copy, dest_run_name, false)));
    try t.expectEqual(@as(u32, 0o600), try diag("h1-179", modeBits(copy, "CURRENT", false)));
    var dest_current: [256]u8 = undefined;
    try t.expectEqual(dest_current.len, try diag("h1-181", readAll(copy, "CURRENT", &dest_current)));
    try t.expectEqualSlices(u8, &source_current, &dest_current);
    var restored = try diag("h1-183", dbmod.Database.openNative(a, io, tmp.dir, "copy", options(.existing, .nm2_main_batch)));
    defer restored.closeChecked() catch {};
    const restored_status = try diag("h1-185", restored.backend.paged.status());
    try t.expectEqual(@as(u64, 1), restored_status.root.sequence);
    try t.expectEqual(@as(u64, 1), restored_status.root.head);
    try t.expectEqual(@as(u64, 1), restored_status.data_records);
    try t.expectEqual(@as(u64, 1), restored_status.receipts);
    try t.expectEqualSlices(u8, &before.root.digest, &restored_status.root.digest);
    {
        var read = try diag("h1-192", restored.nativeRead(1));
        defer read.deinit();
        try t.expectEqual(@as(u64, 6), read.view.recordCount());
        var key: [256]u8 = undefined;
        var value: [8192]u8 = undefined;
        const data = (try diag("h1-197", read.view.getInto(try diag("h1-197k", ledger.logicalKey(1, "a", &key)), &value, null))).?;
        try t.expectEqualStrings("A", data);
        const sequence = (try diag("h1-199", read.view.getInto(&ledger.sequenceKey(1), &value, null))).?;
        try t.expectEqualSlices(u8, &source_sequence, sequence);
        var opened_sequence: [128]u8 = undefined;
        @memcpy(&opened_sequence, sequence[0..128]);
        const identity = (try diag("h1-201", read.view.getInto(&ledger.identityKey(1, first.request_id), &value, null))).?;
        try t.expectEqualSlices(u8, &source_identity, identity);
        const branch = (try diag("h1-203", read.view.getInto(&codec.branchKey(1), &value, null))).?;
        try t.expectEqualSlices(u8, &source_branch, branch);
        const decoded_branch = try diag("h1-205", codec.decodeBranch(&codec.branchKey(1), branch));
        try t.expectEqual(@as(u64, 1), decoded_branch.head);
        try t.expectEqual(@as(u64, 1), decoded_branch.records);
        const meta = (try diag("h1-208", read.view.getInto(&native.metadata_key, &value, null))).?;
        try t.expectEqualSlices(u8, &source_meta, meta);
        const summary = try diag("h1-210", codec.decodeSummary(meta, read.view.physicalIdentity(), 64, 1));
        try t.expectEqual(@as(u64, 1), summary.data_records);
        try t.expectEqual(@as(u64, 1), summary.receipt_count);
        const chunk = (try diag("h1-213", read.view.getInto(&history.key(1, 0), &value, null))).?;
        try t.expectEqual(source_history_len, chunk.len);
        try t.expectEqualSlices(u8, source_history[0..source_history_len], chunk);
        const receipt = try diag("h1-216", ledger.decode(&opened_sequence));
        const canonical = try diag("h1-217", a.alloc(u8, history.max_encoded));
        defer a.free(canonical);
        var page: [8192]u8 = undefined;
        const payload = try diag("h1-220", history.readInto(&read.view, receipt, canonical, &page, null));
        var decoded = try diag("h1-221", history.decodeValidated(a, payload, receipt));
        defer decoded.deinit();
        switch (decoded.request.command) {
            .batch => |batch| switch (batch.mutations[0]) {
                .put => |row| try t.expectEqualStrings("A", row.value),
                else => {
                    std.debug.print("prd {s} {s}\n", .{ "h1-226", "UnexpectedHistory" });
                    return error.UnexpectedHistory;
                },
            },
            else => {
                std.debug.print("prd {s} {s}\n", .{ "h1-228", "UnexpectedHistory" });
                return error.UnexpectedHistory;
            },
        }
        var lookup: [256]u8 = undefined;
        const found = (try diag("h1-231", ledger.lookupInto(&read.view, read.view.identity(), 1, first.request_id, &lookup, null))).?;
        try t.expectEqual(@as(u64, 1), found.sequence);
        try t.expectEqualSlices(u8, &first.request_id, &found.request_id);
    }
    const again = try diag("h1-235", restored.backend.paged.transact(.{2} ** 16, first));
    try diag("h1-236", t.expect(again.replay));
    try t.expectEqual(@as(u64, 1), (try diag("h1-237", restored.backend.paged.status())).data_records);
    {
        var read = try diag("h1-239", restored.nativeRead(1));
        defer read.deinit();
        var value: [256]u8 = undefined;
        const sequence = (try diag("h1-242", read.view.getInto(&ledger.sequenceKey(1), &value, null))).?;
        try t.expectEqualSlices(u8, &source_sequence, sequence);
        const identity = (try diag("h1-244", read.view.getInto(&ledger.identityKey(1, first.request_id), &value, null))).?;
        try t.expectEqualSlices(u8, &source_identity, identity);
    }
    const source_run_bytes = try diag("h1-247", readFile(owner.dir, source_run_name));
    defer a.free(source_run_bytes);
    const dest_run_bytes = try diag("h1-249", readFile(copy, dest_run_name));
    defer a.free(dest_run_bytes);
    try t.expectEqualSlices(u8, source_run_bytes, dest_run_bytes);
    const after_open = try diag("h1-252", names(copy));
    try diag("h1-253", t.expect(after_open.lock));
    try t.expectEqual(@as(usize, 1), after_open.runs);
}

test "H2 shortened run is InvalidRun and H3 flipped payload is CorruptPage" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openMain(tmp.dir, "main");
    defer db.closeChecked() catch {};
    const puts = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "A" } }};
    _ = try db.backend.paged.transact(.{2} ** 16, request(0x01, 0, &puts));
    const owner = db.backend.paged;
    var source_current: [256]u8 = undefined;
    try t.expectEqual(source_current.len, try readAll(owner.dir, "CURRENT", &source_current));
    const status = try owner.status();
    var run_buf: [96]u8 = undefined;
    const selected = try runName(status.root, &run_buf);
    try owner.exportSelected(tmp.dir, "short", null);
    try owner.exportSelected(tmp.dir, "flipped", null);
    try owner.exportSelected(tmp.dir, "current-short", null);
    const short = try tmp.dir.openDir(io, "short", .{ .iterate = true, .follow_symlinks = false });
    defer short.close(io);
    {
        const file = try short.openFile(io, selected, .{ .mode = .read_write, .follow_symlinks = false });
        defer file.close(io);
        const stat = try file.stat(io);
        try file.setLength(io, stat.size - 1);
    }
    try t.expectError(error.InvalidRun, dbmod.Database.openNative(a, io, tmp.dir, "short", options(.existing, .nm2_main_batch)));
    const short_names = try names(short);
    try t.expectEqual(@as(usize, 1), short_names.runs);
    var source_after: [256]u8 = undefined;
    try t.expectEqualSlices(u8, &source_current, source_after[0 .. try readAll(owner.dir, "CURRENT", &source_after)]);
    const flipped = try tmp.dir.openDir(io, "flipped", .{ .iterate = true, .follow_symlinks = false });
    defer flipped.close(io);
    {
        const file = try flipped.openFile(io, selected, .{ .mode = .read_write, .follow_symlinks = false });
        defer file.close(io);
        var byte: [1]u8 = undefined;
        try t.expectEqual(@as(usize, 1), try file.readPositionalAll(io, &byte, 0));
        byte[0] ^= 0x01;
        try file.writePositionalAll(io, &byte, 0);
    }
    try t.expectError(error.CorruptPage, dbmod.Database.openNative(a, io, tmp.dir, "flipped", options(.existing, .nm2_main_batch)));
    const current_short = try tmp.dir.openDir(io, "current-short", .{ .follow_symlinks = false });
    defer current_short.close(io);
    {
        const file = try current_short.openFile(io, "CURRENT", .{ .mode = .read_write, .follow_symlinks = false });
        defer file.close(io);
        try file.setLength(io, 255);
    }
    try t.expectError(error.InvalidCurrent, dbmod.Database.openNative(a, io, tmp.dir, "current-short", options(.existing, .nm2_main_batch)));
}

test "H4 source publication fault does not export and does not ack" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    inline for (.{ native.PublicationPoint.before_replace, native.PublicationPoint.after_replace_before_directory_sync }, 0..) |point, index| {
        const name = if (index == 0) "before" else "after";
        var db = try openMain(tmp.dir, name);
        defer db.closeChecked() catch {};
        var prior: [256]u8 = undefined;
        try t.expectEqual(prior.len, try readAll(db.backend.paged.dir, "CURRENT", &prior));
        const sequence = (try db.backend.paged.status()).root.sequence;
        var fault: Fault = .{ .point = point };
        db.backend.paged.options.publication_fault = .{ .context = &fault, .inject = Fault.inject };
        const puts = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "A" } }};
        const err = db.backend.paged.transact(.{2} ** 16, request(0x11, 0, &puts));
        try t.expectError(if (index == 0) error.InjectedPublication else error.PublicationUnknown, err);
        if (index == 0) {
            try t.expectEqual(sequence, (try db.backend.paged.status()).root.sequence);
            try t.expect(!db.backend.paged.poisoned);
            var now: [256]u8 = undefined;
            try t.expectEqualSlices(u8, &prior, now[0 .. try readAll(db.backend.paged.dir, "CURRENT", &now)]);
        } else {
            try t.expectError(error.RecoveryRequired, db.backend.paged.status());
        }
        try db.closeChecked();
        var reopened = try dbmod.Database.openNative(a, io, tmp.dir, name, options(.existing, .nm2_main_batch));
        defer reopened.closeChecked() catch {};
        // after_replace can observe the renamed CURRENT in this process. That is not durability.
        try t.expectEqual(if (index == 0) sequence else sequence + 1, (try reopened.backend.paged.status()).root.sequence);
    }
}

test "H6 export keeps older source runs and publishes only the selected run" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openMain(tmp.dir, "main");
    defer db.closeChecked() catch {};
    const first_put = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "A" } }};
    const second_put = [_]state.Mutation{.{ .put = .{ .key = "b", .value = "B" } }};
    _ = try db.backend.paged.transact(.{2} ** 16, request(0x21, 0, &first_put));
    _ = try db.backend.paged.transact(.{2} ** 16, request(0x22, 1, &second_put));
    const owner = db.backend.paged;
    try t.expectEqual(@as(usize, 3), owner.run_count);
    var stored: [3][96]u8 = undefined;
    var lens: [3]usize = undefined;
    var sizes: [3]u64 = undefined;
    for (owner.runs[0..3], 0..) |slot, index| {
        const run = slot orelse return error.MissingRun;
        lens[index] = run.name_len;
        @memcpy(stored[index][0..run.name_len], run.name[0..run.name_len]);
        const file = try owner.dir.openFile(io, run.name[0..run.name_len], .{ .follow_symlinks = false });
        defer file.close(io);
        const stat = try file.stat(io);
        try t.expectEqual(run.descriptor.file_bytes, stat.size);
        sizes[index] = stat.size;
    }
    const status = try owner.status();
    try owner.exportSelected(tmp.dir, "copy", null);
    try t.expectEqual(@as(usize, 3), owner.run_count);
    for (stored, lens, sizes) |name, len, size| {
        const file = try owner.dir.openFile(io, name[0..len], .{ .follow_symlinks = false });
        defer file.close(io);
        try t.expectEqual(size, (try file.stat(io)).size);
    }
    const copy = try tmp.dir.openDir(io, "copy", .{ .iterate = true, .follow_symlinks = false });
    defer copy.close(io);
    const before_open = try names(copy);
    try t.expect(!before_open.lock);
    try t.expectEqual(@as(usize, 1), before_open.runs);
    try t.expect(before_open.current);
    var selected: [96]u8 = undefined;
    const selected_name = try runName(status.root, &selected);
    try t.expectEqual(@as(u32, 0o600), try modeBits(copy, selected_name, false));
    var restored = try dbmod.Database.openNative(a, io, tmp.dir, "copy", options(.existing, .nm2_main_batch));
    defer restored.closeChecked() catch {};
    const after_open = try names(copy);
    try t.expect(after_open.lock);
    try t.expectEqual(@as(usize, 1), after_open.runs);
    try t.expectEqual(@as(u64, 2), (try restored.backend.paged.status()).root.sequence);
    var read = try restored.nativeRead(1);
    defer read.deinit();
    var key: [64]u8 = undefined;
    var value: [64]u8 = undefined;
    try t.expectEqualStrings("A", (try read.view.getInto(try ledger.logicalKey(1, "a", &key), &value, null)).?);
    try t.expectEqualStrings("B", (try read.view.getInto(try ledger.logicalKey(1, "b", &key), &value, null)).?);
}

test "H7 read and write budgets refuse before a destination name" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    inline for (.{ "read", "write" }, 0..) |kind, index| {
        var db = try openMain(tmp.dir, kind);
        defer db.closeChecked() catch {};
        const puts = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "A" } }};
        _ = try db.backend.paged.transact(.{2} ** 16, request(0x31, 0, &puts));
        const owner = db.backend.paged;
        const file_bytes = owner.current.?.fileBytes();
        const reads = owner.reads_reserved;
        const read_bytes = owner.provider.read_bytes;
        const writes = owner.writes_reserved;
        const write_bytes = owner.provider.write_bytes;
        var current: [256]u8 = undefined;
        try t.expectEqual(current.len, try readAll(owner.dir, "CURRENT", &current));
        const digest = (try owner.status()).root.digest;
        if (index == 0) {
            owner.options.max_total_read_bytes = reads + 256 + 2 * file_bytes - 1;
            owner.provider.max_reads = read_bytes + 256 + 2 * file_bytes - 1;
        } else {
            owner.options.max_total_write_bytes = writes + file_bytes + 256 - 1;
            owner.provider.max_writes = write_bytes + file_bytes + 256 - 1;
        }
        try t.expectError(if (index == 0) error.ReadBudget else error.WriteBudget, owner.exportSelected(tmp.dir, "copy", null));
        try absent(tmp.dir, "copy");
        try t.expectEqual(digest, (try owner.status()).root.digest);
        var after: [256]u8 = undefined;
        try t.expectEqualSlices(u8, &current, after[0 .. try readAll(owner.dir, "CURRENT", &after)]);
        if (index == 0) {
            try t.expectEqual(reads + 256, owner.reads_reserved);
            try t.expectEqual(read_bytes + 256, owner.provider.read_bytes);
        } else {
            try t.expectEqual(writes, owner.writes_reserved);
            try t.expectEqual(write_bytes, owner.provider.write_bytes);
            try t.expectEqual(reads + 256, owner.reads_reserved);
        }
    }
}

test "H8 refuses pre-existing destinations and keeps unknown publication files" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openMain(tmp.dir, "main");
    defer db.closeChecked() catch {};
    const puts = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "A" } }};
    _ = try db.backend.paged.transact(.{2} ** 16, request(0x41, 0, &puts));
    const owner = db.backend.paged;
    const status = try owner.status();
    const runs = owner.run_count;
    try t.expectError(error.InvalidName, owner.exportSelected(tmp.dir, ".", null));
    try t.expectError(error.SameDirectory, owner.exportSelected(owner.dir, "child", null));
    try absent(owner.dir, "child");
    try tmp.dir.createDir(io, "empty", .fromMode(0o700));
    try t.expectError(error.PathAlreadyExists, owner.exportSelected(tmp.dir, "empty", null));
    const empty = try tmp.dir.openDir(io, "empty", .{ .iterate = true, .follow_symlinks = false });
    defer empty.close(io);
    var empty_entries = empty.iterate();
    try t.expect((try empty_entries.next(io)) == null);
    try tmp.dir.createDir(io, "notes", .fromMode(0o700));
    {
        const notes = try tmp.dir.openDir(io, "notes", .{ .follow_symlinks = false });
        defer notes.close(io);
        const file = try notes.createFile(io, "notes.txt", .{ .exclusive = true, .read = true });
        defer file.close(io);
        try file.writePositionalAll(io, "notes", 0);
    }
    try t.expectError(error.PathAlreadyExists, owner.exportSelected(tmp.dir, "notes", null));
    {
        const notes = try tmp.dir.openDir(io, "notes", .{ .iterate = true, .follow_symlinks = false });
        defer notes.close(io);
        var body: [8]u8 = undefined;
        try t.expectEqualStrings("notes", body[0 .. try readAll(notes, "notes.txt", &body)]);
        const listed = try names(notes);
        try t.expectEqual(@as(usize, 0), listed.runs);
        try t.expectEqual(@as(usize, 1), listed.other);
        try t.expect(!listed.current);
    }
    try tmp.dir.createDir(io, "held", .fromMode(0o700));
    {
        const held = try tmp.dir.openDir(io, "held", .{ .follow_symlinks = false });
        defer held.close(io);
        const file = try held.createFile(io, "keep", .{ .exclusive = true, .read = true });
        defer file.close(io);
        try file.writePositionalAll(io, "keep", 0);
    }
    try tmp.dir.symLink(io, "held", "alias", .{ .is_directory = true });
    try t.expectError(error.PathAlreadyExists, owner.exportSelected(tmp.dir, "alias", null));
    {
        const held = try tmp.dir.openDir(io, "held", .{ .iterate = true, .follow_symlinks = false });
        defer held.close(io);
        var body: [8]u8 = undefined;
        try t.expectEqualStrings("keep", body[0 .. try readAll(held, "keep", &body)]);
        const listed = try names(held);
        try t.expectEqual(@as(usize, 0), listed.runs);
    }
    try t.expectEqualDeep(status, try owner.status());
    try t.expectEqual(runs, owner.run_count);
    var unrelated_body = "unrelated".*;
    {
        const file = try tmp.dir.createFile(io, "unrelated", .{ .exclusive = true, .read = true });
        defer file.close(io);
        try file.writePositionalAll(io, &unrelated_body, 0);
    }
    var fault: Fault = .{ .point = .before_replace };
    try t.expectError(error.InjectedPublication, owner.exportSelected(tmp.dir, "before", .{ .context = &fault, .inject = Fault.inject }));
    try t.expectEqualDeep(status, try owner.status());
    try t.expect(!owner.poisoned);
    var check: [16]u8 = undefined;
    try t.expectEqualStrings("unrelated", check[0 .. try readAll(tmp.dir, "unrelated", &check)]);
    const before = try tmp.dir.openDir(io, "before", .{ .iterate = true, .follow_symlinks = false });
    defer before.close(io);
    try t.expectEqual(@as(u32, 0o700), try modeBits(tmp.dir, "before", true));
    const before_names = try names(before);
    try t.expectEqual(@as(usize, 1), before_names.runs);
    try t.expect(!before_names.current);
    try t.expectEqual(@as(usize, 0), before_names.current_temp);
    var selected: [96]u8 = undefined;
    try t.expectEqual(@as(u32, 0o600), try modeBits(before, try runName(status.root, &selected), false));
    var after_fault: Fault = .{ .point = .after_replace_before_directory_sync };
    try t.expectError(error.PublicationUnknown, owner.exportSelected(tmp.dir, "after", .{ .context = &after_fault, .inject = Fault.inject }));
    try t.expectEqual(status.root.sequence, (try owner.status()).root.sequence);
    const after = try tmp.dir.openDir(io, "after", .{ .iterate = true, .follow_symlinks = false });
    defer after.close(io);
    const after_names = try names(after);
    try t.expect(after_names.current);
    try t.expectEqual(@as(usize, 1), after_names.runs);
    var reopened = try dbmod.Database.openNative(a, io, tmp.dir, "after", options(.existing, .nm2_main_batch));
    defer reopened.closeChecked() catch {};
    try t.expectEqual(status.root.sequence, (try reopened.backend.paged.status()).root.sequence);
}
