const std = @import("std");
const demo = @import("numeric_recovery_demo");
const rural = @import("rural");
const a = std.testing.allocator;
const io = std.testing.io;
fn identities(report: demo.Report) !struct { store: [16]u8, hash: [32]u8 } {
    var store: [16]u8 = undefined; var hash: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&store, report.store_id); _ = try std.fmt.hexToBytes(&hash, report.intent_sha256);
    return .{ .store = store, .hash = hash };
}
fn read(dir: std.Io.Dir, path: []const u8) ![]u8 { return dir.readFileAlloc(io, path, a, .limited(demo.max_journal_bytes)); }
fn sha(bytes: []const u8) [32]u8 { var out: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{}); return out; }
test "prepared original intent is unpublished and exact replay increments once after reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var prepared = try demo.prepare(a, io, tmp.dir, "owned"); defer prepared.deinit();
    const ids = try identities(prepared.report);
    try std.testing.expectEqualStrings("1", prepared.report.head);
    try std.testing.expectEqualStrings("9007199254740993", prepared.report.count);
    try std.testing.expect(prepared.report.receipt == null);
    try std.testing.expectError(error.SyntheticStateMismatch, demo.resumeIntent(a, io, tmp.dir, "owned", ids.store, ids.hash, .recover, false));
    var committed = try demo.resumeIntent(a, io, tmp.dir, "owned", ids.store, ids.hash, .commit, false); defer committed.deinit();
    var replay = try demo.resumeIntent(a, io, tmp.dir, "owned", ids.store, ids.hash, .recover, false); defer replay.deinit();
    var again = try demo.resumeIntent(a, io, tmp.dir, "owned", ids.store, ids.hash, .recover, false); defer again.deinit();
    try std.testing.expect(!committed.report.replayed.? and replay.report.replayed.? and again.report.replayed.?);
    try std.testing.expectEqualStrings("5", replay.report.left); try std.testing.expectEqualStrings("11", replay.report.right);
    try std.testing.expectEqualStrings("9007199254740994", again.report.count);
    try std.testing.expectEqualDeep(committed.report.receipt, replay.report.receipt);
    try std.testing.expectEqualDeep(replay.report.receipt, again.report.receipt);
    try std.testing.expectEqualStrings(prepared.report.request_id, replay.report.request_id);
    try std.testing.expectEqualStrings(prepared.report.command_hash, replay.report.command_hash);
    try std.testing.expectError(error.SyntheticStateMismatch, demo.resumeIntent(a, io, tmp.dir, "owned", ids.store, ids.hash, .commit, false));
    const json = try std.json.Stringify.valueAlloc(a, again.report, .{}); defer a.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "9007199254740994") != null);
}

// The registered test can run directly from source without racing a parallel
// install step. The same fixture also qualifies an explicitly selected binary.
fn consumer(args: []const []const u8, code: u8, stderr: []const u8) ![]u8 {
    const binary = std.testing.environ.getPosix("RURAL_NUMERIC_RECOVERY_BIN");
    const prefix: []const []const u8 = if (binary) |exe| &.{exe} else &.{
        "zsh", "scripts/zig.sh", "run", "-j2", "--dep", "rural", "-Mroot=tools/prototype/numeric_recovery_demo.zig", "-Mrural=src/root.zig", "--",
    };
    const argv = try std.mem.concat(a, []const u8, &.{ prefix, args });
    defer a.free(argv);
    const result = try std.process.run(a, io, .{
        .argv = argv, .stdout_limit = .limited(65536), .stderr_limit = .limited(8192),
    });
    defer a.free(result.stderr);
    errdefer a.free(result.stdout);
    if (!std.meta.eql(result.term, std.process.Child.Term{ .exited = code }) or
        !std.mem.eql(u8, stderr, result.stderr))
    {
        std.debug.print("unexpected consumer termination {any}, stderr={f}\n", .{ result.term, std.json.fmt(result.stderr, .{}) });
        return error.UnexpectedConsumerResult;
    }
    return result.stdout;
}

const Observation = struct {
    head: u64,
    left: rural.numeric_kv.Value,
    right: rural.numeric_kv.Value,
    count: rural.numeric_kv.Value,
    receipt: rural.state_engine.Receipt,
};

// Reopen from disk with creation disabled. The observer never submits a request.
fn observe(dir: std.Io.Dir, store: [16]u8, request: rural.state_engine.Request) !Observation {
    var db = try rural.database.Database.open(a, io, dir, "store", .{
        .journal = .{ .max_payload = 65536, .max_log_bytes = demo.max_journal_bytes, .create_if_missing = false },
    });
    defer db.close();
    const status = try db.status();
    try std.testing.expectEqual(store, status.store_id);
    try std.testing.expectEqual(@as(u64, 2), status.sequence);
    var root = try db.snapshot(1, request.context);
    defer root.deinit();
    return .{
        .head = root.head,
        .left = (try rural.numeric_kv.get(&root, "left")) orelse return error.MissingBalance,
        .right = (try rural.numeric_kv.get(&root, "right")) orelse return error.MissingBalance,
        .count = (try rural.numeric_kv.get(&root, "count")) orelse return error.MissingCount,
        .receipt = (try db.receipt(store, request.receipt_epoch, request.request_id, request.context)) orelse return error.MissingOriginalReceipt,
    };
}

test "lost reply leaves the original receipt durable before two exact recoveries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const parent_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(parent_path);
    const name = "lost\n\x1b\"reply";
    const path = try std.fs.path.join(a, &.{ parent_path, name });
    defer a.free(path);

    const prepare_args = [_][]const u8{ "prepare", "--output", path };
    const output = try consumer(&prepare_args, 0, "");
    defer a.free(output);
    const prepared = try std.json.parseFromSlice(demo.Report, a, output, .{});
    defer prepared.deinit();
    const original = prepared.value;
    const ids = try identities(original);
    try std.testing.expect(original.receipt == null and original.replayed == null);
    try std.testing.expectEqualStrings("1", original.head);
    try std.testing.expectEqualStrings("9007199254740993", original.count);

    // Even with a hostile path the error consists of a single fixed name.
    const refused = try consumer(&prepare_args, 1, "PathAlreadyExists\n");
    defer a.free(refused);
    try std.testing.expectEqual(@as(usize, 0), refused.len);

    const dir = try tmp.dir.openDir(io, name, .{});
    defer dir.close(io);
    const capsule = try read(dir, demo.capsule_name);
    defer a.free(capsule);
    try std.testing.expect(std.mem.startsWith(u8, capsule, "RURALTX4"));
    try std.testing.expectEqual(ids.hash, sha(capsule));
    var decoded = try rural.intent_codec.decode(a, capsule, demo.codec_limits);
    defer decoded.deinit();
    const request = decoded.request;
    try std.testing.expectEqual(@as(u64, 1), request.receipt_epoch);
    try std.testing.expectEqualStrings("1", original.receipt_epoch);

    const identity = [_][]const u8{ "--output", path, "--store-id", original.store_id, "--intent-sha256", original.intent_sha256 };
    const lost = try consumer(&(.{"commit"} ++ identity ++ .{"--crash-after-commit"}), 86, "");
    defer a.free(lost);
    try std.testing.expectEqual(@as(usize, 0), lost.len);

    const wal_path = "store/" ++ rural.journal.file_name;
    const original_wal = try read(dir, wal_path);
    defer a.free(original_wal);
    const before = try observe(dir, ids.store, request);
    const expected: Observation = .{
        .head = 2, .left = .{ .signed = 5 }, .right = .{ .signed = 11 },
        .count = .{ .unsigned = 9007199254740994 },
        .receipt = .{ .receipt_epoch = request.receipt_epoch, .sequence = 2, .branch_id = 1, .head = 2,
            .kind = .batch, .request_id = request.request_id, .request_hash = request.request_hash, .logical_request_hash = null },
    };
    try std.testing.expectEqualDeep(expected, before);
    const request_id = std.fmt.bytesToHex(before.receipt.request_id, .lower);
    const request_hash = std.fmt.bytesToHex(before.receipt.request_hash, .lower);
    const receipt: demo.Receipt = .{ .receipt_epoch = "1", .sequence = "2", .branch_id = "1", .head = "2",
        .kind = "batch", .request_id = &request_id, .request_hash = &request_hash, .logical_request_hash = null };
    var expected_report = original;
    expected_report.mode = .recover;
    expected_report.replayed = true;
    expected_report.receipt = receipt;
    expected_report.head = "2";
    expected_report.left = "5";
    expected_report.right = "11";
    expected_report.count = "9007199254740994";
    for (0..2) |_| {
        const reply = try consumer(&(.{"recover"} ++ identity), 0, "");
        defer a.free(reply);
        const recovered = try std.json.parseFromSlice(demo.Report, a, reply, .{});
        defer recovered.deinit();
        try std.testing.expectEqualDeep(expected_report, recovered.value);
        try std.testing.expectEqualDeep(before, try observe(dir, ids.store, request));
        const wal = try read(dir, wal_path);
        defer a.free(wal);
        try std.testing.expectEqualSlices(u8, original_wal, wal);
    }
}
test "corrupt capsule and cross-store original intent refuse before journal mutation" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var first = try demo.prepare(a, io, tmp.dir, "first"); defer first.deinit();
    var second = try demo.prepare(a, io, tmp.dir, "second"); defer second.deinit();
    const one = try identities(first.report); const two = try identities(second.report);
    const journal = try read(tmp.dir, "second/store/journal.log"); defer a.free(journal);
    const capsule = try read(tmp.dir, "first/" ++ demo.capsule_name); defer a.free(capsule);
    try tmp.dir.writeFile(io, .{ .sub_path = "second/" ++ demo.capsule_name, .data = capsule });
    try std.testing.expectError(error.IntentIdentityMismatch, demo.resumeIntent(a, io, tmp.dir, "second", two.store, sha(capsule), .commit, false));
    const after = try read(tmp.dir, "second/store/journal.log"); defer a.free(after);
    try std.testing.expectEqualSlices(u8, journal, after);
    const first_wal = try read(tmp.dir, "first/store/journal.log"); defer a.free(first_wal);
    capsule[capsule.len - 1] ^= 1;
    try tmp.dir.writeFile(io, .{ .sub_path = "first/" ++ demo.capsule_name, .data = capsule });
    try std.testing.expectError(error.IntentHashMismatch, demo.resumeIntent(a, io, tmp.dir, "first", one.store, one.hash, .commit, false));
    try std.testing.expectError(error.StoreMismatch, demo.resumeIntent(a, io, tmp.dir, "first", two.store, sha(capsule), .commit, false));
    @memcpy(capsule[0..8], "RURALTX3");
    try tmp.dir.writeFile(io, .{ .sub_path = "first/" ++ demo.capsule_name, .data = capsule });
    try std.testing.expectError(error.IntentFormatRefused, demo.resumeIntent(a, io, tmp.dir, "first", one.store, sha(capsule), .commit, false));
    const first_after = try read(tmp.dir, "first/store/journal.log"); defer a.free(first_after);
    try std.testing.expectEqualSlices(u8, first_wal, first_after);
}
test "decoded original command rejects refreshed context protected branch and changed identity" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var prepared = try demo.prepare(a, io, tmp.dir, "owned"); defer prepared.deinit(); const ids = try identities(prepared.report);
    const bytes = try read(tmp.dir, "owned/" ++ demo.capsule_name); defer a.free(bytes);
    var decoded = try rural.intent_codec.decode(a, bytes, demo.codec_limits); defer decoded.deinit();
    var changed = decoded.request; changed.context.authorization_epoch += 1;
    const encoded = try rural.intent_codec.encode(a, changed, demo.codec_limits); defer a.free(encoded);
    const before = try read(tmp.dir, "owned/store/journal.log"); defer a.free(before);
    try tmp.dir.writeFile(io, .{ .sub_path = "owned/" ++ demo.capsule_name, .data = encoded });
    try std.testing.expectError(error.ContextMismatch, demo.resumeIntent(a, io, tmp.dir, "owned", ids.store, sha(encoded), .commit, false));
    changed = decoded.request;
    changed.receipt_epoch += 1;
    const future = try rural.intent_codec.encode(a, changed, demo.codec_limits); defer a.free(future);
    try tmp.dir.writeFile(io, .{ .sub_path = "owned/" ++ demo.capsule_name, .data = future });
    try std.testing.expectError(error.FutureEpoch, demo.resumeIntent(a, io, tmp.dir, "owned", ids.store, sha(future), .commit, false));
    const after = try read(tmp.dir, "owned/store/journal.log"); defer a.free(after); try std.testing.expectEqualSlices(u8, before, after);
    changed = decoded.request; changed.command.batch.branch_id = 2; changed.request_hash = rural.state_engine.Engine.hashCommand(changed.command);
    try std.testing.expectError(error.IntentCommandRefused, demo.validateIntent(changed, ids.store));
    changed = decoded.request; changed.request_id[0] ^= 1;
    try std.testing.expectError(error.IntentIdentityMismatch, demo.validateIntent(changed, ids.store));
}
test "new output refusal preserves existing data and strict CLI refuses ambiguous identity" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "existing", .fromMode(0o700));
    try tmp.dir.writeFile(io, .{ .sub_path = "existing/sentinel", .data = "preserve" });
    if (demo.prepare(a, io, tmp.dir, "existing")) |result| { var owned = result; owned.deinit(); return error.ExpectedRefusal; } else |_| {}
    const sentinel = try read(tmp.dir, "existing/sentinel"); defer a.free(sentinel); try std.testing.expectEqualStrings("preserve", sentinel);
    try std.testing.expectError(error.UnsafePath, demo.prepare(a, io, tmp.dir, ".."));
    try std.testing.expectError(error.InvalidArguments, demo.parseArgs(&.{ "demo", "prepare", "--output", "/new", "--output", "/other" }));
    try std.testing.expectError(error.InvalidArguments, demo.parseArgs(&.{ "demo", "recover", "--output", "/new" }));
    try std.testing.expectError(error.InvalidArguments, demo.parseArgs(&.{ "demo", "prepare", "--output", "/new", "--crash-after-commit" }));
    try std.testing.expectError(error.InvalidArguments, demo.parseArgs(&.{ "demo", "prepare", "--output", "relative" }));
    const config = try demo.parseArgs(&.{ "demo", "prepare", "--output", "/new" }); try std.testing.expectEqual(demo.Mode.prepare, config.mode);
}
