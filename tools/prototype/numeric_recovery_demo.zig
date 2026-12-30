//! Fixed synthetic durable numeric consumer. The dated TX3 qualification covers its earlier format.
const std = @import("std");
const rural = @import("rural");
const A = std.mem.Allocator;
const Io = std.Io;
const state = rural.state_engine;
const kv = rural.numeric_kv;
pub const Mode = enum { prepare, commit, recover };
pub const Config = struct { mode: Mode, output: []const u8, store_id: ?[16]u8 = null, intent_sha256: ?[32]u8 = null, crash_after_commit: bool = false };
pub const max_intent_bytes = 65536;
pub const max_journal_bytes = 4 * 1024 * 1024;
pub const capsule_name = "increment.tx4";
pub const marker_name = "store-id";
pub const codec_limits: rural.intent_codec.Limits = .{ .max_encoded_bytes = max_intent_bytes, .max_mutations = 32, .max_key_bytes = 256, .max_value_bytes = 10 };
const state_limits: state.Limits = .{ .max_mutations = 32, .max_key_bytes = 256, .max_value_bytes = 10, .max_request_bytes = 65536, .max_records_per_branch = 64, .max_branches = 4, .max_receipts = 1024 };
const names = [_][]const u8{ "left", "right", "count" };
const initial = [_]kv.Value{ .{ .signed = 7 }, .{ .signed = 9 }, .{ .unsigned = 9007199254740993 } };
const final = [_]kv.Value{ .{ .signed = 5 }, .{ .signed = 11 }, .{ .unsigned = 9007199254740994 } };
pub const Receipt = struct { receipt_epoch: []const u8, sequence: []const u8, branch_id: []const u8, head: []const u8, kind: []const u8, request_id: []const u8, request_hash: []const u8, logical_request_hash: ?[]const u8 = null };
pub const Report = struct {
    version: []const u8 = "rural.numeric-recovery-demo/2", mode: Mode,
    store_id: []const u8, intent_sha256: []const u8, request_id: []const u8, command_hash: []const u8,
    receipt_epoch: []const u8, authorization_epoch: []const u8, catalog_version: []const u8, head: []const u8,
    left: []const u8, right: []const u8, count: []const u8, replayed: ?bool = null, receipt: ?Receipt = null,
};
pub const OwnedReport = struct {
    arena: std.heap.ArenaAllocator, report: Report,
    pub fn deinit(self: *OwnedReport) void { self.arena.deinit(); self.* = undefined; }
};
fn require(value: bool, err: anyerror) !void { if (!value) return err; }
fn component(value: []const u8) !void {
    try require(value.len > 0 and value.len <= 255 and !std.mem.eql(u8, value, ".") and !std.mem.eql(u8, value, "..") and std.mem.indexOfScalar(u8, value, '/') == null and std.mem.indexOfScalar(u8, value, 0) == null, error.UnsafePath);
}
fn digest(bytes: []const u8) [32]u8 { var value: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(bytes, &value, .{}); return value; }
pub fn requestId(store: [16]u8, seed: bool) [16]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(if (seed) "numeric-recovery-seed/1" else "numeric-recovery-increment/1"); hash.update(&store);
    var value: [32]u8 = undefined; hash.final(&value); return value[0..16].*;
}
fn hex(a: A, value: anytype) ![]const u8 { return a.dupe(u8, &std.fmt.bytesToHex(value, .lower)); }
fn decimal(a: A, value: anytype) ![]const u8 { return std.fmt.allocPrint(a, "{d}", .{value}); }
fn options(create: bool) rural.database.Options { return .{ .journal = .{ .max_payload = 65536, .max_log_bytes = max_journal_bytes, .create_if_missing = create }, .state = state_limits }; }
fn privateDir(io: Io, dir: Io.Dir) !void { const info = try dir.stat(io); try require(info.kind == .directory and info.permissions.toMode() & 0o777 == 0o700, error.UnsafeDirectory); }
fn syncDirectory(io: Io, dir: Io.Dir) !void { const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true }); defer descriptor.close(io); try descriptor.sync(io); }
fn writeNew(io: Io, dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) }); defer file.close(io);
    try file.writePositionalAll(io, bytes, 0); try file.sync(io); try syncDirectory(io, dir);
}
fn readPrivate(a: A, io: Io, dir: Io.Dir, name: []const u8, cap: usize) ![]u8 {
    const file = try dir.openFile(io, name, .{ .allow_directory = false, .follow_symlinks = false }); defer file.close(io);
    const before = try file.stat(io);
    try require(before.kind == .file and before.nlink == 1 and before.permissions.toMode() & 0o777 == 0o600, error.UnsafeFile);
    try require(before.size > 0 and before.size <= cap, error.FileLimit);
    const bytes = try a.alloc(u8, @as(usize, @intCast(before.size)) + 1); errdefer a.free(bytes);
    const read = try file.readPositionalAll(io, bytes, 0);
    const after = try file.stat(io);
    try require(read == before.size and after.size == before.size and after.inode == before.inode and after.nlink == 1 and std.meta.eql(before.mtime, after.mtime) and std.meta.eql(before.ctime, after.ctime), error.InputChanged);
    return bytes[0..read];
}
fn validateReceipt(receipt: state.Receipt, request: state.Request) !void {
    try require(receipt.receipt_epoch == request.receipt_epoch and receipt.sequence == 2 and receipt.branch_id == 1 and receipt.head == 2 and receipt.kind == .batch and receipt.logical_request_hash == null and std.mem.eql(u8, &receipt.request_id, &request.request_id) and std.mem.eql(u8, &receipt.request_hash, &request.request_hash), error.ReceiptMismatch);
}
pub fn validateIntent(request: state.Request, store: [16]u8) !void {
    const id = requestId(store, false);
    try require(std.mem.eql(u8, &id, &request.request_id) and request.logical_request_hash == null, error.IntentIdentityMismatch);
    const hash = state.Engine.hashCommand(request.command);
    try require(std.mem.eql(u8, &hash, &request.request_hash), error.IntentHashMismatch);
    const batch = switch (request.command) { .batch => |v| v, else => return error.IntentCommandRefused };
    try require(batch.branch_id == 1 and batch.expected_head == 1 and batch.mutations.len == 3, error.IntentCommandRefused);
    for (batch.mutations, names, final) |mutation, name, expected| {
        const entry = switch (mutation) { .put => |v| v, else => return error.IntentCommandRefused };
        var buffer: [kv.namespace.len + 5]u8 = undefined;
        @memcpy(buffer[0..kv.namespace.len], kv.namespace); @memcpy(buffer[kv.namespace.len..][0..name.len], name);
        try require(std.mem.eql(u8, entry.key, buffer[0..kv.namespace.len + name.len]) and entry.value.len == 10, error.IntentCommandRefused);
        try require(kv.equal(try kv.decode(entry.value), expected), error.IntentCommandRefused);
    }
}
fn rootCheck(db: *rural.database.Database, context: state.Context, head: u64, values: []const kv.Value) !void {
    const info = try db.branchInfo(1, context);
    try require(info.head == head and info.record_count == 3 and info.side_records == 0 and !info.deleted, error.SyntheticStateMismatch);
    var root = try db.snapshot(1, context); defer root.deinit();
    for (names, values) |name, expected| try require(kv.equal((try kv.get(&root, name)) orelse return error.SyntheticStateMismatch, expected), error.SyntheticStateMismatch);
}
fn formatReceipt(a: A, receipt: state.Receipt) !Receipt {
    return .{
        .receipt_epoch = try decimal(a, receipt.receipt_epoch),
        .sequence = try decimal(a, receipt.sequence),
        .branch_id = try decimal(a, receipt.branch_id),
        .head = try decimal(a, receipt.head),
        .kind = @tagName(receipt.kind),
        .request_id = try hex(a, receipt.request_id),
        .request_hash = try hex(a, receipt.request_hash),
        .logical_request_hash = if (receipt.logical_request_hash) |hash| try hex(a, hash) else null,
    };
}
fn makeReport(a: A, db: *rural.database.Database, mode: Mode, request: state.Request, intent_sha: [32]u8, result: ?rural.database.CommitResult) !Report {
    const status = try db.status(); var root = try db.snapshot(1, status.context); defer root.deinit();
    const left = (try kv.get(&root, "left")).?; const right = (try kv.get(&root, "right")).?; const count = (try kv.get(&root, "count")).?;
    return .{
        .mode = mode,
        .store_id = try hex(a, status.store_id),
        .intent_sha256 = try hex(a, intent_sha),
        .request_id = try hex(a, request.request_id),
        .command_hash = try hex(a, request.request_hash),
        .receipt_epoch = try decimal(a, request.receipt_epoch),
        .authorization_epoch = try decimal(a, request.context.authorization_epoch),
        .catalog_version = try decimal(a, request.context.catalog_version),
        .head = try decimal(a, root.head),
        .left = try decimal(a, left.signed),
        .right = try decimal(a, right.signed),
        .count = try decimal(a, count.unsigned),
        .replayed = if (result) |r| r.replayed else null,
        .receipt = if (result) |r| try formatReceipt(a, r.receipt) else null,
    };
}
pub fn prepare(allocator: A, io: Io, parent: Io.Dir, name: []const u8) !OwnedReport {
    try component(name);
    try parent.createDir(io, name, .fromMode(0o700)); // Exclusive: existing targets always refuse.
    const dir = try parent.openDir(io, name, .{ .follow_symlinks = false }); defer dir.close(io); try privateDir(io, dir);
    var arena = std.heap.ArenaAllocator.init(allocator); errdefer arena.deinit(); const a = arena.allocator();
    var db = try rural.database.Database.open(a, io, dir, "store", options(true)); defer db.close();
    const status = try db.status(); var empty = try db.snapshot(1, status.context); defer empty.deinit();
    var seed = try kv.lower(a, &empty, 0, &.{ .{ .create = .{ .key = "left", .value = initial[0] } }, .{ .create = .{ .key = "right", .value = initial[1] } }, .{ .create = .{ .key = "count", .value = initial[2] } } }, state_limits); defer seed.deinit();
    _ = try db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = requestId(status.store_id, true), .request_hash = seed.hash, .command = seed.command });
    var source = try db.snapshot(1, status.context); defer source.deinit();
    var plan = try kv.lower(a, &source, 1, &.{ .{ .add = .{ .key = "left", .expected = initial[0], .delta = .{ .signed = -2 } } }, .{ .add = .{ .key = "right", .expected = initial[1], .delta = .{ .signed = 2 } } }, .{ .add = .{ .key = "count", .expected = initial[2], .delta = .{ .unsigned = 1 } } } }, state_limits); defer plan.deinit();
    const request: state.Request = .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = requestId(status.store_id, false), .request_hash = plan.hash, .command = plan.command };
    try validateIntent(request, status.store_id);
    const bytes = try rural.intent_codec.encode(a, request, codec_limits);
    try writeNew(io, dir, marker_name, &std.fmt.bytesToHex(status.store_id, .lower));
    try writeNew(io, dir, capsule_name, bytes); // Persist original intent before its publication.
    try rootCheck(&db, status.context, 1, &initial);
    const report = try makeReport(a, &db, .prepare, request, digest(bytes), null);
    return .{ .arena = arena, .report = report };
}
pub fn resumeIntent(allocator: A, io: Io, parent: Io.Dir, name: []const u8, store: [16]u8, intent_sha: [32]u8, mode: Mode, crash_after_commit: bool) !OwnedReport {
    try require(mode != .prepare and (!crash_after_commit or mode == .commit), error.InvalidArguments); try component(name);
    const dir = try parent.openDir(io, name, .{ .follow_symlinks = false }); defer dir.close(io); try privateDir(io, dir);
    var arena = std.heap.ArenaAllocator.init(allocator); errdefer arena.deinit(); const a = arena.allocator();
    const marker = try readPrivate(a, io, dir, marker_name, 32);
    try require(std.mem.eql(u8, marker, &std.fmt.bytesToHex(store, .lower)), error.StoreMismatch);
    const bytes = try readPrivate(a, io, dir, capsule_name, max_intent_bytes);
    const actual_sha = digest(bytes); try require(std.mem.eql(u8, &actual_sha, &intent_sha), error.IntentHashMismatch);
    try require(bytes.len >= 8 and std.mem.eql(u8, bytes[0..8], "RURALTX4"), error.IntentFormatRefused);
    var decoded = try rural.intent_codec.decode(a, bytes, codec_limits); defer decoded.deinit();
    try validateIntent(decoded.request, store);
    const store_dir = try dir.openDir(io, "store", .{ .follow_symlinks = false }); defer store_dir.close(io); try privateDir(io, store_dir);
    const journal = try readPrivate(a, io, store_dir, rural.journal.file_name, max_journal_bytes);
    const metadata = try rural.journal.validateSnapshot(journal, 65536);
    try require(std.mem.eql(u8, &metadata.store_id, &store), error.StoreMismatch);
    const expected_head: u64 = if (mode == .commit) 1 else 2;
    try require(metadata.last_sequence == expected_head and metadata.base_sequence == 0, error.SyntheticStateMismatch);
    var db = try rural.database.Database.open(a, io, dir, "store", options(false)); defer db.close();
    const status = try db.status();
    try require(std.mem.eql(u8, &status.store_id, &store), error.StoreMismatch); // Revalidate actual locked owner after path open.
    try require(std.meta.eql(status.context, decoded.request.context), error.ContextMismatch);
    try require(status.sequence == expected_head and status.branch_slots == 1 and status.receipts == expected_head and !status.recovery_required, error.SyntheticStateMismatch);
    try rootCheck(&db, decoded.request.context, expected_head, if (mode == .commit) &initial else &final);
    const prior = try db.receipt(store, decoded.request.receipt_epoch, decoded.request.request_id, decoded.request.context);
    if (mode == .recover) try validateReceipt(prior orelse return error.ReceiptMismatch, decoded.request) else try require(prior == null, error.ReceiptMismatch);
    const result = try db.transact(store, decoded.request); // No new context, ID, hash, command or lowering.
    try require(result.replayed == (mode == .recover), error.ReceiptMismatch); try validateReceipt(result.receipt, decoded.request);
    if (crash_after_commit) std.process.exit(86); // Deliberate owned-process cut, before stdout/deinit. Not power-loss certification.
    try rootCheck(&db, decoded.request.context, 2, &final);
    const report = try makeReport(a, &db, mode, decoded.request, actual_sha, result);
    return .{ .arena = arena, .report = report };
}
fn parseHex(comptime count: usize, value: []const u8) ![count]u8 {
    try require(value.len == count * 2, error.InvalidArguments);
    for (value) |c| try require((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'), error.InvalidArguments);
    var result: [count]u8 = undefined; _ = try std.fmt.hexToBytes(&result, value); return result;
}
pub fn parseArgs(args: []const []const u8) !Config {
    try require(args.len >= 4 and args.len <= 9, error.InvalidArguments);
    const mode: Mode = if (std.mem.eql(u8, args[1], "prepare")) .prepare else if (std.mem.eql(u8, args[1], "commit")) .commit else if (std.mem.eql(u8, args[1], "recover")) .recover else return error.InvalidArguments;
    var output: ?[]const u8 = null; var store: ?[16]u8 = null; var hash: ?[32]u8 = null; var crash = false; var i: usize = 2;
    while (i < args.len) {
        const flag = args[i];
        if (std.mem.eql(u8, flag, "--crash-after-commit")) { try require(!crash and mode == .commit, error.InvalidArguments); crash = true; i += 1; continue; }
        try require(i + 1 < args.len, error.InvalidArguments); const value = args[i + 1];
        if (std.mem.eql(u8, flag, "--output")) { try require(output == null and value.len > 1 and value.len <= 1024 and value[0] == '/' and std.mem.indexOfScalar(u8, value, 0) == null, error.InvalidArguments); output = value; }
        else if (std.mem.eql(u8, flag, "--store-id")) { try require(store == null, error.InvalidArguments); store = try parseHex(16, value); }
        else if (std.mem.eql(u8, flag, "--intent-sha256")) { try require(hash == null, error.InvalidArguments); hash = try parseHex(32, value); }
        else return error.InvalidArguments;
        i += 2;
    }
    try require(output != null and (if (mode == .prepare) store == null and hash == null else store != null and hash != null), error.InvalidArguments);
    return .{ .mode = mode, .output = output.?, .store_id = store, .intent_sha256 = hash, .crash_after_commit = crash };
}
fn openParent(io: Io, path: []const u8) !struct { dir: Io.Dir, name: []const u8 } {
    const end = std.mem.lastIndexOfScalar(u8, path, '/') orelse return error.UnsafePath;
    try component(path[end + 1 ..]);
    var dir = try Io.Dir.cwd().openDir(io, "/", .{ .follow_symlinks = false }); errdefer dir.close(io);
    if (end > 0) {
        var parts = std.mem.splitScalar(u8, path[1..end], '/');
        while (parts.next()) |part| { try component(part); const next = try dir.openDir(io, part, .{ .follow_symlinks = false }); dir.close(io); dir = next; }
    }
    return .{ .dir = dir, .name = path[end + 1 ..] };
}
fn execute(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator()); const config = try parseArgs(args);
    const parent = try openParent(init.io, config.output); defer parent.dir.close(init.io);
    var result = if (config.mode == .prepare) try prepare(init.gpa, init.io, parent.dir, parent.name) else try resumeIntent(init.gpa, init.io, parent.dir, parent.name, config.store_id.?, config.intent_sha256.?, config.mode, config.crash_after_commit); defer result.deinit();
    const output = try std.json.Stringify.valueAlloc(init.arena.allocator(), result.report, .{}); try require(output.len <= 65535, error.OutputLimit);
    try Io.File.stdout().writeStreamingAll(init.io, output); try Io.File.stdout().writeStreamingAll(init.io, "\n");
}
pub fn main(init: std.process.Init) void { execute(init) catch |err| { std.debug.print("{s}\n", .{@errorName(err)}); std.process.exit(1); }; }
