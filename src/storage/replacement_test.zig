//! RU-15 archive integration. The donor is a closed transaction store;
//! replacement receives only its arena descriptor and an independent proof.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const rp = @import("replacement.zig");
const arena = @import("arena.zig");
const loose = @import("transaction_loose.zig");
const authority = @import("restore_authority.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .client = @splat(5), .epoch = config.epoch, .authority = config.authority, .read = true, .write = true, .maintain = true };
const source_name = "origin";
const key = "media/active";
const old_bytes = "first version, visible only in the historical decision";
const latest_bytes = "replacement value from the checkpoint suffix";
const orphan_bytes = "never referenced staged bytes";
const seed: tx.Seed = .{
    .resource = .{ .account_id = @splat(6), .unit_id = @splat(7), .location = .{ .device = @splat(8) } },
    .id = @splat(9),
    .maximum = 100,
};

const Donor = struct {
    fixture: authority.TestFixture,
    base: [tx.checkpoint_image.size]u8,
    old: t.Hash,
    latest: t.Hash,
    orphan: t.Hash,
    finish_debt: u64,

    fn make(parent: std.Io.Dir) !Donor {
        try tx.create(a, io, parent, source_name, config, &.{seed});
        var store = try tx.open(a, io, parent, source_name, config);
        defer store.close();
        const old = try store.stage(access, old_bytes);
        const reply = try store.stage(access, "independent application reply");
        try write(&store, 1, 0, null, old, reply);
        const checkpoint = try store.checkpoint(access, .{ .scope = scope, .generation = 1 });
        try e.expectEqual(2, checkpoint.generation);
        const reference = try authority.TestFixture.init(store.directory.slot, store.directory.genesis, config.max_replies, config.authority);
        const base = try store.checkpointImage(access, checkpoint, reference.statement.policy);
        const latest = try store.stage(access, latest_bytes);
        try write(&store, 2, 1, old, latest, reply);
        const orphan = try store.stage(access, orphan_bytes);
        const fixture = try authority.TestFixture.init(store.directory.slot, store.directory.genesis, config.max_replies, config.authority);
        try e.expectEqualDeep(reference.statement.policy, fixture.statement.policy);
        try e.expectEqual(3, fixture.statement.slot.generation);
        try e.expect(store.finish_debt > 0);
        return .{ .fixture = fixture, .base = base, .old = old, .latest = latest, .orphan = orphan, .finish_debt = store.finish_debt };
    }

    fn audit(self: *const Donor) tx.Audit {
        return .{ .bytes = &self.base, .policy = self.fixture.statement.policy, .max_tail = 1 };
    }

    fn authorization(self: *Donor, gate: *Gate) !rp.Authorization {
        return .{ .statement = self.fixture.statement, .proof = try self.fixture.proof(), .objects = .{ .context = gate, .allow = Gate.allow } };
    }

    fn expect(self: *const Donor, result: rp.Result) !void {
        try e.expectEqualDeep(self.fixture.statement.slot, result.slot);
        try e.expectEqual(2, result.live_replies);
        try e.expectEqual(self.finish_debt, result.finish_debt);
    }
};

fn write(store: *tx.Store, serial: u64, old_generation: u64, old: ?t.Hash, new: t.Hash, reply: t.Hash) !void {
    const result = try store.commit(access, .{
        .scope = scope,
        .epoch = config.epoch,
        .client = access.client,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = old_generation, .address = old }},
        .writes = &.{.{ .key = key, .address = new }},
        .reply = reply,
    });
    defer result.deinit(a);
}

const Gate = struct {
    deny: ?t.Hash = null,
    saw_denial: bool = false,

    fn allow(context: *anyopaque, hash: t.Hash) bool {
        const gate: *Gate = @ptrCast(@alignCast(context));
        if (gate.deny) |denied| if (std.meta.eql(denied, hash)) {
            gate.saw_denial = true;
            return false;
        };
        return true;
    }
};

fn sourceArena(parent: std.Io.Dir) !std.Io.Dir {
    const dir = try parent.openDir(io, source_name, .{ .follow_symlinks = false });
    defer dir.close(io);
    return dir.openDir(io, "arena", .{ .follow_symlinks = false });
}

fn expectBytes(dir: std.Io.Dir, hash: t.Hash, expected: []const u8) !void {
    const file = try loose.open(io, dir, hash, expected.len, .{});
    defer file.close(io);
    const buffer = try a.alloc(u8, expected.len + 1);
    defer a.free(buffer);
    const count = try file.readPositionalAll(io, buffer, 0);
    try e.expectEqualSlices(u8, expected, buffer[0..count]);
}

fn blobPath(hash: t.Hash) [71]u8 {
    const name = arena.hexName(hash);
    return name[4..6].* ++ "/".* ++ name;
}

fn expectAbsent(parent: std.Io.Dir, leaf: []const u8) !void {
    try e.expectError(error.FileNotFound, parent.statFile(io, leaf, .{ .follow_symlinks = false }));
}

test "custody replacement refuses staging aliases before build or verification" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var donor = try Donor.make(tmp.dir);
    var gate: Gate = .{};
    const auth = try donor.authorization(&gate);
    const donor_arena = try sourceArena(tmp.dir);
    defer donor_arena.close(io);
    for ([_][]const u8{ ".rural-restore-", ".RuRaL-ReStOrE-0123456789abcdef0123456789abcdef", ".rural-re\u{017f}tore-X" }) |name| {
        try e.expectError(error.InvalidPath, rp.build(a, io, tmp.dir, name, &.{donor_arena}, auth, .{}));
        try e.expectError(error.InvalidPath, rp.verify(a, io, tmp.dir, name, auth, .{}));
        try expectAbsent(tmp.dir, name);
    }
}

test "custody replacement recovers the historical closure and checkpoint suffix without a live donor" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var donor = try Donor.make(tmp.dir);
    var gate: Gate = .{};
    const auth = try donor.authorization(&gate);
    var report: rp.Report = .{};
    const options: rp.Options = .{ .checkpoint = donor.audit(), .report = &report, .minimum_generation = 3 };
    const built = blk: {
        const empty = try tmp.dir.createDirPathOpen(io, "empty-donor", .{});
        defer empty.close(io);
        const donor_arena = try sourceArena(tmp.dir);
        defer donor_arena.close(io);
        try expectBytes(donor_arena, donor.orphan, orphan_bytes);
        const result = try rp.build(a, io, tmp.dir, "archive", &.{ empty, donor_arena }, auth, options);
        try donor.expect(result);
        try e.expect(report.published and report.complete and report.copied > 0);
        try e.expect(report.attempted > report.copied and report.reserved_bytes > 0);
        try e.expectEqual(.matched, report.checkpoint.verdict);
        try e.expectEqual(2, report.checkpoint.base.?);
        try e.expectEqual(1, report.checkpoint.tail_replayed);
        try e.expectError(error.PathAlreadyExists, rp.build(a, io, tmp.dir, "archive", &.{donor_arena}, auth, options));
        break :blk result;
    };

    try tmp.dir.deleteTree(io, source_name);
    try expectAbsent(tmp.dir, source_name);
    const verified = try rp.verify(a, io, tmp.dir, "archive", auth, options);
    try donor.expect(verified);
    try e.expectEqualDeep(built.closure, verified.closure);
    try e.expect(report.complete and !report.published and report.copied == 0);
    try e.expectEqual(.matched, report.checkpoint.verdict);
    const archive = try tmp.dir.openDir(io, "archive", .{ .follow_symlinks = false });
    defer archive.close(io);
    try expectAbsent(archive, "FORMAT");
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, "archive", config));
    const data = try archive.openDir(io, "arena", .{ .follow_symlinks = false });
    defer data.close(io);
    try expectBytes(data, donor.old, old_bytes);
    try expectBytes(data, donor.latest, latest_bytes);
    try e.expectError(error.NotFound, loose.open(io, data, donor.orphan, orphan_bytes.len, .{}));

    donor.fixture.allowed = false;
    try e.expectError(error.UnconfirmedCut, rp.verify(a, io, tmp.dir, "archive", auth, options));
    donor.fixture.allowed = true;
    gate.deny = donor.old;
    try e.expectError(error.AccessDenied, rp.verify(a, io, tmp.dir, "archive", auth, options));
    gate.deny = null;
    try donor.expect(try rp.verify(a, io, tmp.dir, "archive", auth, options));
    const path = blobPath(donor.old);
    const corrupt = [_]u8{'z'} ** old_bytes.len;
    try data.writeFile(io, .{ .sub_path = &path, .data = &corrupt });
    try e.expectError(error.Corrupt, rp.verify(a, io, tmp.dir, "archive", auth, options));
}

test "custody replacement refuses missing historical dependencies and unauthorized or over-budget cuts before publication" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var donor = try Donor.make(tmp.dir);
    var gate: Gate = .{};
    const auth = try donor.authorization(&gate);
    const donor_arena = try sourceArena(tmp.dir);
    defer donor_arena.close(io);
    const donors = &.{donor_arena};
    var report: rp.Report = .{};

    try e.expectError(error.StaleGeneration, rp.build(a, io, tmp.dir, "stale", donors, auth, .{ .minimum_generation = 4 }));
    try expectAbsent(tmp.dir, "stale");
    donor.fixture.allowed = false;
    try e.expectError(error.UnconfirmedCut, rp.build(a, io, tmp.dir, "revoked", donors, auth, .{}));
    try expectAbsent(tmp.dir, "revoked");
    donor.fixture.allowed = true;

    gate.deny = donor.old;
    try e.expectError(error.AccessDenied, rp.build(a, io, tmp.dir, "veto", donors, auth, .{ .report = &report }));
    try expectAbsent(tmp.dir, "veto");
    try e.expect(gate.saw_denial);
    try e.expectEqualDeep(donor.old, report.blocked.?);
    gate.deny = null;

    const limits = [_]rp.Options{
        .{ .max_objects = 1 },
        .{ .max_bytes = 1 },
        .{ .max_replay_visits = 1 },
        .{ .max_replay_bytes = 1 },
    };
    for (limits) |limit| {
        try e.expectError(error.OverBudget, rp.build(a, io, tmp.dir, "over-budget", donors, auth, limit));
        try expectAbsent(tmp.dir, "over-budget");
    }
    var bad_hint = donor.audit();
    bad_hint.max_tail = 0;
    try e.expectError(error.CheckpointMismatch, rp.build(a, io, tmp.dir, "bad-hint", donors, auth, .{ .checkpoint = bad_hint }));
    try expectAbsent(tmp.dir, "bad-hint");

    try expectBytes(donor_arena, donor.old, old_bytes);
    const path = blobPath(donor.old);
    try donor_arena.deleteFile(io, &path);
    try e.expectError(error.MissingDependency, rp.build(a, io, tmp.dir, "missing", donors, auth, .{ .checkpoint = donor.audit(), .report = &report }));
    try expectAbsent(tmp.dir, "missing");
    try e.expectEqualDeep(donor.old, report.blocked.?);
    try expectBytes(donor_arena, donor.latest, latest_bytes);
}

test "custody replacement counts a freshly verified complete receipt only on the replacement" {
    const receipts = @import("custody_receipts.zig");
    const fixtures = @import("replica_codec_test.zig");
    const Catalog = struct {
        fn permit(_: *anyopaque, st: authority.Statement, dev: receipts.Device, now: u64) bool {
            return now == 120 and st.replacement.eql(dev.node);
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var donor = try Donor.make(tmp.dir);
    var gate: Gate = .{};
    const auth = try donor.authorization(&gate);
    const dir = try sourceArena(tmp.dir);
    defer dir.close(io);
    var report: rp.Report = .{};
    const build = try rp.build(a, io, tmp.dir, "copy", &.{dir}, auth, .{ .report = &report });
    const envelope_len = authority.message_len + 64;
    try e.expectEqual(report.reserved_bytes + envelope_len, build.length);
    const claim = auth.proof.trust.replacement;
    const device: receipts.Device = .{ .holder = @splat(21), .node = claim.node, .machine = claim.machine, .key = claim.key };
    var local: rp.LocalCopy = .{ .allocator = a, .io = io, .parent = tmp.dir, .leaf = "copy", .selected = device, .auth = auth, .public_at = 120, .permit = Catalog.permit };
    const ref = try local.reference();
    try e.expectEqual(build.length, ref.length);
    const expected: receipts.Expected = .{ .reference = ref, .selected = device, .current_table = auth.statement.current, .enrollment = auth.proof.enrollment, .inventory_version = 99, .policy_id = @splat(8), .policy_version = 27, .now = 120, .max_age = 5, .kind = .full_copy };
    const s: receipts.Statement = .{ .reference = ref, .device = device, .table = auth.statement.current, .inventory_version = expected.inventory_version, .policy_id = expected.policy_id, .policy_version = expected.policy_version, .observed_at = 120, .claim = .{ .full_copy = ref.length } };
    const member = try fixtures.Id.init("RU-15 replacement member");
    const signed: receipts.Signed = .{ .statement = s, .signature = try member.sign(&try s.message()) };
    const credit = try receipts.verify(expected, signed, local.evidence());
    try e.expectEqual(ref, credit.reference);
    local.public_at = 119;
    try e.expectError(error.CopyUnconfirmed, receipts.verify(expected, signed, local.evidence()));
    local.public_at = 120;
    local.selected.node = auth.statement.lost;
    try e.expectError(error.CopyUnconfirmed, receipts.verify(expected, signed, local.evidence()));
    local.selected = device;
    local.options.max_unique = 1;
    try e.expectError(error.OverBudget, local.reference());
    local.options.max_unique = 256;
    try tmp.dir.writeFile(io, .{ .sub_path = "copy/LOCK", .data = "" });
    try e.expectError(error.UnexpectedLayout, receipts.verify(expected, signed, local.evidence()));
    try tmp.dir.deleteFile(io, "copy/LOCK");
    const data = try tmp.dir.openDir(io, "copy/arena", .{});
    defer data.close(io);
    const orphan = blobPath(donor.orphan);
    try data.createDirPath(io, orphan[0..2]);
    try data.writeFile(io, .{ .sub_path = &orphan, .data = orphan_bytes });
    try e.expectError(error.UnexpectedLayout, receipts.verify(expected, signed, local.evidence()));
}

test "custody replacement skips a damaged donor with evidence and refuses to publish without a good copy" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var donor = try Donor.make(tmp.dir);
    var gate: Gate = .{};
    const auth = try donor.authorization(&gate);
    const good = try sourceArena(tmp.dir);
    defer good.close(io);
    const bad = try tmp.dir.createDirPathOpen(io, "other", .{});
    defer bad.close(io);
    const path = blobPath(auth.statement.slot.descriptor);
    try bad.createDirPath(io, path[0..2]);
    try bad.writeFile(io, .{ .sub_path = &path, .data = "broken" });
    var report: rp.Report = .{};
    try e.expectError(error.UnverifiedDonor, rp.build(a, io, tmp.dir, "failed", &.{bad}, auth, .{ .report = &report }));
    try e.expectEqual(1, report.rejected_copies);
    try expectAbsent(tmp.dir, "failed");
    _ = try rp.build(a, io, tmp.dir, "restored", &.{ bad, good }, auth, .{ .report = &report });
    try e.expect(report.complete and report.published);
    try e.expectEqual(1, report.rejected_copies);
    try e.expectEqual(0, report.first_rejected.?.source);
    try e.expectEqual(auth.statement.slot.descriptor, report.first_rejected.?.address);
}
