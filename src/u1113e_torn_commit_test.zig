//! Exhaustive byte cuts while committing a reserved GROVE recovery receipt.
const std = @import("std");
const f = @import("storage/grove_format.zig");
const fault = @import("storage/grove_fault_io.zig");
const commit = @import("storage/grove_commit.zig").Codec(f);
const recovery = @import("storage/grove_recovery.zig").Driver(f);
const fsck = @import("storage/grove_fsck.zig");
const frames = @import("storage/frame.zig");
const probe = @import("storage/substrate_probe.zig");
const Log = fault.receipts.Format2(f);
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;
const identity: f.Format = .{ .store_id = @splat(1), .node = "local" };
const at = "2026-11-18T00:00:00Z";
const plan_path = "recovery/plan.intent";
const original_roll = "log/local/seg-000003.log";

const Mode = enum {
    durable,
    best_effort,

    fn framePath(mode: Mode) []const u8 {
        return switch (mode) {
            .durable => "log/local/seg-000001.log",
            .best_effort => "log/local/seg-000002.log",
        };
    }

    fn frameOrdinal(mode: Mode) u64 {
        return switch (mode) {
            .durable => 1, // The audit receipt is the final segment write.
            .best_effort => 2, // Its COMMIT trailer follows the audit receipt.
        };
    }

    fn headerSize(mode: Mode) usize {
        return switch (mode) {
            .durable => frames.header_size,
            .best_effort => 16, // FORMAT-2 envelope through payload length.
        };
    }
};

fn write(dir: Io.Dir, path: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, path, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn holdFence(dir: Io.Dir) !Io.File {
    const lock = try dir.openFile(io, "LOCK", .{ .mode = .read_write });
    errdefer lock.close(io);
    try lock.lock(io, .exclusive);
    return lock;
}

fn seedStore(dir: Io.Dir, config: Log.Config) !void {
    try write(dir, "LOCK", "");
    const lock = try holdFence(dir);
    defer lock.close(io);
    const marker = try f.encodeFormat(a, identity);
    defer a.free(marker);
    try write(dir, "FORMAT", marker);
    try dir.createDirPath(io, "log/local");
    try write(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    const empty = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
    defer a.free(empty);
    try write(dir, "log/local/COMMIT.A", empty);
    var log = try Log.open(a, io, dir, identity, config);
    defer log.close();
    const initial = try log.append(identity.node, "seed", at, "{}");
    defer fault.receipts.freeReceipt(a, initial);
    // This unacknowledged roll reserves one real repair intent. It is removed
    // before the audit write, and its path is distinct from the retry target.
    try write(dir, original_roll, "RURALW");
}

fn driver(dir: Io.Dir, run_io: Io, config: Log.Config) recovery {
    return .{ .a = a, .io = run_io, .store = dir, .expected = identity, .config = config, .fence = .writer_and_txlog_held };
}

const Expected = struct {
    frame: []u8,
    receipt: []u8,
    start: u64,
    predecessor: f.Boundary,
    target: f.Boundary,
    generation: u64,

    fn deinit(self: Expected) void {
        a.free(self.frame);
        a.free(self.receipt);
    }
};

fn receiptText(log: *Log) ![]u8 {
    const receipts = try log.read(a, identity.node, 1, 3);
    defer fault.receipts.freeReceipts(a, receipts);
    try t.expectEqual(@as(usize, 2), receipts.len);
    try t.expectEqualStrings("seed", receipts[0].kind);
    try t.expectEqualStrings("torn_tail", receipts[1].kind);
    return fault.receipts.v1.receiptText(a, identity.node, receipts[1]);
}

fn reference(mode: Mode, config: Log.Config) !Expected {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try seedStore(tmp.dir, config);
    const lock = try holdFence(tmp.dir);
    defer lock.close(io);
    var repair = driver(tmp.dir, io, config);
    var log = try repair.recoverAndOpen();
    defer log.close();
    try t.expectEqual(@as(u64, 1), repair.audit_commits);
    const receipt = try receiptText(&log);
    errdefer a.free(receipt);
    const snapshot = try Log.inspect(a, io, tmp.dir, identity);
    defer snapshot.deinit(a);
    try t.expectEqual(@as(usize, 2), snapshot.rows.len);
    const start = switch (mode) {
        .durable => snapshot.rows[1].offset,
        .best_effort => snapshot.commit.head.end,
    };
    const file = try tmp.dir.openFile(io, mode.framePath(), .{});
    defer file.close(io);
    const frame = try a.alloc(u8, @intCast(snapshot.physical_end - start));
    errdefer a.free(frame);
    try t.expectEqual(frame.len, try file.readPositionalAll(io, frame, start));
    switch (mode) {
        .durable => {
            const decoded = try frames.decode(frame, f.max_receipt);
            try t.expectEqual(snapshot.commit.head.seq, decoded.frame.sequence);
            try t.expectEqual(frame.len, decoded.consumed);
        },
        .best_effort => {
            const trailer = try f.decodeCommitSlot(a, frame);
            defer trailer.deinit(a);
            try t.expectEqualDeep(snapshot.commit, trailer);
        },
    }
    return .{
        .frame = frame,
        .receipt = receipt,
        .start = start,
        .predecessor = try snapshot.rows[0].boundary(),
        .target = snapshot.commit.head,
        .generation = snapshot.commit.generation,
    };
}

// FaultIo selects the production frame write. Its built-in short write is
// fixed at half the buffer, so the Io seam writes the requested prefix to the
// real file and returns EIO, including at the two zero/full-write boundaries.
const Cut = struct {
    var armed: ?*Cut = null;
    ordinal: u64,
    keep: usize,
    expected: Expected,
    fired: bool = false,
    exact_write: bool = false,

    fn visit(ctx: *anyopaque, point: f.FaultPoint, ordinal: u64) f.FaultAction {
        const self: *Cut = @ptrCast(@alignCast(ctx));
        if (point == .frame_write and ordinal == self.ordinal) armed = self;
        return .proceed;
    }

    fn writeAt(ctx: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        const self = armed orelse return io.vtable.fileWritePositional(ctx, file, header, data, splat, offset);
        armed = null;
        self.fired = true;
        if (header.len != 0 or data.len != 1 or splat != 1 or offset != self.expected.start or
            !std.mem.eql(u8, self.expected.frame, data[0])) return error.InputOutput;
        try file.writePositionalAll(io, data[0][0..self.keep], offset);
        self.exact_write = true;
        return error.InputOutput;
    }
};

fn stopBeforeAck(_: *anyopaque, step: recovery.Step) !void {
    if (step == .commit and step.commit == .ack) return error.CutBeforeAck;
}

fn expectPrefix(dir: Io.Dir, mode: Mode, expected: Expected, keep: usize) !void {
    const file = try dir.openFile(io, mode.framePath(), .{});
    defer file.close(io);
    try t.expectEqual(expected.start + keep, (try file.stat(io)).size);
    const bytes = try a.alloc(u8, keep);
    defer a.free(bytes);
    try t.expectEqual(keep, try file.readPositionalAll(io, bytes, expected.start));
    try t.expectEqualSlices(u8, expected.frame[0..keep], bytes);
}

fn expectFinding(report: fsck.Report, path: []const u8, offset: ?u64, category: fsck.Category, invariant: []const u8) !void {
    for (report.findings.items) |finding| {
        if (!std.mem.eql(u8, path, finding.path)) continue;
        try t.expectEqual(category, finding.category);
        try t.expectEqual(offset, finding.offset);
        try t.expectEqualStrings(invariant, finding.invariant);
        return;
    }
    std.debug.print("missing fsck finding for {s}: {s}\n", .{ path, invariant });
    return error.TestExpectedEqual;
}

fn expectFsck(dir: Io.Dir, mode: Mode, expected: Expected, published: bool, tail: bool, settled: bool) !void {
    var report = try fsck.Codec(f).check(a, io, dir, .{});
    defer report.deinit();
    errdefer for (report.findings.items) |finding| {
        std.debug.print("fsck {s} {s} offset={?d} {s}\n", .{ @tagName(finding.category), finding.path, finding.offset, finding.invariant });
    };
    try t.expect(report.complete and report.coverage.commits and report.coverage.receipts);
    try t.expectEqual(settled, report.clean);
    try t.expectEqual(if (settled) fsck.Verdict.clean else .unacknowledged, report.verdict);
    try t.expectEqual(@as(u64, @intFromBool(!settled)) + @intFromBool(tail), report.counts.findings);
    try t.expectEqual(report.counts.findings, report.counts.unacknowledged);
    try t.expectEqual(@as(u64, if (published) 2 else 1), report.counts.committed_frames);
    try t.expectEqual(@as(u64, @intFromBool(settled)), report.counts.recovery_intents);
    var selected: usize = 0;
    for (report.slots.items) |slot| {
        if (!slot.selected) continue;
        selected += 1;
        try t.expectEqual(.valid, slot.state);
        try t.expectEqual(expected.generation - @intFromBool(!published), slot.generation.?);
    }
    try t.expectEqual(@as(usize, 1), selected);
    if (!settled) try expectFinding(report, plan_path, null, .unacknowledged, "unsettled recovery intent");
    if (tail) switch (mode) {
        .durable => try expectFinding(report, mode.framePath(), expected.start, .unacknowledged, "bytes beyond COMMIT (complete or partial)"),
        .best_effort => try expectFinding(report, mode.framePath(), 0, .unacknowledged, "roll beyond COMMIT, including empty roll"),
    };
}

fn expectPlan(dir: Io.Dir, expected: Expected, settled: bool) !void {
    const bytes = try commit.read(a, io, dir, plan_path);
    defer a.free(bytes);
    const plan = try f.decodeRepairPlan(a, bytes);
    defer plan.deinit(a);
    try t.expectEqual(@as(usize, 1), plan.entries.len);
    const entry = plan.entries[0];
    try t.expectEqualDeep(expected.target, entry.target);
    try t.expectEqualDeep(expected.predecessor, entry.intent.predecessor);
    try t.expectEqual(settled, entry.intent.settled);
    try t.expectEqualStrings(expected.receipt, entry.intent.receipt);
}

fn expectRetry(dir: Io.Dir, mode: Mode, config: Log.Config, expected: Expected, commits: u64) !void {
    const lock = try holdFence(dir);
    defer lock.close(io);
    var repair = driver(dir, io, config);
    var log = try repair.recoverAndOpen();
    defer log.close();
    try t.expectEqual(commits, repair.audit_commits);
    try t.expectEqual(expected.target.seq, try log.head(identity.node));
    const receipt = try receiptText(&log);
    defer a.free(receipt);
    try t.expectEqualStrings(expected.receipt, receipt);
    var proofs = try log.recoveryProofs(a, 0, 3);
    defer proofs.deinit(a);
    try t.expectEqual(@as(usize, 1), proofs.rows.len);
    const proof = try f.decodeRecoveryProof(a, proofs.rows[0].value);
    defer proof.deinit(a);
    try t.expectEqualStrings(expected.receipt, proof.receipt);
    try expectPlan(dir, expected, true);
    try expectPrefix(dir, mode, expected, expected.frame.len);
}

fn trial(mode: Mode, config: Log.Config, expected: Expected, keep: usize, published: bool) !void {
    errdefer std.debug.print("U1113E {s} failed at offset {d}/{d}, published={}\n", .{ @tagName(mode), keep, expected.frame.len, published });
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try seedStore(tmp.dir, config);
    {
        const lock = try holdFence(tmp.dir);
        defer lock.close(io);
        var cut: Cut = .{ .ordinal = mode.frameOrdinal(), .keep = keep, .expected = expected };
        defer Cut.armed = null;
        var table = io.vtable.*;
        table.fileWritePositional = Cut.writeAt;
        var repair = driver(tmp.dir, .{ .userdata = io.userdata, .vtable = &table }, config);
        const hook: f.FaultHook = .{ .context = &cut, .visit = Cut.visit };
        if (published) {
            repair.hook = .{ .context = &cut, .visit = stopBeforeAck };
        } else {
            repair.fault.attach(f, &hook);
        }
        try t.expectError(error.AppendOutcomeUnknown, repair.recoverAndOpen());
        try t.expect(repair.poisoned);
        try t.expectEqual(@as(u64, 0), repair.audit_commits);
        if (!published) try t.expect(cut.fired and cut.exact_write);
    }
    try t.expectError(error.FileNotFound, tmp.dir.statFile(io, original_roll, .{}));
    try expectPrefix(tmp.dir, mode, expected, keep);
    try expectPlan(tmp.dir, expected, false);
    const tail = !published and (mode == .best_effort or keep != 0);
    {
        const snapshot = try Log.inspect(a, io, tmp.dir, identity);
        defer snapshot.deinit(a);
        try t.expectEqual(tail, snapshot.unacknowledged_tail);
        try t.expectEqualDeep(if (published) expected.target else expected.predecessor, snapshot.commit.head);
        try t.expectEqual(@as(usize, if (published) 2 else 1), snapshot.rows.len);
        try t.expectEqualDeep(expected.predecessor, try snapshot.rows[0].boundary());
        try t.expectError(error.RecoveryRequired, Log.open(a, io, tmp.dir, identity, config));
    }
    try expectFsck(tmp.dir, mode, expected, published, tail, false);
    try expectRetry(tmp.dir, mode, config, expected, @intFromBool(!published));
    try expectFsck(tmp.dir, mode, expected, true, false, true);
    try expectRetry(tmp.dir, mode, config, expected, 0);
    try expectFsck(tmp.dir, mode, expected, true, false, true);
    if (mode == .best_effort and published) {
        // A proof root is mandatory once the corresponding intent is settled.
        try tmp.dir.deleteFile(io, "recovery/proof/ROOT");
        var report = try fsck.Codec(f).check(a, io, tmp.dir, .{});
        defer report.deinit();
        try t.expect(!report.clean);
        try t.expectEqual(fsck.Verdict.corrupt, report.verdict);
        try expectFinding(report, "recovery/proof/ROOT", null, .corruption, "recovery proof root envelope/identity");
    }
}

fn sweep(mode: Mode, part: enum { header, payload, endpoints }) !void {
    const stamp = if (mode == .best_effort) try probe.encode(a, .{ .facts = .{ .fs = "vfat" } }) else null;
    defer if (stamp) |bytes| a.free(bytes);
    const config: Log.Config = .{ .probe_stamp = stamp };
    const expected = try reference(mode, config);
    defer expected.deinit();
    try t.expect(expected.frame.len >= 64 and expected.frame.len > mode.headerSize());
    if (part == .endpoints) {
        try trial(mode, config, expected, 0, false);
        try trial(mode, config, expected, expected.frame.len, false);
        try trial(mode, config, expected, expected.frame.len, true);
        std.debug.print("U1113E {s} frame={d} offsets=0,{d} (2 boundaries, 3 trials)\n", .{ @tagName(mode), expected.frame.len, expected.frame.len });
        return;
    }
    const first = if (part == .header) 1 else mode.headerSize();
    const end = if (part == .header) mode.headerSize() else expected.frame.len;
    for (first..end) |keep| try trial(mode, config, expected, keep, false);
    std.debug.print("U1113E {s} frame={d} offsets={d}..{d} ({d} boundaries)\n", .{ @tagName(mode), expected.frame.len, first, end - 1, end - first });
}

test "U1113E durable audit frame torn header" {
    try sweep(.durable, .header);
}
test "U1113E durable audit frame torn payload" {
    try sweep(.durable, .payload);
}
test "U1113E durable audit frame empty, fully written and published cuts" {
    try sweep(.durable, .endpoints);
}
test "U1113E best-effort COMMIT trailer torn envelope header" {
    try sweep(.best_effort, .header);
}
test "U1113E best-effort COMMIT trailer torn envelope body" {
    try sweep(.best_effort, .payload);
}
test "U1113E best-effort COMMIT trailer empty, fully written and published cuts" {
    try sweep(.best_effort, .endpoints);
}

// RS-01 power-loss replay finding: a cut during the FIRST receipt append leaves
// log/local/seg-000001.log empty or torn while COMMIT still names genesis.
// Inspect reports the tail; recovery must remove (not truncate) the genesis
// segment so the store opens and the next append succeeds.
fn genesisTail(content: []const u8) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try write(tmp.dir, "LOCK", "");
    {
        const lock = try holdFence(tmp.dir);
        defer lock.close(io);
        const marker = try f.encodeFormat(a, identity);
        defer a.free(marker);
        try write(tmp.dir, "FORMAT", marker);
        try tmp.dir.createDirPath(io, "log/local");
        try write(tmp.dir, "log/heads.bin", &f.legacyRefusalSentinel());
        const empty = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
        defer a.free(empty);
        try write(tmp.dir, "log/local/COMMIT.A", empty);
        try write(tmp.dir, "log/local/seg-000001.log", content);
    }
    const tail = try Log.inspect(a, io, tmp.dir, identity);
    defer tail.deinit(a);
    try t.expect(tail.unacknowledged_tail);
    try t.expectError(error.RecoveryRequired, Log.open(a, io, tmp.dir, identity, .{}));
    const lock = try holdFence(tmp.dir);
    defer lock.close(io);
    var repair = driver(tmp.dir, io, .{});
    var log = try repair.recoverAndOpen();
    defer log.close();
    const appended = try log.append(identity.node, "seed", at, "{}");
    defer fault.receipts.freeReceipt(a, appended);
    const receipts = try log.read(a, identity.node, 1, 8);
    defer fault.receipts.freeReceipts(a, receipts);
    try t.expectEqualStrings("seed", receipts[receipts.len - 1].kind);
}
test "RS-01 genesis head segment empty after power cut opens via recovery" {
    try genesisTail("");
}
test "RS-01 genesis head segment torn after power cut opens via recovery" {
    try genesisTail("RGRV0002\x02\x00torn");
}

// RS-01 fsck COMMIT slot rule (grove_fsck inspectSlots): an empty or all-zero
// slot is an interrupted slot write. Beside a valid sibling it is only
// `unacknowledged` (the kernel skips it); with no valid sibling, or next to any
// other undecodable slot content, it stays `corruption`.
fn slotStore(dir: Io.Dir, slot_a: ?[]const u8, slot_b: ?[]const u8) !void {
    try write(dir, "LOCK", "");
    const lock = try holdFence(dir);
    defer lock.close(io);
    const marker = try f.encodeFormat(a, identity);
    defer a.free(marker);
    try write(dir, "FORMAT", marker);
    try dir.createDirPath(io, "log/local");
    try write(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    if (slot_a) |bytes| try write(dir, "log/local/COMMIT.A", bytes);
    if (slot_b) |bytes| try write(dir, "log/local/COMMIT.B", bytes);
}
fn slotVerdict(slot_a: ?[]const u8, slot_b: ?[]const u8, verdict: fsck.Verdict, category: fsck.Category, invariant: []const u8) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try slotStore(tmp.dir, slot_a, slot_b);
    var report = try fsck.Codec(f).check(a, io, tmp.dir, .{});
    defer report.deinit();
    errdefer for (report.findings.items) |finding| {
        std.debug.print("fsck {s} {s} {s}\n", .{ @tagName(finding.category), finding.path, finding.invariant });
    };
    try t.expectEqual(verdict, report.verdict);
    try expectFinding(report, "log/local", null, category, invariant);
}
fn validSlot() ![]u8 {
    return f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
}
const zeros: [64]u8 = @splat(0);
const torn_slot = "interrupted COMMIT slot write (empty or zero-filled)";
const bad_slot = "invalid COMMIT slot(s)";
test "RS-01 fsck: valid COMMIT slot alone is clean (baseline)" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const valid = try validSlot();
    defer a.free(valid);
    try slotStore(tmp.dir, valid, null);
    var report = try fsck.Codec(f).check(a, io, tmp.dir, .{});
    defer report.deinit();
    try t.expectEqual(fsck.Verdict.clean, report.verdict);
}
test "RS-01 fsck: empty COMMIT slot beside a valid sibling is unacknowledged" {
    const valid = try validSlot();
    defer a.free(valid);
    try slotVerdict(valid, "", .unacknowledged, .unacknowledged, torn_slot);
    try slotVerdict("", valid, .unacknowledged, .unacknowledged, torn_slot);
}
test "RS-01 fsck: zero-filled COMMIT slot beside a valid sibling is unacknowledged" {
    const valid = try validSlot();
    defer a.free(valid);
    try slotVerdict(valid, &zeros, .unacknowledged, .unacknowledged, torn_slot);
    try slotVerdict(&zeros, valid, .unacknowledged, .unacknowledged, torn_slot);
}
test "RS-01 fsck: empty or zero-filled COMMIT slot without a valid sibling is corruption" {
    try slotVerdict("", null, .corrupt, .corruption, bad_slot);
    try slotVerdict(null, &zeros, .corrupt, .corruption, bad_slot);
    try slotVerdict(&zeros, "", .corrupt, .corruption, bad_slot);
}
test "RS-01 fsck: garbage COMMIT slot beside a valid sibling is corruption" {
    const valid = try validSlot();
    defer a.free(valid);
    try slotVerdict(valid, "RGRVgarbage-not-a-commit-slot", .corrupt, .corruption, bad_slot);
    try slotVerdict("\x01\x00\x00\x00", valid, .corrupt, .corruption, bad_slot);
}
test "RS-01 fsck: zero-filled slot plus garbage slot is corruption (no valid sibling)" {
    try slotVerdict(&zeros, "garbage", .corrupt, .corruption, bad_slot);
}
