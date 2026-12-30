//! Real-code side of spec/tla/openreport/RuralOpenReport.tla
//! (RS-08 open report). One unacknowledged log tail is left by a dead writer, then:
//!   - a read open reports needs_recovery = true, repairs nothing (file size unchanged), 0 repairs;
//!   - a writer open repairs it and reports exactly the dropped bytes (H-07 shape);
//!   - the report describes that open: a later append does not change it (OR-2).
//! Negative controls (the TLA+ *_LiveReport / *_ReaderRepairs rows): the same checker applied to a
//! mutated expectation / a store a "repairing reader" already cut must REJECT it.
const std = @import("std");
const builtin = @import("builtin");
const abi = @import("grove_abi.zig").test_api;
const t = std.testing;
const a = t.allocator;
const io = t.io;

const node = "local";
const seg = "log/local/seg-000001.log";
const junk = "\x01\x02\x03\x04\x05";

const Path = struct { buf: [4096]u8 = undefined, len: usize = 0 };

fn report(e: *abi.Handle) !std.json.Parsed(std.json.Value) {
    var buf: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.openReport(e, &buf));
    defer abi.free(buf);
    return std.json.parseFromSlice(std.json.Value, a, buf.ptr.?[0..buf.len], .{ .allocate = .alloc_always });
}

/// The RS-08 invariant of the model: bytes dropped by this open (summed over repaired_tails) and
/// needs_recovery must equal the expectation.
fn check(v: std.json.Value, want_dropped: i64, want_needs: bool) !void {
    var dropped: i64 = 0;
    for (v.object.get("repaired_tails").?.array.items) |r| dropped += r.object.get("dropped_bytes").?.integer;
    if (dropped != want_dropped) return error.ReportDroppedMismatch;
    if (v.object.get("needs_recovery").?.bool != want_needs) return error.ReportNeedsMismatch;
}

fn append(e: *abi.Handle, tag: []const u8) !void {
    var rec: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.append(e, node, node.len, tag.ptr, tag.len, "2026-12-04T00:00:00Z", 20, "{}", 2, &rec));
    abi.free(rec);
}

/// Builds a store with one acknowledged record, then a dead writer's 5-byte tail. Returns the size
/// of the acknowledged part.
fn torn(tmp: *t.TmpDir, p: *Path) !u64 {
    p.len = try tmp.dir.realPath(io, &p.buf);
    var h: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openV1(&p.buf, p.len, node, node.len, &h));
    try append(h.?, "t");
    abi.close(h.?);
    const good = (try tmp.dir.statFile(io, seg, .{})).size;
    const f = try tmp.dir.openFile(io, seg, .{ .mode = .read_write });
    defer f.close(io);
    try f.writePositionalAll(io, junk, good);
    return good;
}

test "RS-08 trinity: read open reports the tail and repairs nothing; writer open reports exactly what it dropped; report is stable" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const good = try torn(&tmp, &p);

    {
        var r: ?*abi.Handle = null;
        try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r));
        defer abi.close(r.?);
        const rep = try report(r.?);
        defer rep.deinit();
        try check(rep.value, 0, true);
    }
    // ReaderNoRepair: the tail is still there.
    try t.expectEqual(good + junk.len, (try tmp.dir.statFile(io, seg, .{})).size);

    var w: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openV1(&p.buf, p.len, node, node.len, &w));
    defer abi.close(w.?);
    {
        const rep = try report(w.?);
        defer rep.deinit();
        try check(rep.value, junk.len, false);
    }
    // WriterReportExact for the handle's life (OR-2): an append does not rewrite the report.
    try append(w.?, "u");
    const again = try report(w.?);
    defer again.deinit();
    try check(again.value, junk.len, false);
    // A clean store afterwards: a fresh read open needs no recovery.
    var r2: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r2));
    defer abi.close(r2.?);
    const clean = try report(r2.?);
    defer clean.deinit();
    try check(clean.value, 0, false);
}

test "RS-08 trinity negative control: the checker rejects a mutated report expectation and a store a repairing reader already cut" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    _ = try torn(&tmp, &p);
    var w: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openV1(&p.buf, p.len, node, node.len, &w));
    defer abi.close(w.?);
    const rep = try report(w.?);
    defer rep.deinit();
    // *_LiveReport mutation: a report that said 0 dropped (the old H-07 behaviour) is caught.
    try t.expectError(error.ReportDroppedMismatch, check(rep.value, 0, false));
    // *_ReaderRepairs mutation: after the tail is cut, a reader reports needs_recovery = false, which
    // the tail-present expectation (true) rejects, so a reader that repaired would fail the real test.
    var r: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r));
    defer abi.close(r.?);
    const ro = try report(r.?);
    defer ro.deinit();
    try t.expectError(error.ReportNeedsMismatch, check(ro.value, 0, true));
}
