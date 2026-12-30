const std = @import("std");
const policy = @import("service/peer_policy.zig");
const codec = @import("storage/replica_codec.zig");
const check = @import("storage/replica_check.zig");
const replica = @import("storage/replica_store.zig");
const format = @import("storage/grove_format.zig");
const faultio = @import("storage/grove_fault_io.zig");
const fx = @import("storage/replica_codec_test.zig");
const Store = replica.Store(format);
const e = std.testing;
const a = e.allocator;
const io = e.io;
const table_len = codec.table_header_len + 2 * codec.row_len + codec.signature_len;

fn signedTable(store: codec.StoreId, version: u64, signer: fx.Id, next: fx.Id, retire: bool) ![table_len]u8 {
    var out: [table_len]u8 = undefined;
    var rows = (try fx.exampleRows())[0..2].*;
    if (retire) rows[1].closing = .{ .at = .empty, .signature = @splat(0) };
    const message = try codec.Table.encodeMessage(&out, .{
        .store_id = store,
        .version = version,
        .signed_by = signer.key,
        .admin_key = next.key,
    }, &rows);
    out[message.len..][0..codec.signature_len].* = try signer.sign(message);
    return out;
}

const Fixture = struct {
    pin: check.Pin,
    base: [table_len]u8,
    handover: [table_len]u8,
    current: [table_len]u8,

    fn init() !Fixture {
        const old = try fx.Id.init("administrator");
        const new = try fx.Id.init("administrator 2");
        return .{
            .pin = .{ .admin_key = old.key, .floor = 1 },
            .base = try signedTable(fx.store_id, 7, old, old, false),
            .handover = try signedTable(fx.store_id, 9, old, new, true),
            .current = try signedTable(fx.store_id, 10, new, new, true),
        };
    }

    fn trust(self: *const Fixture, final: []const u8) !check.AdmissionTrust {
        return .{
            .store_id = fx.store_id,
            .pin = self.pin,
            .current = check.TableStamp.fromTable(.{ .table = try codec.Table.decode(final) }),
        };
    }

    fn seed(self: *const Fixture, dir: std.Io.Dir, pinned: bool) !void {
        const marker = try format.encodeFormat(a, .{ .store_id = fx.store_id, .node = "atlas" });
        defer a.free(marker);
        try dir.writeFile(io, .{ .sub_path = "FORMAT", .data = marker });
        if (!pinned) return;
        _ = try Store.putPin(a, io, dir, fx.store_id, self.pin, .{});
        _ = try Store.putTable(a, io, dir, fx.store_id, &self.base, .{});
    }
};

fn proposal(records: []const []const u8) !policy.Policy {
    const target = check.TableStamp.fromTable(.{ .table = try codec.Table.decode(records[records.len - 1]) });
    return .{ .from = 7, .through = target.version, .records = records, .digest = target.digest };
}

test "peer policy wire vector is bounded, ordered and exact" {
    const fixture = try Fixture.init();
    const records: []const []const u8 = &.{ &fixture.handover, &fixture.current };
    const request = try proposal(records);
    var buffer: [2 * table_len + 61]u8 = undefined;
    const raw = try request.encode(&buffer);
    const prefix = "\x07\x00\x00\x00\x00\x00\x00\x00\x0a\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\xaa\x02\x00\x00";
    try e.expectEqualSlices(u8, prefix, raw[0..prefix.len]);
    try e.expectEqualSlices(u8, &fixture.handover, raw[prefix.len..][0..table_len]);
    try e.expectEqualSlices(u8, &request.digest, raw[raw.len - 32 ..]);
    var scratch: policy.Scratch = undefined;
    try e.expectEqualDeep(request, try policy.Policy.decode(raw, &scratch));
    for (0..raw.len) |end| {
        if (policy.Policy.decode(raw[0..end], &scratch)) |_| return error.AcceptedTruncatedPolicy else |_| {}
    }
    const exact_len = raw.len;
    buffer[exact_len] = 0;
    try e.expectError(error.Malformed, policy.Policy.decode(buffer[0 .. exact_len + 1], &scratch));
    buffer[exact_len - 1] ^= 1;
    try e.expectError(error.PolicyDigestMismatch, policy.Policy.decode(buffer[0..exact_len], &scratch));
    std.mem.writeInt(u32, buffer[16..20], policy.max_records + 1, .little);
    try e.expectError(error.PolicyTooLarge, policy.Policy.decode(buffer[0..exact_len], &scratch));
    const oversized = try a.alloc(u8, policy.max_body + 1);
    defer a.free(oversized);
    try e.expectError(error.PolicyTooLarge, policy.Policy.decode(oversized, &scratch));

    var malformed = request;
    malformed.records = &.{ &fixture.handover, &fixture.handover, &fixture.current };
    try e.expectError(error.Malformed, malformed.encodedLen());
    malformed.records = &.{ &fixture.current, &fixture.handover };
    try e.expectError(error.Malformed, malformed.encodedLen());
    try e.expectError(error.BufferTooSmall, request.encode(buffer[0 .. exact_len - 1]));
}

test "peer policy verifies every successor and the independent target before publishing" {
    const fixture = try Fixture.init();
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try fixture.seed(tmp.dir, true);
    const target = try fixture.trust(&fixture.current);
    const request = try proposal(&.{ &fixture.handover, &fixture.current });
    var wrong = target;
    wrong.current.digest[0] ^= 1;
    try e.expectError(error.PolicyTargetMismatch, policy.install(a, io, tmp.dir, request, wrong, .{}));
    wrong = target;
    wrong.pin.floor += 1;
    try e.expectError(error.PinDiffers, policy.install(a, io, tmp.dir, request, wrong, .{}));
    var gap = request;
    gap.from = 8;
    try e.expectError(error.PolicyGap, policy.install(a, io, tmp.dir, gap, target, .{}));
    const no_handover = try proposal(&.{&fixture.current});
    try e.expectError(error.AdminKeyUnknown, policy.install(a, io, tmp.dir, no_handover, target, .{}));

    // The digest covers signed message bytes only. A bad terminal signature
    // is rejected before the valid first handover can touch the store.
    var forged = fixture.current;
    @memset(forged[table_len - codec.signature_len ..], 0);
    const bad_signature = try proposal(&.{ &fixture.handover, &forged });
    try e.expectError(error.BadSignature, policy.install(a, io, tmp.dir, bad_signature, target, .{}));

    const new = try fx.Id.init("administrator 2");
    const revived = try signedTable(fx.store_id, 10, new, new, false);
    const erases_retirement = try proposal(&.{ &fixture.handover, &revived });
    try e.expectError(error.RetiredRowChanged, policy.install(a, io, tmp.dir, erases_retirement, try fixture.trust(&revived), .{}));
    const foreign = try signedTable(@splat(1), 10, new, new, true);
    const wrong_store = try proposal(&.{&foreign});
    try e.expectError(error.WrongStore, policy.install(a, io, tmp.dir, wrong_store, try fixture.trust(&foreign), .{}));
    var before = try Store.loadAdmission(a, io, tmp.dir, try fixture.trust(&fixture.base), .{});
    defer before.deinit();
    try e.expectEqual(0, before.state.handovers.len);
    try e.expectEqualSlices(u8, &fixture.base, before.inForce().table.bytes);

    var unpinned = e.tmpDir(.{});
    defer unpinned.cleanup();
    try fixture.seed(unpinned.dir, false);
    try e.expectError(error.NoPin, policy.install(a, io, unpinned.dir, request, target, .{}));
}

const Cut = struct {
    fn failTable(_: *const anyopaque, point: faultio.Point, ordinal: u64) faultio.Action {
        return if (point == .metadata_write and ordinal == 2) .no_space else .proceed;
    }
};

test "peer policy resumes a durable handover after a cut and reopens exact target" {
    const fixture = try Fixture.init();
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try fixture.seed(tmp.dir, true);
    const target = try fixture.trust(&fixture.current);
    const request = try proposal(&.{ &fixture.handover, &fixture.current });
    var cut: faultio.State = .{ .context = &fixture, .callback = Cut.failTable };
    try e.expectError(error.NoSpaceLeft, policy.install(a, io, tmp.dir, request, target, .{ .fault = &cut }));
    try e.expectError(error.PolicyUnsynchronized, Store.loadAdmission(a, io, tmp.dir, try fixture.trust(&fixture.base), .{}));
    try e.expectError(error.TableReplayed, Store.loadAdmission(a, io, tmp.dir, target, .{}));
    var pending = try Store.load(a, io, tmp.dir, fx.store_id, .{});
    defer pending.deinit();
    try e.expectEqual(1, pending.handovers.len);
    try e.expectEqualSlices(u8, &fixture.handover, pending.handovers[0].table.bytes);
    try e.expectEqualSlices(u8, &fixture.base, pending.table.?.table.bytes);

    var installed = try policy.install(a, io, tmp.dir, request, target, .{});
    defer installed.deinit();
    try e.expectEqualDeep(target.current, installed.stamp);
    try e.expectEqualSlices(u8, &fixture.current, installed.inForce().table.bytes);
    try e.expectEqual(1, installed.state.handovers.len);

    // Exact replay and a stamp-only probe both recheck the same durable state.
    var again = try policy.install(a, io, tmp.dir, request, target, .{});
    defer again.deinit();
    const no_updates: policy.Policy = .{ .from = 10, .through = 10, .records = &.{}, .digest = request.digest };
    var verified = try policy.install(a, io, tmp.dir, no_updates, target, .{});
    defer verified.deinit();
    try e.expectEqualDeep(installed.stamp, again.stamp);
    try e.expectEqualDeep(installed.stamp, verified.stamp);
    const old = try fx.Id.init("administrator");
    const new = try fx.Id.init("administrator 2");
    const forked_handover = try signedTable(fx.store_id, 9, old, new, false);
    const forked = try proposal(&.{ &forked_handover, &fixture.current });
    try e.expectError(error.TableForked, policy.install(a, io, tmp.dir, forked, target, .{}));
    const old_target = try fixture.trust(&fixture.base);
    const stale: policy.Policy = .{ .from = 7, .through = 7, .records = &.{}, .digest = old_target.current.digest };
    try e.expectError(error.TableReplayed, policy.install(a, io, tmp.dir, stale, old_target, .{}));
    try e.expectError(error.PolicyUnsynchronized, Store.loadAdmission(a, io, tmp.dir, old_target, .{}));
}
