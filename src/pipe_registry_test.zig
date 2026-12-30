const std = @import("std");
const tests = @import("pipe_counters_test.zig");
const tx = @import("storage/transaction_commit.zig");
const pipe = @import("service/pipe_registry.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const local = [_]u8{6} ** 32;
const remote = [_]u8{8} ** 32;
const registry_key = "\x00rural/pipe-registry/1/".* ++ local ++ remote;
const first: pipe.Stamp = .{ .generation = 4, .digest = @splat(21) };
const next: pipe.Stamp = .{ .generation = 5, .digest = @splat(22) };

fn registry(store: *tx.Store) pipe.Registry {
    return .{ .store = store, .access = tests.access, .local = local, .remote = remote };
}

fn expectEntry(r: pipe.Registry, stamp: pipe.Stamp, revoked: bool, bytes: []const u8) !void {
    var out: [pipe.max_record_bytes]u8 = undefined;
    const entry = (try r.load(&out)) orelse return error.MissingFixtureEntry;
    try e.expectEqualDeep(stamp, entry.stamp);
    try e.expectEqual(revoked, entry.revoked);
    try e.expectEqualSlices(u8, bytes, entry.bytes);
    try e.expectEqual(out[0..].ptr, entry.bytes.ptr);
}

test "peer pipe registry holds an exact binding across reopen and refuses rollback or a fork" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "registry", config, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "registry", config);
        defer store.close();
        const r = registry(&store);
        try e.expectEqual(@as(?pipe.Entry, null), try r.load(&.{}));
        try e.expectError(error.MissingEnrollment, r.revoke(first));
        try r.install(first, "approved record");
        try expectEntry(r, first, false, "approved record");
    }

    var store = try tx.open(a, io, tmp.dir, "registry", config);
    defer store.close();
    const r = registry(&store);
    try expectEntry(r, first, false, "approved record");
    const cut = witness.cut;
    try r.install(first, "approved record");
    try e.expectError(error.GenerationFork, r.install(first, "different bytes"));
    var same_generation = first;
    same_generation.digest[0] += 1;
    try e.expectError(error.GenerationFork, r.install(same_generation, "approved record"));
    try e.expectError(error.GenerationFork, r.revoke(same_generation));
    try e.expectError(error.StampMismatch, r.revoke(next));
    var earlier = first;
    earlier.generation -= 1;
    try e.expectError(error.StaleGeneration, r.install(earlier, "earlier data"));
    try e.expectError(error.StaleGeneration, r.revoke(earlier));
    try e.expectEqualDeep(cut, witness.cut);

    const reversed: pipe.Registry = .{ .store = &store, .access = tests.access, .local = remote, .remote = local };
    try e.expectEqual(@as(?pipe.Entry, null), try reversed.load(&.{}));
    try e.expectError(error.MissingEnrollment, reversed.revoke(first));
    try r.install(next, "higher approval");
    try expectEntry(r, next, false, "higher approval");
}

test "peer pipe registry revocation retains the record and refusal floor until a higher approval" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "registry", config, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "registry", config);
        defer store.close();
        const r = registry(&store);
        try r.install(first, "approved record");
        try r.revoke(first);
        try expectEntry(r, first, true, "approved record");
    }
    var store = try tx.open(a, io, tmp.dir, "registry", config);
    defer store.close();
    const r = registry(&store);
    try expectEntry(r, first, true, "approved record");
    const cut = witness.cut;
    try r.revoke(first);
    try e.expectError(error.RevokedPipe, r.install(first, "approved record"));
    try e.expectError(error.GenerationFork, r.install(first, "replacement at the old generation"));
    try e.expectEqualDeep(cut, witness.cut);
    try r.install(next, "new approval");
    try expectEntry(r, next, false, "new approval");
    try e.expectError(error.StaleGeneration, r.revoke(first));
}

test "peer pipe registry ambiguous install and revoke are resolved only at the protected cut" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "registry", config, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "registry", config);
        defer store.close();
        const r = registry(&store);
        witness.lose_result = true;
        try e.expectError(error.OutcomeUnknown, r.install(first, "approved record"));
        try e.expectError(error.OutcomeUnknown, r.load(&.{}));
    }
    witness.lose_result = false;
    {
        var store = try tx.open(a, io, tmp.dir, "registry", config);
        defer store.close();
        const r = registry(&store);
        try expectEntry(r, first, false, "approved record");
        const recovered_cut = witness.cut;
        try r.install(first, "approved record");
        try e.expectEqualDeep(recovered_cut, witness.cut);

        // Acknowledge the first command so the uncertain decision hits revoke.
        const window = try store.clientWindow(tests.access);
        _ = try store.retire(tests.access, .{
            .scope = tests.access.scope,
            .client = tests.access.client,
            .through = window.last,
            .expected_floor = window.floor,
        });
        witness.lose_result = true;
        try e.expectError(error.OutcomeUnknown, r.revoke(first));
        try e.expectError(error.OutcomeUnknown, r.install(next, "new approval"));
    }
    witness.lose_result = false;
    var store = try tx.open(a, io, tmp.dir, "registry", config);
    defer store.close();
    const r = registry(&store);
    try expectEntry(r, first, true, "approved record");
    const cut = witness.cut;
    try r.revoke(first);
    try e.expectError(error.RevokedPipe, r.install(first, "approved record"));
    try e.expectEqualDeep(cut, witness.cut);
}

test "peer pipe registry bounds owned record bytes and honors the writer fence on reads" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "registry", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "registry", config);
    defer store.close();
    const r = registry(&store);
    const long = [_]u8{0x7d} ** (pipe.max_record_bytes + 1);
    try e.expectError(error.InvalidRecord, r.install(first, &long));
    try e.expectError(error.InvalidRecord, r.install(first, ""));
    try e.expectError(error.InvalidStamp, r.install(.{ .generation = 0, .digest = first.digest }, "record"));
    try e.expectError(error.InvalidStamp, r.install(.{ .generation = 4, .digest = @splat(0) }, "record"));
    try r.install(first, long[0..pipe.max_record_bytes]);
    var out = [_]u8{0xa5} ** 10;
    try e.expectError(error.OutputTooSmall, r.load(&out));
    try e.expect(std.mem.allEqual(u8, &out, 0xa5));
    try expectEntry(r, first, false, long[0..pipe.max_record_bytes]);
    witness.owner = null;
    try e.expectError(error.WriterFenced, r.load(&out));
    try e.expectError(error.OutcomeUnknown, r.revoke(first));
}

test "peer pipe registry needs protected maintenance and blocks untyped writes and facts" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "plain", tests.plain, &.{});
    var store = try tx.open(a, io, tmp.dir, "plain", tests.plain);
    defer store.close();
    const r = registry(&store);
    try e.expectError(error.WriterRequired, r.load(&.{}));
    try e.expectError(error.WriterRequired, r.install(first, "approved record"));
    try e.expectError(error.WriterRequired, r.revoke(first));

    const access = tests.access;
    const hash = try store.stage(access, "arbitrary forged row");
    var commit: tx.types.Commit = .{
        .scope = access.scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = 1,
        .expected = &.{.{ .key = &registry_key, .generation = 0 }},
        .writes = &.{.{ .key = &registry_key, .address = hash }},
        .reply = hash,
    };
    try e.expectError(error.AccessDenied, store.commit(access, commit));
    commit.expected = &.{};
    commit.writes = &.{};
    commit.facts = &.{.{ .stream = &registry_key, .sequence = 1, .kind = 1, .schema = 1, .payload = hash }};
    try e.expectError(error.AccessDenied, store.commit(access, commit));
}
