const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const up = @import("storage/large_upload.zig");
const media = @import("storage/large_object.zig");
const slots = @import("storage/transaction_slots.zig");
const e = std.testing;
const io = e.io;
const a = e.allocator;
const scope: tx.types.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .client = @splat(5), .authority = config.authority, .epoch = config.epoch, .read = true, .write = true, .maintain = true };
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(6), .unit_id = @splat(7) }, .id = @splat(8), .maximum = 4 << 20 };
const source: up.Source = .{ .identity = @splat(12), .revision = 4 };
const policy: tx.types.Digest = @splat(15);
const ample: tx.WorkBudget = .{ .visits = 10_000, .bytes = 16 << 20 };
const leaf = "budgeted";

const Fixture = struct {
    bytes: [tx.checkpoint_image.size]u8,
    committed: tx.types.Hash,
    pin: tx.types.Id,
};

fn build(parent: std.Io.Dir) !Fixture {
    try tx.create(a, io, parent, leaf, config, &.{seed});
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    const committed = try store.stage(access, "an older, independently addressed reply");
    (try store.commit(access, .{ .scope = scope, .client = access.client, .epoch = config.epoch, .serial = 1, .reply = committed })).deinit(a);
    const cp = try store.checkpoint(access, .{ .scope = scope, .generation = 1 });
    const checkpoint = try store.checkpointImage(access, cp, policy);
    const payload = "a" ** media.min_part_size;
    const uploader = mediaUpload(&store);
    (try uploader.begin(source, 2, 1)).deinit(a);
    const part = try uploader.writePart(source, 3, 0, arena.blake3Multihash(payload), payload);
    part.receipt.?.deinit(a);
    try e.expectEqual(1, store.part_debt);
    return .{ .bytes = checkpoint, .committed = committed, .pin = uploader.spec.id };
}

fn mediaUpload(store: *tx.Store) up.Upload {
    const payload = "a" ** media.min_part_size;
    const full_payload = payload ++ "b";
    var digest: tx.types.Digest = undefined;
    std.crypto.hash.Blake3.hash(full_payload, &digest, .{});
    return .{
        .store = store,
        .access = access,
        .spec = .{
            .id = @splat(10),
            .result_pin = @splat(9),
            .source = source,
            .length = full_payload.len,
            .part_size = media.min_part_size,
            .raw_blake3 = digest,
            .class = .media,
            .resource = seed.resource,
            .parent = seed.id,
        },
    };
}

fn plus(lhs: tx.WorkBudget, rhs: tx.WorkBudget) tx.WorkBudget {
    return .{ .visits = lhs.visits + rhs.visits, .bytes = lhs.bytes + rhs.bytes };
}

test "transaction reopen budget refuses partial full and audited tail replay and both debt scans" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try build(tmp.dir);
    var audit_report: tx.Report = .{};
    const review: tx.AuditRequest = .{
        .audit = .{ .bytes = &fixture.bytes, .policy = policy, .max_tail = 2 },
        .report = &audit_report,
    };

    var ordinary: tx.WorkUsage = undefined;
    {
        var opened = try tx.openBudgeted(a, io, tmp.dir, leaf, config, ample, &ordinary, null);
        defer opened.close();
        try e.expect(opened.directory.data.options.transaction.?.meter == null);
        try e.expectEqual(1, opened.part_debt);
        try e.expectEqual(4, opened.head.generation);
    }
    var audited: tx.WorkUsage = undefined;
    {
        var opened = try tx.openBudgeted(a, io, tmp.dir, leaf, config, ample, &audited, review);
        defer opened.close();
        try e.expectEqual(.matched, audit_report.verdict);
        try e.expectEqual(2, audit_report.tail_replayed);
        try e.expectEqualDeep(ordinary.full_replay, audited.full_replay);
        try e.expectEqualDeep(ordinary.pending_parts, audited.pending_parts);
        try e.expectEqualDeep(ordinary.reader_pins, audited.reader_pins);
        try e.expectEqualDeep(tx.WorkBudget{ .visits = 0, .bytes = 0 }, ordinary.checkpoint_replay);
        try e.expect(audited.exhausted_in == null);
        inline for (.{ audited.full_replay, audited.checkpoint_replay, audited.pending_parts, audited.reader_pins }) |phase| {
            try e.expect(phase.visits > 0 and phase.bytes > 0);
        }
    }
    var stopped: tx.WorkUsage = undefined;
    try e.expectError(error.ReopenBudgetExceeded, tx.openBudgeted(a, io, tmp.dir, leaf, config, .{
        .visits = ordinary.full_replay.visits - 1,
        .bytes = ample.bytes,
    }, &stopped, null));
    try e.expectEqual(.full_replay, stopped.exhausted_in.?);
    var expired = review;
    expired.audit.max_tail = 1;
    {
        var fallback = try tx.openBudgeted(a, io, tmp.dir, leaf, config, ample, &stopped, expired);
        defer fallback.close();
        try e.expectEqual(.too_old, audit_report.verdict);
        try e.expectEqualDeep(ordinary, stopped);
    }

    var prefix: tx.WorkBudget = .{ .visits = 0, .bytes = 0 };
    inline for (.{ .full_replay, .checkpoint_replay, .pending_parts, .reader_pins }) |phase| {
        prefix = plus(prefix, @field(audited, @tagName(phase)));
        var spent: tx.WorkUsage = undefined;
        var untouched: tx.Report = .{};
        const stop_review: tx.AuditRequest = .{ .audit = review.audit, .report = &untouched };
        const before_last_visit: tx.WorkBudget = .{ .visits = prefix.visits - 1, .bytes = ample.bytes };
        try e.expectError(error.ReopenBudgetExceeded, tx.openBudgeted(a, io, tmp.dir, leaf, config, before_last_visit, &spent, stop_review));
        try e.expectEqual(phase, spent.exhausted_in.?);
        try e.expectEqual(@field(audited, @tagName(phase)).visits - 1, @field(spent, @tagName(phase)).visits);
        try e.expectEqual(.full, untouched.verdict);
        const before_last_byte: tx.WorkBudget = .{ .visits = ample.visits, .bytes = prefix.bytes - 1 };
        try e.expectError(error.ReopenBudgetExceeded, tx.openBudgeted(a, io, tmp.dir, leaf, config, before_last_byte, &spent, stop_review));
        try e.expectEqual(phase, spent.exhausted_in.?);
        try e.expect(@field(spent, @tagName(phase)).bytes < @field(audited, @tagName(phase)).bytes);
        try e.expectEqual(.full, untouched.verdict);
    }
    var exact: tx.WorkUsage = undefined;
    {
        var opened = try tx.openBudgeted(a, io, tmp.dir, leaf, config, prefix, &exact, review);
        defer opened.close();
        try e.expectEqualDeep(audited, exact);
        try e.expect(opened.directory.data.options.transaction.?.meter == null);
        const pin = (try opened.pin(access, fixture.pin)).?;
        try e.expectEqual(tx.types.PinOp.acquire, pin.op);
        try e.expectEqual(1, opened.part_debt);
        const next = try opened.stage(access, "the admitted handle can keep using the arena");
        (try opened.commit(access, .{ .scope = scope, .client = access.client, .epoch = config.epoch, .serial = 4, .reply = next })).deinit(a);
    }
}

test "transaction reopen budget includes genesis grant debt even without any successors" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "empty", config, &.{});
    try tx.create(a, io, tmp.dir, "funded", config, &.{seed});
    var empty: tx.WorkUsage = undefined;
    {
        var reopened = try tx.openBudgeted(a, io, tmp.dir, "empty", config, ample, &empty, null);
        defer reopened.close();
        try e.expectEqual(0, reopened.finish_debt);
    }
    var funded: tx.WorkUsage = undefined;
    try e.expectError(error.ReopenBudgetExceeded, tx.openBudgeted(a, io, tmp.dir, "funded", config, empty.full_replay, &funded, null));
    try e.expectEqual(.full_replay, funded.exhausted_in.?);
    var reopened = try tx.openBudgeted(a, io, tmp.dir, "funded", config, ample, &funded, null);
    defer reopened.close();
    try e.expectEqual(1, reopened.finish_debt);
    try e.expect(funded.full_replay.visits > empty.full_replay.visits);
    try e.expect(funded.full_replay.bytes > empty.full_replay.bytes);
}

test "transaction reopen budget preserves corruption refusal and ordinary recovery" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try build(tmp.dir);
    var audit_report: tx.Report = .{};
    var usage: tx.WorkUsage = undefined;
    const review: tx.AuditRequest = .{
        .audit = .{ .bytes = &fixture.bytes, .policy = policy, .max_tail = 2 },
        .report = &audit_report,
    };
    {
        var opened = try tx.open(a, io, tmp.dir, leaf, config);
        defer opened.close();
        try e.expectEqual(4, opened.head.generation);
        const name = arena.hexName(fixture.committed);
        try opened.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
    }
    try e.expectError(error.Corrupt, tx.openBudgeted(a, io, tmp.dir, leaf, config, ample, &usage, review));
    try e.expectEqual(.full, audit_report.verdict);
    try e.expect(usage.full_replay.visits > 0);
    try e.expect(usage.exhausted_in == null);
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));
}

const External = struct {
    calls: usize = 0,

    fn current(context: *anyopaque, _: tx.writer.Identity) !slots.Slot {
        const self: *@This() = @ptrCast(@alignCast(context));
        self.calls += 1;
        return error.NoAuthority;
    }

    fn acquire(_: *anyopaque, _: tx.writer.Identity, _: slots.Slot, _: tx.types.Id) !void {
        return error.NoAuthority;
    }

    fn check(_: *anyopaque, _: tx.writer.Identity, _: slots.Slot, _: tx.types.Id) !bool {
        return false;
    }

    fn decide(_: *anyopaque, _: tx.writer.Identity, _: slots.Slot, _: tx.types.Id, _: slots.Slot) !void {
        return error.NoAuthority;
    }

    fn release(_: *anyopaque, _: tx.writer.Identity, _: tx.types.Id) void {}

    fn history(context: ?*anyopaque, _: tx.ImportClaim) ?tx.ImportSource {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        return null;
    }

    fn admit(context: *anyopaque, _: tx.space.Proposal) bool {
        const self: *@This() = @ptrCast(@alignCast(context));
        self.calls += 1;
        return true;
    }
};

test "transaction reopen budget rejects unmetered alternate modes before calling their providers" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    _ = try build(tmp.dir);
    var provider: External = .{};
    var usage: tx.WorkUsage = undefined;
    var configured = config;
    configured.collection_enabled = true;
    try e.expectError(error.UnsupportedReopenBudget, tx.openBudgeted(a, io, tmp.dir, leaf, configured, ample, &usage, null));
    configured = config;
    configured.import_history = .{ .context = &provider, .lookup = External.history };
    try e.expectError(error.UnsupportedReopenBudget, tx.openBudgeted(a, io, tmp.dir, leaf, configured, ample, &usage, null));
    configured = config;
    configured.space = .{ .context = &provider, .admit = External.admit };
    try e.expectError(error.UnsupportedReopenBudget, tx.openBudgeted(a, io, tmp.dir, leaf, configured, ample, &usage, null));
    configured = config;
    configured.writer = .{
        .read_only = true,
        .context = &provider,
        .current = External.current,
        .acquire = External.acquire,
        .check = External.check,
        .decide = External.decide,
        .release = External.release,
    };
    try e.expectError(error.UnsupportedReopenBudget, tx.openBudgeted(a, io, tmp.dir, leaf, configured, ample, &usage, null));
    try e.expectEqual(0, provider.calls);
    try e.expectEqualDeep(tx.WorkUsage{}, usage);
}

test "transaction certified renews with a missing primary object and resumes a sparse media upload" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try build(tmp.dir);
    const limits = tx.RetentionLimits{ .objects = 2048, .bytes = 8 << 20 };
    try e.expectError(error.CheckpointRequired, tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits));
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = 4 });
    }
    const original = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits);
    var released = false;
    defer if (!released) original.release();
    const old_name = original.archiveName();
    var usage: tx.WorkUsage = undefined;
    const request = tx.Certified{ .keeper = original, .policy = policy, .max_tail = 3, .limits = ample };
    const root = blk: {
        var store = try tx.openCertified(a, io, tmp.dir, leaf, config, request, &usage);
        defer store.close();
        try e.expectEqual(0, usage.full_replay.visits);
        try e.expect(usage.pending_parts.visits > 0 and usage.reader_pins.visits > 0);
        try e.expectEqual(1, store.part_debt);
        const name = arena.hexName(fixture.committed);
        try store.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
        const upload = mediaUpload(&store);
        const part = try upload.writePart(source, 4, 1, arena.blake3Multihash("b"), "b");
        defer part.receipt.?.deinit(a);
        try e.expectEqual(0, store.part_debt);
        const done = try upload.finish(source, 5);
        defer done.receipt.deinit(a);
        try e.expectEqual(1, store.pin_debt);
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = 7 });
        try e.expectError(error.CheckpointTailExceeded, store.stage(access, "past horizon"));
        break :blk done.root;
    };
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));
    try e.expectError(error.CheckpointPolicyMismatch, tx.renewCheckpoint(a, io, tmp.dir, leaf, config, @splat(1), limits, original));
    const replacement = try tx.renewCheckpoint(a, io, tmp.dir, leaf, config, policy, limits, original);
    const independent = replacement.checkpoint();
    replacement.release();
    original.release();
    released = true;
    {
        const dir = try tmp.dir.openDir(io, leaf, .{});
        defer dir.close(io);
        try dir.deleteFile(io, &old_name);
    }
    const cold = try tx.restoreCheckpoint(a, io, tmp.dir, leaf, config, policy, independent, limits);
    defer cold.release();
    var store = try tx.openCertified(a, io, tmp.dir, leaf, config, .{ .keeper = cold, .policy = policy, .max_tail = 1, .limits = ample }, &usage);
    defer store.close();
    try e.expectEqual(0, usage.full_replay.visits);
    try e.expectEqual(8, store.head.generation);
    try e.expectEqual(1, store.pin_debt);
    try e.expectEqual(0, store.part_debt);
    const upload = mediaUpload(&store);
    const verified = try store.verifyPinnedObject(access, upload.spec.result_pin);
    try e.expectEqualDeep(root, verified.root);
    try e.expectEqualDeep(upload.spec.raw_blake3, verified.raw_blake3);
    const again = try upload.finish(source, 5);
    defer again.receipt.deinit(a);
    try e.expect(again.receipt.replayed);
    try e.expectEqualDeep(root, again.root);
}

test "transaction certified hard horizon reserves the final position for a checkpoint" {
    const k = @import("storage/transaction_keeper.zig");
    try k.permitNext(4094, 4096, false);
    try e.expectError(error.CheckpointTailExceeded, k.permitNext(4095, 4096, false));
    try k.permitNext(4095, 4096, true);
    try e.expectError(error.CheckpointTailExceeded, k.permitNext(4096, 4096, true));
    try e.expectError(error.CheckpointTailExceeded, k.permitNext(0, 4097, true));
}

// BEGIN VECTORS
const observations =
    \\1 0 2
    \\0 0 2
    \\0 0 2
    \\0 0 2
    \\1 1 3
    \\0 0 3
    \\1 1 4
    \\1 0 4
    \\1 0 4
;
// END VECTORS

test "transaction certified Bend2 admission and publication trace against the selected slots" {
    const Attempt = struct { window: u64 = 2, fault: enum { none, policy, visits, bytes } = .none, append: bool = true };
    const plan = [_]Attempt{
        .{ .window = 0 },     .{ .fault = .policy }, .{ .fault = .visits }, .{ .fault = .bytes },
        .{},                  .{ .window = 0 },      .{},                   .{},
        .{ .append = false },
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    const reply = arena.blake3Multihash("stable reply");
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        (try store.commitWithReply(access, .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = 1, .reply = reply }, "stable reply")).deinit(a);
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = 1 });
    }
    const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, .{ .objects = 512, .bytes = 4 << 20 });
    defer keeper.release();
    var actual: std.Io.Writer.Allocating = .init(a);
    defer actual.deinit();
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    for (plan, 0..) |attempt, i| {
        var req: tx.Certified = .{ .keeper = keeper, .policy = policy, .max_tail = attempt.window, .limits = ample };
        switch (attempt.fault) {
            .none => {},
            .policy => req.policy[0] ^= 1,
            .visits => req.limits.visits = 0,
            .bytes => req.limits.bytes = 0,
        }
        var usage: tx.WorkUsage = undefined;
        var admitted = false;
        var changed = false;
        if (tx.openCertified(a, io, tmp.dir, leaf, config, req, &usage)) |opened| {
            var store = opened;
            defer store.close();
            admitted = true;
            if (attempt.append) {
                const serial = store.head.generation;
                const q: tx.types.Commit = .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = serial, .reply = reply };
                if (store.commit(access, q)) |result| {
                    defer result.deinit(a);
                    try e.expect(!result.replayed);
                    changed = true;
                } else |err| try e.expectEqual(error.CheckpointTailExceeded, err);
            }
        } else |err| switch (attempt.fault) {
            .none => try e.expectEqual(error.CheckpointTailExceeded, err),
            .visits, .bytes => try e.expectEqual(error.ReopenBudgetExceeded, err),
            .policy => try e.expectEqual(error.CheckpointPolicyMismatch, err),
        }
        try e.expectEqual(0, usage.full_replay.visits);
        const selected = try slots.load(io, dir, scope, config.epoch);
        if (i > 0) try actual.writer.writeByte('\n');
        try actual.writer.print("{d} {d} {d}", .{ @intFromBool(admitted), @intFromBool(changed), selected.generation });
    }
    try e.expectEqualStrings(observations, actual.written());
}
