//! Owner-facing invariants for the current local delivery, group, and receipt
//! epoch decisions. It is not a quorum test.
const std = @import("std");
const selective = @import("rural").selective_replication;
const Database = @import("rural").database.Database;
const group = @import("rural").database.commit_group;
const state = @import("rural").state_engine;
const epochs = @import("rural").receipt_epochs;

fn peer() selective.Peer {
    return .{ .namespace = 11, .authority_revision = 1, .allowed_sources = 0b111, .mode = .attached };
}

fn observation() selective.Observation {
    return .{ .namespace = 11, .authority_revision = 1, .authentication = .accepted };
}

fn message(source: u8, sequence: u16, context: [3]u16, content: u64) selective.Message {
    return .{ .namespace = 11, .authority_revision = 1, .source = source, .sequence = sequence, .context = context, .content_id = content };
}

test "selective delivery keeps one causal copy and refuses equivocation" {
    var owner = peer();
    const current = observation();
    const first = message(0, 1, .{ 0, 0, 0 }, 101);
    try std.testing.expectEqual(selective.Outcome.deferred, try selective.deliver(&owner, message(1, 1, .{ 1, 0, 0 }, 201), current));
    try std.testing.expectEqual([3]u16{ 0, 0, 0 }, owner.clock);
    try std.testing.expectEqual(selective.Outcome.accepted, try selective.deliver(&owner, first, current));
    try std.testing.expectEqual(selective.Outcome.duplicate, try selective.deliver(&owner, first, current));
    try std.testing.expectError(error.Equivocation, selective.deliver(&owner, message(0, 1, .{ 0, 0, 0 }, 102), current));
    try std.testing.expectEqual([3]u16{ 1, 0, 0 }, owner.clock);
    try std.testing.expect(std.meta.eql(owner.seen[0][0].?, first));
}

test "partition unknown-auth and detach do not acknowledge a new copy" {
    var owner = peer();
    const current = observation();
    const first = message(0, 1, .{ 0, 0, 0 }, 101);
    try std.testing.expectEqual(selective.Outcome.accepted, try selective.deliver(&owner, first, current));
    try selective.partition(&owner, current);
    try std.testing.expectEqual(selective.Outcome.deferred, try selective.deliver(&owner, message(1, 1, .{ 1, 0, 0 }, 201), current));
    try std.testing.expectEqual([3]u16{ 1, 0, 0 }, owner.clock);
    try selective.rejoin(&owner, current);
    var fenced = peer();
    var unknown = observation();
    unknown.authentication = .unknown;
    try std.testing.expectError(error.UnknownAuthentication, selective.deliver(&fenced, first, unknown));
    try std.testing.expectEqual(selective.Mode.fenced_unknown, fenced.mode);
    try std.testing.expectEqual([3]u16{ 0, 0, 0 }, fenced.clock);
    try std.testing.expectError(error.FencedUnknown, selective.deliver(&fenced, first, current));
    selective.detach(&fenced);
    try std.testing.expectError(error.Detached, selective.rejoin(&fenced, current));
    try std.testing.expectEqual([3]u16{ 0, 0, 0 }, fenced.clock);
}

test "narrowing keeps the retained copy and refuses a wider mask" {
    var owner = peer();
    const first = message(0, 1, .{ 0, 0, 0 }, 101);
    _ = try selective.deliver(&owner, first, observation());
    try selective.narrow(&owner, 2, 0b110);
    try std.testing.expectEqual(@as(u64, 2), owner.authority_revision);
    try std.testing.expect(owner.seen[0][0] != null);
    try std.testing.expectError(error.AuthorityGrowth, selective.narrow(&owner, 3, 0b111));
    try std.testing.expectEqual(@as(u3, 0b110), owner.allowed_sources);
}

test "group cow budget is monotone and markUncertain is single-shot" {
    try group.admitCowWork(0, 0, 0);
    try group.admitCowWork(0, 0, group.max_cow_estimate_bytes);
    try std.testing.expectError(error.GroupCowBudget, group.admitCowWork(0, 0, group.max_cow_estimate_bytes + 1));
    const worst_nodes: usize = 4 * 2 * @bitSizeOf(usize);
    const per_change = worst_nodes * 128;
    const max_changes = group.max_cow_estimate_bytes / per_change;
    try group.admitCowWork(max_changes, 0, 0);
    try std.testing.expectError(error.GroupCowBudget, group.admitCowWork(max_changes, 0, 1));
    try std.testing.expectError(error.GroupCowBudget, group.admitCowWork(max_changes + 1, 0, 0));

    const empty: []const state.Mutation = &.{};
    const two = [_]state.Mutation{ .{ .delete = "a" }, .{ .delete = "b" } };
    try std.testing.expectEqual(@as(usize, 0), group.mutationCount(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = empty } }));
    try std.testing.expectEqual(@as(usize, 2), group.mutationCount(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &two } }));
    try std.testing.expectEqual(@as(usize, 0), group.mutationCount(.{ .fork = .{ .source_branch_id = 1, .target_branch_id = 4, .expected_source_head = 0 } }));
    try std.testing.expectEqual(@as(usize, 0), group.mutationCount(.{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } }));
    try std.testing.expect(group.admissionFailure(error.OutOfMemory));
    try std.testing.expect(group.admissionFailure(error.SequenceExhausted));
    try std.testing.expect(!group.admissionFailure(error.HeadConflict));
    try std.testing.expect(!group.admissionFailure(error.AppendOutcomeUnknown));
    try std.testing.expectEqual(@as(state.BranchId, 7), group.receiptScope(.{ .batch = .{ .branch_id = 7, .expected_head = 0, .mutations = empty } }));
    try std.testing.expectEqual(@as(state.BranchId, 4), group.receiptScope(.{ .fork = .{ .source_branch_id = 1, .target_branch_id = 4, .expected_source_head = 0 } }));
    try std.testing.expectEqual(@as(state.BranchId, 0), group.receiptScope(.{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 3 } }));

    const committed = state.Receipt{ .receipt_epoch = 1, .sequence = 11, .branch_id = 1, .head = 11, .kind = .batch, .request_id = .{9} ** 16, .request_hash = .{4} ** 32 };
    const newer = state.Receipt{ .receipt_epoch = 1, .sequence = 12, .branch_id = 1, .head = 12, .kind = .batch, .request_id = .{9} ** 16, .request_hash = .{4} ** 32 };
    const older = state.Receipt{ .receipt_epoch = 1, .sequence = 10, .branch_id = 1, .head = 10, .kind = .batch, .request_id = .{9} ** 16, .request_hash = .{4} ** 32 };
    var outcomes = [_]group.Outcome{
        .{ .committed = committed },
        .{ .replayed = newer },
        .{ .replayed = older },
        .{ .rejected = error.HeadConflict },
    };
    var result = group.Result{ .allocator = std.testing.allocator, .outcomes = &outcomes, .stats = .{ .members = outcomes.len, .replayed = 2, .rejected = 1 } };
    group.markUncertain(&result, 10, error.AppendOutcomeUnknown);
    try std.testing.expectEqual(@as(usize, 2), result.stats.unknown);
    try std.testing.expectEqual(@as(usize, 1), result.stats.replayed);
    group.markUncertain(&result, 10, error.AppendOutcomeUnknown);
    try std.testing.expectEqual(@as(usize, 4), result.stats.unknown);
    try std.testing.expectEqual(@as(usize, 1), result.stats.replayed);
    switch (outcomes[2]) {
        .replayed => |receipt| try std.testing.expectEqual(@as(u64, 10), receipt.sequence),
        else => return error.OldReplayLost,
    }
}

test "receipt epoch window refuses expired future conflicting and sealed identities" {
    const base: epochs.State = .{};
    try std.testing.expectError(error.InvalidState, epochs.validate(.{ .active = 4, .floor = 1, .max_sealed = 2 }));
    try std.testing.expectError(error.ReceiptExpired, epochs.admit(base, 0, .absent, true));
    try std.testing.expectError(error.FutureEpoch, epochs.admit(base, 2, .absent, true));
    try std.testing.expectError(error.RequestConflict, epochs.admit(base, 1, .conflict, true));
    try std.testing.expectEqual(epochs.Admission.replay, try epochs.admit(base, 1, .matching, false));
    try std.testing.expectError(error.ReceiptCapacity, epochs.admit(base, 1, .absent, false));
    try std.testing.expectEqual(epochs.Admission.new_identity, try epochs.admit(base, 1, .absent, true));
    const next = try epochs.prepareRotate(base, 1, 1, false);
    try std.testing.expectEqual(@as(u64, 2), next.active);
    try std.testing.expectError(error.SealedEpoch, epochs.admit(next, 1, .absent, true));
    try std.testing.expectError(error.WrongEpoch, epochs.prepareRotate(base, 9, 1, false));
    try std.testing.expectError(error.PinsBusy, epochs.prepareRotate(base, 1, 1, true));
}

test "rotate and profile completion keep their receipt scope and one receipt charge" {
    const rotate: state.Command = .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } };
    const store_id = [_]u8{0x11} ** 16;
    const profile: state.Command = .{ .complete_profile = store_id };
    try std.testing.expectEqual(@as(usize, 0), group.mutationCount(rotate));
    try std.testing.expectEqual(@as(usize, 1), group.mutationCount(profile));
    try std.testing.expectEqual(@as(state.BranchId, 0), group.receiptScope(rotate));
    try std.testing.expectEqual(@as(state.BranchId, 2), group.receiptScope(profile));

    const worst_nodes: usize = 4 * 2 * @bitSizeOf(usize);
    const per_change = worst_nodes * 128;
    const max_changes = group.max_cow_estimate_bytes / per_change;
    try group.admitCowWork(0, 1, 0);
    try group.admitCowWork(0, max_changes, 0);
    try std.testing.expectError(error.GroupCowBudget, group.admitCowWork(0, max_changes + 1, 0));
    try std.testing.expectError(error.GroupCowBudget, group.admitCowWork(max_changes, 1, 0));
    try std.testing.expectError(error.GroupCowBudget, group.admitCowWork(std.math.maxInt(usize), 1, 0));
    try std.testing.expectError(error.GroupCowBudget, group.admitCowWork(0, std.math.maxInt(usize), 1));
}

const GroupMember = struct {
    count: usize,
    profile: bool,
    id: u8,
    keys: [128][3]u8 = undefined,
    mutations: [128]state.Mutation = undefined,
};

fn admitMember(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    _ = allocator;
    _ = payload;
    const spec: *GroupMember = @ptrCast(@alignCast(context.?));
    const command: state.Command = if (spec.profile) .{ .complete_profile = .{0x11} ** 16 } else batch: {
        for (0..spec.count) |index| {
            spec.keys[index] = .{ 'k', spec.id, @as(u8, @intCast(index)) };
            spec.mutations[index] = .{ .create = .{ .key = &spec.keys[index], .value = "v" } };
        }
        break :batch .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = spec.mutations[0..spec.count] } };
    };
    return .{ .request = .{
        .receipt_epoch = 1,
        .context = engine.currentContext(),
        .request_id = .{spec.id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    } };
}

fn memberOf(spec: *GroupMember) group.Member {
    return .{ .payload = "", .context = spec, .prepare = admitMember };
}

test "128 batch mutations plus profile completion exceed the group mutation limit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: @import("rural").database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "profile-cap", options);
    defer db.close();

    var full: GroupMember = .{ .count = group.max_total_mutations, .profile = false, .id = 1 };
    var profile: GroupMember = .{ .count = 0, .profile = true, .id = 2 };
    try std.testing.expectError(error.GroupMutationLimit, db.transactGroup(db.store_id, &.{ memberOf(&full), memberOf(&profile) }));

    var alone: GroupMember = .{ .count = group.max_total_mutations, .profile = false, .id = 3 };
    var admitted = try db.transactGroup(db.store_id, &.{memberOf(&alone)});
    defer admitted.deinit();
    try std.testing.expectEqual(@as(usize, 1), admitted.stats.frames);

    var under: GroupMember = .{ .count = group.max_total_mutations - 1, .profile = false, .id = 4 };
    var follow: GroupMember = .{ .count = 0, .profile = true, .id = 5 };
    var boundary = try db.transactGroup(db.store_id, &.{ memberOf(&under), memberOf(&follow) });
    defer boundary.deinit();
    try std.testing.expectEqual(@as(usize, 1), boundary.stats.frames);
    switch (boundary.outcomes[1]) {
        .rejected => |err| try std.testing.expect(err == error.UnknownBranch),
        else => return error.ProfileCountedPastAdmission,
    }
}
