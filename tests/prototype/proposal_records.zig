const std = @import("std");
const rural = @import("rural");
const codec = rural.intent_proposals;
const state = rural.state_engine;
const a = std.testing.allocator;
const sample: codec.Proposal = .{ .id = @splat(1), .owner = "fixture-a", .mandate_id = @splat(2), .mandate_revision = 3, .compass_id = @splat(4), .compass_revision = 5, .session_id = @splat(6), .title = "Čuvaj vrt", .rationale = "Qualitative; outcome unknown" };
fn task(p: codec.Proposal) codec.Task {
    return .{ .id = p.id, .proposal_id = p.id, .owner = p.owner, .title = p.title, .rationale = p.rationale };
}
test "proposal and task roundtrip preserve exact fields and Unicode" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const bytes = try codec.encodeProposal(aa, sample);
    const p = try codec.decodeProposal(aa, bytes);
    try std.testing.expectEqualDeep(sample, p);
    try std.testing.expectEqualStrings(bytes, try codec.encodeProposal(aa, p));
    try std.testing.expectEqualDeep(task(p), try codec.decodeTask(aa, try codec.encodeTask(aa, task(p))));
}
test "strict format fields identity numeric and text bounds" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const bytes = try codec.encodeProposal(aa, sample);
    for ([_][2][]const u8{ .{ "\"format\":\"1\"", "\"format\":\"2\"" }, .{ "local_task_create", "test_credit_transfer" }, .{ "\"revision\":\"1\"", "\"revision\":\"01\"" }, .{ "fixture-a", "owner" }, .{ "\"status\":\"pending\"", "\"status\":\"future\"" }, .{ "\"format\":\"1\"", "\"format\":\"1\",\"extra\":true" }, .{ "\"format\":\"1\"", "\"format\":\"1\",\"format\":\"1\"" } }) |pair| {
        const bad = try std.mem.replaceOwned(u8, aa, bytes, pair[0], pair[1]);
        if (codec.decodeProposal(aa, bad)) |_| return error.MalformedAccepted else |_| {}
    }
    var p = sample;
    p.title = "";
    try std.testing.expectError(error.InvalidProposalRecord, codec.encodeProposal(aa, p));
    p = sample;
    p.rationale = try aa.alloc(u8, 4097);
    try std.testing.expectError(error.InvalidProposalRecord, codec.encodeProposal(aa, p));
    var t = task(sample);
    t.proposal_id = @splat(9);
    try std.testing.expectError(error.InvalidProposalRecord, codec.encodeTask(aa, t));
    const huge = try aa.alloc(u8, codec.max_bytes + 1);
    try std.testing.expectError(error.InvalidProposalRecord, codec.decodeProposal(aa, huge));
}
fn write(e: *state.Engine, mutations: []const state.Mutation) !void {
    var s = try e.snapshot(1);
    defer s.deinit();
    const cmd: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = s.head, .mutations = mutations } };
    var request: [16]u8 = @splat(0);
    std.mem.writeInt(u64, request[0..8], s.head + 1, .little);
    var prepared = try e.prepare(.{
        .receipt_epoch = e.receipt_epochs.active,
        .context = e.currentContext(),
        .request_id = request,
        .request_hash = state.Engine.hashCommand(cmd),
        .command = cmd,
    });
    defer prepared.deinit();
    _ = try e.commit(&prepared);
}
fn validate(aa: std.mem.Allocator, e: *const state.Engine) !void {
    var s = try e.snapshot(1);
    defer s.deinit();
    try codec.validateCatalog(aa, &s);
}
fn catalog(aa: std.mem.Allocator, p: ?codec.Proposal, t: ?codec.Task) !void {
    var e = try state.Engine.init(aa, .{});
    defer e.deinit();
    if (p) |v| try write(&e, &.{.{ .put = .{ .key = try codec.proposalKey(aa, v.id), .value = try codec.encodeProposal(aa, v) } }});
    if (t) |v| try write(&e, &.{.{ .put = .{ .key = try codec.taskKey(aa, v.id), .value = try codec.encodeTask(aa, v) } }});
    try validate(aa, &e);
}
test "catalog requires exactly matching task iff applied no orphan" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    try catalog(aa, sample, null);
    try std.testing.expectError(error.InvalidProposalRecord, catalog(aa, sample, task(sample)));
    var applied = sample;
    applied.status = .applied;
    try catalog(aa, applied, task(applied));
    try std.testing.expectError(error.InvalidProposalRecord, catalog(aa, applied, null));
    try std.testing.expectError(error.InvalidProposalRecord, catalog(aa, null, task(sample)));
    var mismatch = task(sample);
    mismatch.title = "different";
    try std.testing.expectError(error.InvalidProposalRecord, catalog(aa, applied, mismatch));
}
fn allocations(allocator: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    _ = try codec.decodeProposal(aa, try codec.encodeProposal(aa, sample));
    _ = try codec.decodeTask(aa, try codec.encodeTask(aa, task(sample)));
}
test "codec allocator failures propagate and caller arena releases all temporaries" {
    try std.testing.checkAllAllocationFailures(a, allocations, .{});
}

test "catalog refuses mismatched keys and sixty fifth proposal" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(aa, .{});
    defer e.deinit();
    try write(&e, &.{.{ .put = .{ .key = try codec.proposalKey(aa, @splat(9)), .value = try codec.encodeProposal(aa, sample) } }});
    try std.testing.expectError(error.InvalidProposalRecord, validate(aa, &e));
    var many = try state.Engine.init(aa, .{});
    defer many.deinit();
    for (0..65) |index| {
        if (index == 64) try validate(aa, &many);
        var p = sample;
        p.id[0] = @intCast(index);
        try write(&many, &.{.{ .put = .{ .key = try codec.proposalKey(aa, p.id), .value = try codec.encodeProposal(aa, p) } }});
    }
    try std.testing.expectError(error.ProposalLimit, validate(aa, &many));
}

test "catalog refuses matching task bytes stored under a different task key" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(aa, .{});
    defer e.deinit();
    var applied = sample;
    applied.status = .applied;
    try write(&e, &.{
        .{ .put = .{ .key = try codec.proposalKey(aa, applied.id), .value = try codec.encodeProposal(aa, applied) } },
        .{ .put = .{ .key = try codec.taskKey(aa, @splat(9)), .value = try codec.encodeTask(aa, task(applied)) } },
    });
    try std.testing.expectError(error.InvalidProposalRecord, validate(aa, &e));
}

test "proposal scanner refuses excessive depth before typed allocation" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    try std.testing.expectError(error.InvalidProposalRecord, codec.decodeProposal(arena.allocator(), "[[[[[{}]]]]]"));
}
