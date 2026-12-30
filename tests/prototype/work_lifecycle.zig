const std = @import("std");
const rural = @import("rural");
const w = rural.work_lifecycle;
const t = w.types;
fn id(byte: u8) t.Id { return .{byte} ** 16; }
fn admitted(values: []const i64, job: u8, chunks: []const t.Id, entitlements: []const t.Id) !w.Admission {
    return .{ .job_id = id(job), .grant_id = id(2), .grant_revision = 1, .source_store = id(3), .source_revision = 1, .input_digest = try t.vectorDigest(values), .session = id(4), .now_ms = 100, .values = values, .chunk_ids = chunks, .entitlement_ids = entitlements, .quote_units = 100 };
}
fn fixture() !w.Workflow {
    var workflow: w.Workflow = .{};
    try workflow.admit(try admitted(&.{ 1, -2, 3 }, 1, &.{id(10)}, &.{id(20)}));
    return workflow;
}
fn lease(attempt: u8, deadline: u64) w.Lease { return .{ .job_id = id(1), .chunk_id = id(10), .attempt_id = id(attempt), .session = id(4), .now_ms = 110, .deadline_ms = deadline, .grant_expires_ms = 1000 }; }
fn transition(now: u64) w.Transition { return .{ .job_id = id(1), .chunk_id = id(10), .attempt_id = id(30), .generation = 1, .session = id(4), .now_ms = now }; }
fn claim(now: u64, value: i64) !w.Claim { return .{ .transition = transition(now), .provider_id = "fixture-b", .input_digest = try t.vectorDigest(&.{ 1, -2, 3 }), .value = value }; }
fn reference(values: []const i64) i128 { var result: i128 = 0; for (values) |value| result += value; return result; }

 test "work canonical vector digests use literal LE negative and boundary goldens" {
    const vectors = [_][]const i64{ &.{}, &.{0}, &.{ 1, -2, 3 }, &.{ std.math.minInt(i64), std.math.maxInt(i64) } };
    const goldens = [_][]const u8{ "af77eb2b2cfd26526122b19bc9701c012afcf0e4dbde4f6e19c3e060d91166b9", "53bac562d5594bbbd52e9b3f6b5a0ad52027ec0306304fc046bce0aa59d50e1f", "87967bd313f8abe60db140b23b0026455781ad57ebeaff26e9d1bec49baa9f76", "a57cb5e4419e6b31a538143a5ae856d690bfd1124c37a3bd4fdf55fcfd67a546" };
    for (vectors, goldens) |values, golden| {
        const digest = try t.vectorDigest(values);
        try std.testing.expectEqualStrings(golden, &std.fmt.bytesToHex(digest, .lower));
        try std.testing.expectEqual(reference(values), @as(i128, try t.checkedSum(values)));
    }
    try std.testing.expect(!t.validId(.{0} ** 16));
    try std.testing.expect(t.validId(id(1)));
    try std.testing.expectError(error.Overflow, t.checkedSum(&.{ std.math.maxInt(i64), 1 }));
    try std.testing.expectError(error.Overflow, t.checkedSum(&.{ std.math.minInt(i64), -1 }));
    const oversized = [_]i64{0} ** 65;
    try std.testing.expectError(error.InputLimit, t.checkedSum(&oversized));
    try std.testing.expectError(error.InputLimit, t.vectorDigest(&oversized));
}

test "work owned exact partition covers 1 16 17 64 and no input pointer survives" {
    for ([_]usize{ 1, 16, 17, 64 }) |count| {
        var values = [_]i64{0} ** 64;
        for (values[0..count], 0..) |*value, i| value.* = @intCast(i + 1);
        const chunks = [_]t.Id{ id(10), id(11), id(12), id(13) };
        const entitlements = [_]t.Id{ id(20), id(21), id(22), id(23) };
        const n = (count + 15) / 16;
        var workflow: w.Workflow = .{};
        try workflow.admit(try admitted(values[0..count], 1, chunks[0..n], entitlements[0..n]));
        const job = workflow.findJob(id(1)).?;
        var position: usize = 0; var total: i128 = 0;
        for (job.chunks[0..job.chunk_count]) |chunk| {
            try std.testing.expectEqual(position, chunk.offset);
            try std.testing.expect(chunk.count > 0 and chunk.count <= 16);
            const slice = job.values[chunk.offset..][0..chunk.count];
            total += reference(slice); position += chunk.count;
            try std.testing.expectEqual(w.ChunkStatus.queued, chunk.status);
            try std.testing.expectEqual(@as(usize, 0), chunk.attempt_count);
        }
        try std.testing.expectEqual(count, position);
        try std.testing.expectEqual(reference(values[0..count]), total);
        values[0] = 9999;
        try std.testing.expectEqual(@as(i64, 1), job.values[0]);
        try workflow.validate();
    }
}

test "work admission rejects empty malformed ids digest quotes and overflow without publication" {
    var workflow: w.Workflow = .{};
    var input = try admitted(&.{ 1, 2 }, 1, &.{id(10)}, &.{id(20)});
    input.input_digest[0] ^= 1;
    try std.testing.expectError(error.InvalidBinding, workflow.admit(input));
    input = try admitted(&.{ 1, 2 }, 1, &.{id(10)}, &.{id(20)}); input.quote_units = 0;
    try std.testing.expectError(error.InvalidInput, workflow.admit(input));
    input.quote_units = 1001;
    try std.testing.expectError(error.InvalidInput, workflow.admit(input));
    input = try admitted(&.{}, 1, &.{}, &.{});
    try std.testing.expectError(error.InvalidInput, workflow.admit(input));
    input = try admitted(&.{ std.math.maxInt(i64), 1 }, 1, &.{id(10)}, &.{id(20)});
    try std.testing.expectError(error.Overflow, workflow.admit(input));
    input = try admitted(&.{1}, 0, &.{id(10)}, &.{id(20)});
    try std.testing.expectError(error.InvalidId, workflow.admit(input));
    // Whole fold is valid; second contiguous chunk overflows independently.
    var values = [_]i64{0} ** 18; values[0] = -2; values[16] = std.math.maxInt(i64); values[17] = 1;
    input = try admitted(&values, 1, &.{ id(10), id(11) }, &.{ id(20), id(21) });
    try std.testing.expectError(error.Overflow, workflow.admit(input));
    try std.testing.expectEqual(@as(usize, 0), workflow.job_count);
}

test "work capacity retains terminal identities and duplicates across jobs refuse" {
    var workflow = try fixture();
    try workflow.cancel(.{ .job_id = id(1), .session = id(4), .now_ms = 100 });
    try std.testing.expectError(error.DuplicateId, workflow.admit(try admitted(&.{1}, 2, &.{id(10)}, &.{id(21)})));
    try std.testing.expectError(error.DuplicateId, workflow.admit(try admitted(&.{1}, 2, &.{id(11)}, &.{id(20)})));
    try std.testing.expectError(error.DuplicateId, workflow.admit(try admitted(&.{1}, 1, &.{id(11)}, &.{id(21)})));
    for ([_]u8{ 2, 3, 4 }) |number| try workflow.admit(try admitted(&.{1}, number, &.{id(number + 10)}, &.{id(number + 20)}));
    try std.testing.expectError(error.JobLimit, workflow.admit(try admitted(&.{1}, 5, &.{id(15)}, &.{id(25)})));
    try std.testing.expectEqual(w.JobStatus.cancelled, workflow.findJob(id(1)).?.summary());
    try workflow.validate();
}

test "work lease fences session time identity exclusive deadline and has no blind retry" {
    var workflow = try fixture();
    var input = lease(30, 500); input.session = id(9);
    try std.testing.expectError(error.Quarantined, workflow.lease(input));
    input = lease(30, 500); input.now_ms = 99;
    try std.testing.expectError(error.ClockRegression, workflow.lease(input));
    input = lease(30, 110);
    try std.testing.expectError(error.InvalidDeadline, workflow.lease(input));
    input = lease(30, 1001);
    try std.testing.expectError(error.InvalidDeadline, workflow.lease(input));
    input = lease(30, 60_111); input.grant_expires_ms = 70_000;
    try std.testing.expectError(error.InvalidDeadline, workflow.lease(input));
    const attempt = try workflow.lease(lease(30, 500));
    try std.testing.expectEqual(@as(u64, 1), attempt.generation);
    try std.testing.expectEqual(w.OutboxStatus.pending, attempt.outbox.status);
    try std.testing.expectEqualSlices(u8, &attempt.id, &attempt.outbox.attempt_id);
    try std.testing.expectError(error.DuplicateId, workflow.lease(lease(30, 500)));
    try std.testing.expectError(error.InvalidState, workflow.lease(lease(31, 500)));
    try workflow.validate();
}

test "work live unknown completion verifies exact sum and accepted claims never duplicate" {
    var workflow = try fixture(); _ = try workflow.lease(lease(30, 500));
    try workflow.markUnknown(transition(120));
    try std.testing.expectEqual(w.JobStatus.unknown, workflow.findJob(id(1)).?.summary());
    var candidate = try claim(130, 99);
    try std.testing.expectError(error.WrongResult, workflow.complete(candidate));
    candidate = try claim(130, 2); candidate.provider_id = "fixture-a";
    try std.testing.expectError(error.InvalidBinding, workflow.complete(candidate));
    candidate = try claim(130, 2); candidate.transition.generation = 2;
    try std.testing.expectError(error.InvalidBinding, workflow.complete(candidate));
    candidate = try claim(130, 2); candidate.input_digest[0] ^= 1;
    try std.testing.expectError(error.InvalidBinding, workflow.complete(candidate));
    try std.testing.expectEqual(w.Completion.accepted, try workflow.complete(try claim(130, 2)));
    const revision = workflow.findJob(id(1)).?.revision;
    try std.testing.expectEqual(w.Completion.replayed, try workflow.complete(try claim(900, 2)));
    try std.testing.expectEqual(revision, workflow.findJob(id(1)).?.revision);
    try std.testing.expectError(error.Conflict, workflow.complete(try claim(140, 3)));
    try std.testing.expectEqual(@as(usize, 1), workflow.findJob(id(1)).?.acceptedCount());
    try std.testing.expectEqual(w.JobStatus.completed, workflow.findJob(id(1)).?.summary());
    try workflow.validate();
}

test "work expiry and cancelled leased attempts retain unknown rather than release or retry" {
    var workflow = try fixture(); _ = try workflow.lease(lease(30, 500));
    try std.testing.expectError(error.ExpiredAttempt, workflow.complete(try claim(500, 2)));
    try workflow.cancel(.{ .job_id = id(1), .session = id(4), .now_ms = 500 });
    const chunk = workflow.findChunk(id(1), id(10)).?;
    try std.testing.expectEqual(w.ChunkStatus.unknown, chunk.status);
    try std.testing.expectEqual(w.OutboxStatus.unknown, chunk.attempts[0].outbox.status);
    try std.testing.expectEqual(@as(i64, 100), chunk.quote_units);
    try std.testing.expectError(error.ExpiredAttempt, workflow.complete(try claim(501, 2)));
    try std.testing.expectError(error.InvalidState, workflow.lease(lease(31, 600)));
    try workflow.validate();
}

test "work mixed acceptance cancellation preserves accepted count and immutable admitted quote" {
    const values = [_]i64{1} ** 17;
    var workflow: w.Workflow = .{};
    try workflow.admit(try admitted(&values, 1, &.{ id(10), id(11) }, &.{ id(20), id(21) }));
    _ = try workflow.lease(lease(30, 500));
    var candidate = try claim(130, 16); candidate.input_digest = try t.vectorDigest(values[0..16]);
    _ = try workflow.complete(candidate);
    try workflow.cancel(.{ .job_id = id(1), .session = id(4), .now_ms = 140 });
    const job = workflow.findJob(id(1)).?;
    try std.testing.expectEqual(w.JobStatus.cancelled, job.summary());
    try std.testing.expectEqual(@as(usize, 1), job.acceptedCount());
    try std.testing.expectEqual(w.ChunkStatus.accepted, job.chunks[0].status);
    try std.testing.expectEqual(w.ChunkStatus.cancelled, job.chunks[1].status);
    try std.testing.expectEqual(@as(i64, 100), job.chunks[0].quote_units);
    try std.testing.expectError(error.NoChanges, workflow.cancel(.{ .job_id = id(1), .session = id(4), .now_ms = 150 }));
    try workflow.validate();
}

test "work validate rejects tampered partitions outbox impossible states and global duplicate identities" {
    const original = try fixture();
    var broken = original; broken.jobs[0].value_count = 65;
    try std.testing.expectError(error.InvalidInput, broken.validate());
    broken = original; broken.jobs[0].chunks[0].offset = 1;
    try std.testing.expectError(error.InvalidInput, broken.validate());
    broken = original; broken.jobs[0].chunks[0].attempt_count = 2;
    try std.testing.expectError(error.InvalidState, broken.validate());
    var active = original; _ = try active.lease(lease(30, 500));
    broken = active; broken.jobs[0].chunks[0].attempts[0].outbox.generation = 2;
    try std.testing.expectError(error.InvalidBinding, broken.validate());
    broken = active; broken.jobs[0].chunks[0].attempts[0].status = .accepted;
    try std.testing.expectError(error.InvalidState, broken.validate());
    broken = active; broken.jobs[0].chunks[0].attempts[0].result = 2;
    try std.testing.expectError(error.InvalidState, broken.validate());
    broken = active; broken.jobs[1] = broken.jobs[0]; broken.job_count = 2;
    try std.testing.expectError(error.DuplicateId, broken.validate());
    var pair = active;
    try pair.admit(try admitted(&.{1}, 2, &.{id(11)}, &.{id(21)}));
    var second = lease(31, 500); second.job_id = id(2); second.chunk_id = id(11);
    _ = try pair.lease(second);
    broken = pair; broken.jobs[1].chunks[0].attempts[0].id = id(30); broken.jobs[1].chunks[0].attempts[0].outbox.attempt_id = id(30);
    try std.testing.expectError(error.DuplicateId, broken.validate());
    broken = pair; broken.jobs[1].chunks[0].entitlement_id = id(20);
    try std.testing.expectError(error.InvalidBinding, broken.validate());
}

test "work revision overflow and failed claims leave occupied state unchanged" {
    var workflow = try fixture(); workflow.jobs[0].revision = std.math.maxInt(u64);
    try std.testing.expectError(error.RevisionOverflow, workflow.lease(lease(30, 500)));
    try std.testing.expectEqual(@as(usize, 0), workflow.jobs[0].chunks[0].attempt_count);
    try std.testing.expectEqual(w.ChunkStatus.queued, workflow.jobs[0].chunks[0].status);
    try std.testing.expectError(error.RevisionOverflow, workflow.cancel(.{ .job_id = id(1), .session = id(4), .now_ms = 110 }));
    try std.testing.expectEqual(w.ChunkStatus.queued, workflow.jobs[0].chunks[0].status);
    workflow = try fixture(); _ = try workflow.lease(lease(30, 500));
    var candidate = try claim(109, 2);
    try std.testing.expectError(error.ClockRegression, workflow.complete(candidate));
    candidate = try claim(120, 2); candidate.transition.session = id(9);
    try std.testing.expectError(error.Quarantined, workflow.complete(candidate));
    try std.testing.expectEqual(w.ChunkStatus.leased, workflow.jobs[0].chunks[0].status);
    try std.testing.expectEqual(@as(u64, 2), workflow.jobs[0].revision);
}
