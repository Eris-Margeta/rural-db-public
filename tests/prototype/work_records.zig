const std = @import("std");
const r = @import("rural").work_records;
const alloc = std.testing.allocator;
fn id(n: u8) r.types.Id { return .{n} ** 16; }
fn fixture() !r.Record {
    var result = try r.init(id(1), id(2), 100);
    const digest = try r.types.vectorDigest(&.{ 1, -2, 3 });
    result.grants[0] = .{ .id = id(3), .scope = .{ .store_id = id(1), .source_revision = 1, .source_digest = digest, .purpose = try r.authority.Purpose.init("sum"), .endpoint_id = id(4) }, .resources = .{ .values = 3, .chunks = 1, .attempts = 2, .input_bytes = 24, .output_bytes = 8, .quote_units = 100 }, .not_before_ms = 100, .expires_ms = 1000 };
    result.grant_count = 1;
    try result.workflow.admit(.{ .job_id = id(5), .grant_id = id(3), .grant_revision = 1, .source_store = id(1), .source_revision = 1, .input_digest = digest, .session = id(2), .now_ms = 100, .values = &.{ 1, -2, 3 }, .chunk_ids = &.{id(6)}, .entitlement_ids = &.{id(7)}, .quote_units = 100 });
    const chunk = result.workflow.jobs[0].chunks[0];
    try result.contributions.admit(.{ .session_id = id(2), .now_ms = 100, .grant_id = id(3), .grant_revision = 1, .grant_expires_ms = 1000, .grant_current = true }, .{ .job_id = id(5), .chunk_id = id(6), .entitlement_id = id(7), .grant_id = id(3), .grant_revision = 1, .source_digest = digest, .input_digest = chunk.input_digest, .quote_units = 100 }, &.{ 1, -2, 3 });
    try result.validate(); return result;
}
fn corrupted(original: []const u8, before: []const u8, after: []const u8) ![]u8 {
    const at = std.mem.indexOf(u8, original, before) orelse return error.MissingLiteral;
    return std.mem.concat(alloc, u8, &.{ original[0..at], after, original[at + before.len ..] });
}
test "work strict codec owns occupied data with canonical signed strings and byte-stable roundtrip" {
    const record = try fixture();
    const encoded = try r.encode(alloc, &record); defer alloc.free(encoded);
    try std.testing.expect(encoded.len < 131072);
    try std.testing.expect(std.mem.indexOf(u8, encoded, "\"values\":[\"1\",\"-2\",\"3\"]") != null);
    const decoded = try r.decode(alloc, encoded);
    const again = try r.encode(alloc, &decoded); defer alloc.free(again);
    try std.testing.expectEqualStrings(encoded, again);
    try std.testing.expectEqual(@as(i64, 100), decoded.contributions.totals.held);
    try std.testing.expectEqual(@as(usize, 1), decoded.workflow.job_count);
    try std.testing.expectEqual(@as(i64, -2), decoded.workflow.jobs[0].values[1]);
}
test "work codec rejects future duplicate unknown noncanonical malformed scalar and oversized bytes" {
    const record = try fixture(); const encoded = try r.encode(alloc, &record); defer alloc.free(encoded);
    const cases = [_]struct { before: []const u8, after: []const u8 }{
        .{ .before = "\"revision\":\"1\"", .after = "\"revision\":\"01\"" },
        .{ .before = "\"revision\":\"1\"", .after = "\"revision\":\"+1\"" },
        .{ .before = "\"revision\":\"1\"", .after = "\"revision\":1" },
        .{ .before = "\"revision\":\"1\"", .after = "\"revision\":\"18446744073709551616\"" },
        .{ .before = "\"revision\":\"1\"", .after = "\"revision\":\"1\",\"revision\":\"1\"" },
        .{ .before = "\"revision\":\"1\"", .after = "\"revision\":\"1\",\"foreign\":true" },
        .{ .before = "\"-2\"", .after = "\"-0\"" },
        .{ .before = "\"grant_count\":\"1\"", .after = "\"grant_count\":\"2\"" },
        .{ .before = "\"work_test_v1\"", .after = "\"other\"" },
    };
    for (cases[0 .. cases.len - 1]) |case| {
        const broken = try corrupted(encoded, case.before, case.after); defer alloc.free(broken);
        try std.testing.expectError(error.InvalidWorkRecord, r.decode(alloc, broken));
    }
    const unsupported = try corrupted(encoded, "rural.work-test/1\"}", "rural.work-test/2\"}"); defer alloc.free(unsupported);
    try std.testing.expectError(error.UnsupportedWorkFormat, r.decode(alloc, unsupported));
    const zeros = try alloc.alloc(u8, 131073); defer alloc.free(zeros); @memset(zeros, ' ');
    try std.testing.expectError(error.InvalidWorkRecord, r.decode(alloc, zeros));
}
test "work cross-owner integrity rejects orphan accounting changed totals references and reused grant" {
    const original = try fixture();
    var broken = original; broken.contributions.count = 0; broken.contributions.totals = .{};
    try std.testing.expectError(error.InvalidWorkRecord, broken.validate());
    broken = original; broken.workflow.jobs[0].source_revision = 2;
    try std.testing.expectError(error.InvalidWorkRecord, broken.validate());
    broken = original; broken.contributions.totals.pool += 1;
    try std.testing.expectError(error.InvalidContributionRecord, broken.validate());
    broken = original; broken.grants[0].scope.store_id = id(8);
    try std.testing.expectError(error.InvalidWorkRecord, broken.validate());
    broken = original; broken.workflow.jobs[0].session = id(8);
    try std.testing.expectError(error.InvalidWorkRecord, broken.validate());
    var revoked = original; revoked.grants[0] = try r.authority.revoke(revoked.grants[0], 1);
    try revoked.validate(); // historical admitted rev1 must survive revoked rev2.
    const bytes = try r.encode(alloc, &revoked); defer alloc.free(bytes);
    const reopened = try r.decode(alloc, bytes);
    try std.testing.expectEqual(@as(u64, 1), reopened.workflow.jobs[0].grant_revision);
    try std.testing.expectEqual(@as(u64, 2), reopened.grants[0].revision);
}
test "work decode allocation failure preserves caller data and does not retain allocations" {
    const record = try fixture(); const encoded = try r.encode(alloc, &record); defer alloc.free(encoded);
    var success = false;
    for (0..512) |site| {
        var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = site });
        if (r.decode(failing.allocator(), encoded)) |decoded| {
            try std.testing.expectEqual(@as(usize, 1), decoded.workflow.job_count); success = true;
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (success) break;
    }
    try std.testing.expect(success);
}

fn twoLeased() !r.Record {
    var result = try r.init(id(1), id(2), 100);
    const values = [_]i64{1} ** 17; const digest = try r.types.vectorDigest(&values);
    result.grants[0] = .{ .id = id(3), .scope = .{ .store_id = id(1), .source_revision = 1, .source_digest = digest, .purpose = try r.authority.Purpose.init("sum"), .endpoint_id = id(4) }, .resources = .{ .values = 17, .chunks = 2, .attempts = 2, .input_bytes = 136, .output_bytes = 16, .quote_units = 100 }, .not_before_ms = 100, .expires_ms = 1000 }; result.grant_count = 1;
    try result.workflow.admit(.{ .job_id = id(5), .grant_id = id(3), .grant_revision = 1, .source_store = id(1), .source_revision = 1, .input_digest = digest, .session = id(2), .now_ms = 100, .values = &values, .chunk_ids = &.{ id(6), id(8) }, .entitlement_ids = &.{ id(7), id(9) }, .quote_units = 100 });
    const ctx: r.contribution.Context = .{ .session_id = id(2), .now_ms = 100, .grant_id = id(3), .grant_revision = 1, .grant_expires_ms = 1000, .grant_current = true };
    for (result.workflow.jobs[0].chunks[0..2]) |chunk| try result.contributions.admit(ctx, .{ .job_id = id(5), .chunk_id = chunk.id, .entitlement_id = chunk.entitlement_id, .grant_id = id(3), .grant_revision = 1, .source_digest = digest, .input_digest = chunk.input_digest, .quote_units = 100 }, values[chunk.offset..][0..chunk.count]);
    for ([_]u8{ 6, 8 }, 0..) |chunk_id, i| {
        const attempt = try result.workflow.lease(.{ .job_id = id(5), .chunk_id = id(chunk_id), .attempt_id = id(@intCast(i + 10)), .session = id(2), .now_ms = 110, .deadline_ms = 500, .grant_expires_ms = 1000 });
        var issued = ctx; issued.now_ms = 110;
        try result.contributions.lease(issued, attempt.entitlement_id, .{ .id = attempt.id, .generation = attempt.generation, .issued_ms = attempt.started_ms, .deadline_ms = attempt.deadline_ms, .session_id = attempt.session });
    }
    result.clock_high_water = 110; try result.validate(); return result;
}
test "work strict decode rejects two real leased attempts above admitted grant attempt ceiling" {
    const valid = try twoLeased();
    const encoded = try r.encode(alloc, &valid); defer alloc.free(encoded);
    const hostile = try corrupted(encoded, "\"attempts\":\"2\"", "\"attempts\":\"1\""); defer alloc.free(hostile);
    try std.testing.expectError(error.InvalidWorkRecord, r.decode(alloc, hostile));
}

fn largest() !r.Record {
    var result = try r.init(id(1), id(2), 100);
    const values = [_]i64{1} ** 64;
    const source_digest = try r.types.vectorDigest(&values);
    for (0..4) |j| {
        const grant_id = id(@intCast(20 + j)); const job_id = id(@intCast(40 + j));
        result.grants[j] = .{ .id = grant_id, .scope = .{ .store_id = id(1), .source_revision = 1, .source_digest = source_digest, .purpose = try r.authority.Purpose.init("sum"), .endpoint_id = id(4) }, .resources = .{ .values = 64, .chunks = 4, .attempts = 8, .input_bytes = 512, .output_bytes = 32, .quote_units = 100 }, .not_before_ms = 100, .expires_ms = 1000 };
        result.grant_count += 1;
        var chunk_ids: [4]r.types.Id = undefined; var entitlement_ids: [4]r.types.Id = undefined;
        for (0..4) |k| { chunk_ids[k] = id(@intCast(60 + j * 4 + k)); entitlement_ids[k] = id(@intCast(100 + j * 4 + k)); }
        try result.workflow.admit(.{ .job_id = job_id, .grant_id = grant_id, .grant_revision = 1, .source_store = id(1), .source_revision = 1, .input_digest = source_digest, .session = id(2), .now_ms = 100, .values = &values, .chunk_ids = &chunk_ids, .entitlement_ids = &entitlement_ids, .quote_units = 100 });
        const job = result.workflow.jobs[j];
        for (job.chunks[0..4]) |chunk| try result.contributions.admit(.{ .session_id = id(2), .now_ms = 100, .grant_id = grant_id, .grant_revision = 1, .grant_expires_ms = 1000, .grant_current = true }, .{ .job_id = job.id, .chunk_id = chunk.id, .entitlement_id = chunk.entitlement_id, .grant_id = grant_id, .grant_revision = 1, .source_digest = source_digest, .input_digest = chunk.input_digest, .quote_units = 100 }, values[chunk.offset..][0..16]);
    }
    for (0..4) |j| for (0..4) |k| {
        const job = result.workflow.jobs[j]; const chunk = job.chunks[k];
        const attempt = try result.workflow.lease(.{ .job_id = job.id, .chunk_id = chunk.id, .attempt_id = id(@intCast(140 + j * 4 + k)), .session = id(2), .now_ms = 110, .deadline_ms = 500, .grant_expires_ms = 1000 });
        try result.contributions.lease(.{ .session_id = id(2), .now_ms = 110, .grant_id = job.grant_id, .grant_revision = 1, .grant_expires_ms = 1000, .grant_current = true }, chunk.entitlement_id, .{ .id = attempt.id, .generation = 1, .issued_ms = 110, .deadline_ms = 500, .session_id = id(2) });
    };
    for (0..4) |j| for (0..4) |k| {
        const job = result.workflow.jobs[j]; const chunk = job.chunks[k]; const attempt = chunk.attempts[0];
        const ctx: r.contribution.Context = .{ .session_id = id(2), .now_ms = 120, .grant_id = job.grant_id, .grant_revision = 1, .grant_expires_ms = 1000, .grant_current = true };
        const input: r.lifecycle.Transition = .{ .job_id = job.id, .chunk_id = chunk.id, .attempt_id = attempt.id, .generation = 1, .session = id(2), .now_ms = 120 };
        if (k % 2 == 0) {
            _ = try result.contributions.complete(ctx, id(@intCast(180 + j * 4 + k)), .{ .job_id = job.id, .chunk_id = chunk.id, .entitlement_id = chunk.entitlement_id, .attempt_id = attempt.id, .generation = 1, .provider = "fixture-b", .source_digest = source_digest, .input_digest = chunk.input_digest, .quote_units = 100, .result = 16 });
            _ = try result.workflow.complete(.{ .transition = input, .provider_id = "fixture-b", .input_digest = chunk.input_digest, .value = 16 });
        } else {
            try result.contributions.markUnknown(ctx, chunk.entitlement_id);
            try result.workflow.markUnknown(input);
        }
    };
    result.clock_high_water = 120; try result.validate(); return result;
}
test "work largest occupied aggregate roundtrips under128KiB with exact sixteen attempt fences and totals" {
    const record = try largest();
    const encoded = try r.encode(alloc, &record); defer alloc.free(encoded);
    try std.testing.expect(encoded.len <= 131072);
    const decoded = try r.decode(alloc, encoded);
    const repeated = try r.encode(alloc, &decoded); defer alloc.free(repeated);
    try std.testing.expectEqualStrings(encoded, repeated);
    try std.testing.expectEqual(@as(usize, 4), decoded.grant_count);
    try std.testing.expectEqual(@as(usize, 4), decoded.workflow.job_count);
    try std.testing.expectEqual(@as(usize, 16), decoded.contributions.count);
    try std.testing.expectEqual(@as(i64, 9200), decoded.contributions.totals.pool);
    try std.testing.expectEqual(@as(i64, 800), decoded.contributions.totals.provider);
    try std.testing.expectEqual(@as(i64, 800), decoded.contributions.totals.held);
    try std.testing.expectEqual(@as(usize, 8), decoded.contributions.totals.postings);
    for (decoded.workflow.jobs[0..4], 0..) |job, j| {
        try std.testing.expectEqual(@as(usize, 64), job.value_count);
        try std.testing.expectEqual(@as(usize, 2), job.acceptedCount());
        for (job.chunks[0..4], 0..) |chunk, k| {
            try std.testing.expectEqualSlices(u8, &id(@intCast(140 + j * 4 + k)), &chunk.attempts[0].outbox.attempt_id);
            try std.testing.expectEqual(@as(u64, 1), chunk.generation);
            try std.testing.expectEqual(if (k % 2 == 0) r.lifecycle.ChunkStatus.accepted else r.lifecycle.ChunkStatus.unknown, chunk.status);
        }
    }
}
test "work encode allocation sweep cleans every failed scratch and output allocation" {
    const record = try largest();
    var success = false;
    for (0..512) |site| {
        var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = site });
        if (r.encode(failing.allocator(), &record)) |encoded| {
            try std.testing.expect(encoded.len <= 131072);
            failing.allocator().free(encoded); success = true;
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (success) break;
    }
    try std.testing.expect(success);
}
