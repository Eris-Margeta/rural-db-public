const std = @import("std");
const rural = @import("rural");
const r = rural.work_records;
const service = rural.service_work;
const alloc = std.testing.allocator;
fn id(n: u8) r.types.Id { return .{n} ** 16; }
fn context(now: u64) service.Context { return .{ .principal = .fixture_a, .store_id = id(1), .session = id(2), .now_ms = now, .runtime_clock_floor = 100 }; }
fn arguments(a: std.mem.Allocator, revision: u64, extra: []const u8) !std.json.ObjectMap {
    const bytes = try std.fmt.allocPrint(a, "{{\"expected_revision\":\"{d}\",{s}}}", .{ revision, extra });
    return (try std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{ .allocate = .alloc_always, .parse_numbers = false })).object;
}
fn apply(record: *r.Record, ctx: service.Context, op: []const u8, extra: []const u8, request_id: u8) !void {
    var arena = std.heap.ArenaAllocator.init(alloc); defer arena.deinit(); const a = arena.allocator();
    const args = try arguments(a, record.revision, extra);
    const mutation = try service.plan(a, record, ctx, op, args, id(request_id));
    try std.testing.expectEqualStrings("control/work-test", mutation.put.key);
    record.* = try r.decode(a, mutation.put.value);
}
fn fixture(count: usize) !r.Record {
    var record = try r.init(id(1), id(2), 100);
    const values = [_]i64{1} ** 64; const digest = try r.types.vectorDigest(values[0..count]);
    var arena = std.heap.ArenaAllocator.init(alloc); defer arena.deinit(); const a = arena.allocator();
    const grant = try std.fmt.allocPrint(a, "\"grant_id\":\"{s}\",\"source_revision\":\"1\",\"source_digest\":\"{s}\",\"purpose\":\"sum\",\"endpoint_id\":\"{s}\",\"values\":\"{d}\",\"quote_units\":\"100\",\"not_before_ms\":\"100\",\"expires_ms\":\"1000\"", .{ std.fmt.bytesToHex(id(3), .lower), std.fmt.bytesToHex(digest, .lower), std.fmt.bytesToHex(id(4), .lower), count });
    try apply(&record, context(100), "work_grant", grant, 20);
    var numbers: std.array_list.Managed([]const u8) = .init(a);
    for (0..count) |_| try numbers.append("\"1\"");
    const joined = try std.mem.join(a, ",", numbers.items);
    const chunks: []const u8 = if (count <= 16) "\"06060606060606060606060606060606\"" else "\"06060606060606060606060606060606\",\"08080808080808080808080808080808\"";
    const entitlements: []const u8 = if (count <= 16) "\"07070707070707070707070707070707\"" else "\"07070707070707070707070707070707\",\"09090909090909090909090909090909\"";
    const admit = try std.fmt.allocPrint(a, "\"job_id\":\"{s}\",\"grant_id\":\"{s}\",\"expected_grant_revision\":\"1\",\"values\":[{s}],\"chunk_ids\":[{s}],\"entitlement_ids\":[{s}],\"quote_units\":\"100\"", .{ std.fmt.bytesToHex(id(5), .lower), std.fmt.bytesToHex(id(3), .lower), joined, chunks, entitlements });
    try apply(&record, context(100), "work_admit", admit, 21); return record;
}
const job = "\"job_id\":\"05050505050505050505050505050505\"";
const lease = job ++ ",\"chunk_id\":\"06060606060606060606060606060606\",\"attempt_id\":\"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a\",\"deadline_ms\":\"500\"";
const unknown = job ++ ",\"chunk_id\":\"06060606060606060606060606060606\",\"attempt_id\":\"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a\",\"generation\":\"1\"";
fn completion(a: std.mem.Allocator, count: usize, result: i64) ![]u8 {
    const values = [_]i64{1} ** 64;
    return std.fmt.allocPrint(a, unknown ++ ",\"source_digest\":\"{s}\",\"input_digest\":\"{s}\",\"value\":\"{d}\"", .{ std.fmt.bytesToHex(try r.types.vectorDigest(values[0..count]), .lower), std.fmt.bytesToHex(try r.types.vectorDigest(values[0..@min(count, 16)]), .lower), result });
}
test "work service admits atomically leases replays live authority and accepts unknown only once" {
    var record = try fixture(3);
    try std.testing.expectEqual(@as(i64, 100), record.contributions.totals.held);
    const old_revision = record.revision;
    try apply(&record, context(110), "work_lease", lease, 22);
    var arena = std.heap.ArenaAllocator.init(alloc); defer arena.deinit(); const a = arena.allocator();
    const replay_args = try arguments(a, old_revision, lease);
    try service.authorize(a, &record, context(120), "work_lease", replay_args);
    try std.testing.expectError(error.RevisionConflict, service.plan(a, &record, context(120), "work_lease", replay_args, id(22)));
    try apply(&record, context(120), "work_unknown", unknown, 23);
    var executor = context(130); executor.principal = .fixture_b;
    const claim = try completion(a, 3, 3);
    try apply(&record, executor, "work_complete", claim, 24);
    const first_operation = record.contributions.entries[0].accepted.?.operation_id;
    executor.now_ms = 140;
    try apply(&record, executor, "work_complete", claim, 25);
    try std.testing.expectEqual(@as(i64, 9900), record.contributions.totals.pool);
    try std.testing.expectEqual(@as(i64, 100), record.contributions.totals.provider);
    try std.testing.expectEqual(@as(i64, 0), record.contributions.totals.held);
    try std.testing.expectEqual(@as(usize, 1), record.contributions.totals.postings);
    try std.testing.expectEqualSlices(u8, &first_operation, &record.contributions.entries[0].accepted.?.operation_id);
}
test "work multi queued cancellation releases full holds with distinct effect identities" {
    var record = try fixture(17);
    try std.testing.expectEqual(@as(i64, 200), record.contributions.totals.held);
    try apply(&record, context(110), "work_cancel", job, 26);
    try std.testing.expectEqual(@as(i64, 0), record.contributions.totals.held);
    try std.testing.expectEqual(@as(i64, 10000), record.contributions.totals.pool);
    try std.testing.expectEqual(@as(i64, 0), record.contributions.totals.provider);
    try std.testing.expect(!std.mem.eql(u8, &record.contributions.entries[0].cancel_operation.?, &record.contributions.entries[1].cancel_operation.?));
    try record.validate();
}
test "work unknown remains possible after expiry revocation while claims retain holds and quarantine refuses" {
    var record = try fixture(3); try apply(&record, context(110), "work_lease", lease, 22);
    const revoke = "\"grant_id\":\"03030303030303030303030303030303\",\"expected_grant_revision\":\"1\"";
    try apply(&record, context(120), "work_revoke", revoke, 27);
    try apply(&record, context(1001), "work_unknown", unknown, 28);
    try std.testing.expectEqual(@as(i64, 100), record.contributions.totals.held);
    var arena = std.heap.ArenaAllocator.init(alloc); defer arena.deinit(); const a = arena.allocator();
    var executor = context(1002); executor.principal = .fixture_b;
    const args = try arguments(a, record.revision, try completion(a, 3, 3));
    try std.testing.expectError(error.RevisionConflict, service.authorize(a, &record, executor, "work_complete", args));
    var restarted = context(1002); restarted.session = id(30);
    try std.testing.expectError(error.WorkQuarantined, service.authorize(a, &record, restarted, "work_unknown", try arguments(a, record.revision, unknown)));
}
test "work metadata audit across quarantine excludes values results and raw grants" {
    const record = try fixture(3);
    var arena = std.heap.ArenaAllocator.init(alloc); defer arena.deinit(); const a = arena.allocator();
    const args = (try std.json.parseFromSliceLeaky(std.json.Value, a, "{" ++ job ++ "}", .{})).object;
    var ctx = context(50); ctx.session = id(30);
    const result = try service.query(a, &record, ctx, "work_get", args);
    const bytes = try std.json.Stringify.valueAlloc(a, result, .{});
    try std.testing.expect(result.object.get("quarantined").?.bool);
    for ([_][]const u8{ "\"values\"", "\"result\"", "\"source_digest\"", "\"grants\"" }) |name| try std.testing.expect(std.mem.indexOf(u8, bytes, name) == null);
    try std.testing.expectEqualStrings("100", result.object.get("job").?.object.get("totals").?.object.get("held").?.string);
}
test "work planning failures leave protected source bytes unchanged and reject unexpected arguments" {
    const record = try fixture(3);
    const before = try r.encode(alloc, &record); defer alloc.free(before);
    var arena = std.heap.ArenaAllocator.init(alloc); defer arena.deinit(); const a = arena.allocator();
    var ctx = context(99);
    try std.testing.expectError(error.ClockRollback, service.plan(a, &record, ctx, "work_lease", try arguments(a, record.revision, lease), id(22)));
    ctx = context(110); ctx.runtime_clock_floor = 111;
    try std.testing.expectError(error.ClockRollback, service.authorize(a, &record, ctx, "work_lease", try arguments(a, record.revision, lease)));
    ctx = context(110); ctx.principal = .fixture_b;
    try std.testing.expectError(error.Forbidden, service.authorize(a, &record, ctx, "work_cancel", try arguments(a, record.revision, job)));
    try std.testing.expectError(error.InvalidRequest, service.authorize(a, &record, context(110), "work_lease", try arguments(a, record.revision, lease ++ ",\"grant_current\":true")));
    const after = try r.encode(alloc, &record); defer alloc.free(after);
    try std.testing.expectEqualStrings(before, after);
}
