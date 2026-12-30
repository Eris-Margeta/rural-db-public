//! Pure protected work service. Application supplies trusted facts and commits.
const std = @import("std");
const records = @import("../work/records.zig");
const t = records.types;
const a = records.authority;
const b = records.lifecycle;
const c = records.contribution;
const state = @import("../engine/state.zig");
const A = std.mem.Allocator;
const V = std.json.Value;
const Args = std.json.ObjectMap;
pub const Context = struct { principal: a.Principal, store_id: t.Id, session: t.Id, now_ms: u64, runtime_clock_floor: u64 };
pub fn isCommand(op: []const u8) bool {
    for ([_][]const u8{ "work_grant", "work_revoke", "work_admit", "work_lease", "work_unknown", "work_complete", "work_cancel" }) |name| if (eq(op, name)) return true;
    return false;
}
pub fn isQuery(op: []const u8) bool {
    return eq(op, "work_get");
}
fn eq(x: []const u8, y: []const u8) bool {
    return std.mem.eql(u8, x, y);
}
fn same(x: anytype, y: @TypeOf(x)) bool {
    return std.mem.eql(u8, &x, &y);
}
fn keys(args: Args, names: []const []const u8) !void {
    if (args.count() != names.len) return error.InvalidRequest;
    for (names) |name| if (!args.contains(name)) return error.InvalidRequest;
}
fn text(args: Args, name: []const u8) ![]const u8 {
    const value = args.get(name) orelse return error.InvalidRequest;
    return if (value == .string) value.string else error.InvalidRequest;
}
fn integer(comptime T: type, bytes: []const u8) !T {
    if (bytes.len == 0 or bytes[0] == '+' or (bytes.len > 1 and bytes[0] == '0') or (bytes[0] == '-' and (bytes.len == 1 or bytes[1] == '0'))) return error.InvalidRequest;
    for (bytes, 0..) |byte, i| if (!(byte >= '0' and byte <= '9') and !(i == 0 and byte == '-' and @typeInfo(T).int.signedness == .signed)) return error.InvalidRequest;
    return std.fmt.parseInt(T, bytes, 10) catch error.InvalidRequest;
}
fn num(comptime T: type, args: Args, name: []const u8) !T {
    return integer(T, try text(args, name));
}
fn fixed(comptime T: type, bytes: []const u8) !T {
    const n = @typeInfo(T).array.len;
    if (bytes.len != n * 2) return error.InvalidRequest;
    for (bytes) |byte| if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'))) return error.InvalidRequest;
    var result: T = undefined;
    _ = std.fmt.hexToBytes(&result, bytes) catch return error.InvalidRequest;
    if (T == t.Id and !t.validId(result)) return error.InvalidRequest;
    return result;
}
fn identity(args: Args, name: []const u8) !t.Id {
    return fixed(t.Id, try text(args, name));
}
fn digest(args: Args, name: []const u8) !t.Digest {
    return fixed(t.Digest, try text(args, name));
}
fn ids(alloc: A, args: Args, name: []const u8) ![]t.Id {
    const value = args.get(name) orelse return error.InvalidRequest;
    if (value != .array or value.array.items.len > t.max_chunks_per_job) return error.InvalidRequest;
    const result = try alloc.alloc(t.Id, value.array.items.len);
    for (value.array.items, 0..) |entry, i| {
        if (entry != .string) return error.InvalidRequest;
        result[i] = try fixed(t.Id, entry.string);
    }
    return result;
}
fn values(alloc: A, args: Args) ![]i64 {
    const value = args.get("values") orelse return error.InvalidRequest;
    if (value != .array or value.array.items.len == 0 or value.array.items.len > t.max_values) return error.InvalidRequest;
    const result = try alloc.alloc(i64, value.array.items.len);
    for (value.array.items, 0..) |entry, i| {
        if (entry != .string) return error.InvalidRequest;
        result[i] = try integer(i64, entry.string);
    }
    return result;
}
fn base(record: *const records.Record, ctx: Context) !void {
    if (!same(record.store_id, ctx.store_id)) return error.WrongStore;
    if (!same(record.creating_session, ctx.session)) return error.WorkQuarantined;
    if (ctx.now_ms < @max(record.clock_high_water, ctx.runtime_clock_floor)) return error.ClockRollback;
    if (ctx.principal != .fixture_a and ctx.principal != .fixture_b) return error.Forbidden;
}
fn controller(ctx: Context) !void {
    if (ctx.principal != .fixture_a) return error.Forbidden;
}
fn findGrant(record: *const records.Record, id: t.Id) !*const a.Grant {
    return record.findGrant(id) orelse error.UnknownGrant;
}
fn findJob(record: *const records.Record, id: t.Id) !*const b.Job {
    return record.workflow.findJob(id) orelse error.UnknownJob;
}
fn binding(grant: *const a.Grant, job: *const b.Job) a.Binding {
    return .{ .grant_id = job.grant_id, .grant_revision = job.grant_revision, .grant_generation = job.grant_revision, .scope = .{ .store_id = job.source_store, .source_revision = job.source_revision, .source_digest = job.input_digest, .purpose = grant.scope.purpose, .endpoint_id = grant.scope.endpoint_id, .policy = job.policy, .operator = job.operator }, .resources = .{ .values = job.value_count, .chunks = job.chunk_count, .attempts = job.chunk_count, .input_bytes = job.value_count * 8, .output_bytes = job.chunk_count * 8, .quote_units = job.chunks[0].quote_units } };
}
fn current(record: *const records.Record, ctx: Context) a.Current {
    return .{ .principal = ctx.principal, .session = ctx.session, .creating_session = record.creating_session, .expected_control_head = 0, .current_control_head = 0, .now_ms = ctx.now_ms, .record_clock_floor = record.clock_high_water, .runtime_clock_floor = ctx.runtime_clock_floor };
}
fn check(record: *const records.Record, ctx: Context, job: *const b.Job, stage: a.Stage, selected_lease: ?a.Lease) !void {
    const grant = try findGrant(record, job.grant_id);
    try a.checkCurrent(stage, grant.*, binding(grant, job), current(record, ctx), selected_lease);
}
fn grantInput(ctx: Context, args: Args) !a.Grant {
    const count = try num(u64, args, "values");
    if (count == 0 or count > t.max_values) return error.ResourceLimit;
    const chunks = (count + 15) / 16;
    return .{ .id = try identity(args, "grant_id"), .scope = .{ .store_id = ctx.store_id, .source_revision = try num(u64, args, "source_revision"), .source_digest = try digest(args, "source_digest"), .purpose = try a.Purpose.init(try text(args, "purpose")), .endpoint_id = try identity(args, "endpoint_id") }, .resources = .{ .values = count, .chunks = chunks, .attempts = chunks * 2, .input_bytes = count * 8, .output_bytes = chunks * 8, .quote_units = try num(i64, args, "quote_units") }, .not_before_ms = try num(u64, args, "not_before_ms"), .expires_ms = try num(u64, args, "expires_ms") };
}
fn admission(alloc: A, record: *const records.Record, ctx: Context, args: Args) !b.Admission {
    const grant = try findGrant(record, try identity(args, "grant_id"));
    const input_values = try values(alloc, args);
    return .{ .job_id = try identity(args, "job_id"), .grant_id = grant.id, .grant_revision = try num(u64, args, "expected_grant_revision"), .source_store = ctx.store_id, .source_revision = grant.scope.source_revision, .input_digest = try t.vectorDigest(input_values), .session = ctx.session, .now_ms = ctx.now_ms, .values = input_values, .chunk_ids = try ids(alloc, args, "chunk_ids"), .entitlement_ids = try ids(alloc, args, "entitlement_ids"), .quote_units = try num(i64, args, "quote_units") };
}
fn transition(ctx: Context, args: Args) !b.Transition {
    return .{ .job_id = try identity(args, "job_id"), .chunk_id = try identity(args, "chunk_id"), .attempt_id = try identity(args, "attempt_id"), .generation = try num(u64, args, "generation"), .session = ctx.session, .now_ms = ctx.now_ms };
}
fn selected(record: *const records.Record, input: b.Transition) !*const b.Attempt {
    const chunk = record.workflow.findChunk(input.job_id, input.chunk_id) orelse return error.UnknownChunk;
    if (chunk.attempt_count != 1 or !same(chunk.attempts[0].id, input.attempt_id) or chunk.attempts[0].generation != input.generation) return error.InvalidAttempt;
    return &chunk.attempts[0];
}
/// Before receipt replay: current authority, but expected record revision is plan-only.
pub fn authorize(alloc: A, record: *const records.Record, ctx: Context, op: []const u8, args: Args) !void {
    try record.validate();
    if (isQuery(op)) {
        try keys(args, &.{"job_id"});
        if (!same(record.store_id, ctx.store_id)) return error.WrongStore;
        if (ctx.principal != .fixture_a and ctx.principal != .fixture_b) return error.Forbidden;
        _ = try findJob(record, try identity(args, "job_id"));
        return;
    }
    if (!isCommand(op)) return error.UnsupportedOperation;
    try base(record, ctx);
    _ = try num(u64, args, "expected_revision");
    if (eq(op, "work_grant")) {
        try controller(ctx);
        try keys(args, &.{ "expected_revision", "grant_id", "source_revision", "source_digest", "purpose", "endpoint_id", "values", "quote_units", "not_before_ms", "expires_ms" });
        try a.validateGrant(try grantInput(ctx, args));
        return;
    }
    if (eq(op, "work_revoke")) {
        try controller(ctx);
        try keys(args, &.{ "expected_revision", "grant_id", "expected_grant_revision" });
        _ = try findGrant(record, try identity(args, "grant_id"));
        _ = try num(u64, args, "expected_grant_revision");
        return;
    }
    if (eq(op, "work_admit")) {
        try controller(ctx);
        try keys(args, &.{ "expected_revision", "job_id", "grant_id", "expected_grant_revision", "values", "chunk_ids", "entitlement_ids", "quote_units" });
        const input = try admission(alloc, record, ctx, args);
        var trial: b.Workflow = .{};
        try trial.admit(input);
        const grant = try findGrant(record, input.grant_id);
        try a.checkCurrent(.admission, grant.*, binding(grant, &trial.jobs[0]), current(record, ctx), null);
        return;
    }
    const job = try findJob(record, try identity(args, "job_id"));
    if (eq(op, "work_lease")) {
        try controller(ctx);
        try keys(args, &.{ "expected_revision", "job_id", "chunk_id", "attempt_id", "deadline_ms" });
        const chunk = record.workflow.findChunk(job.id, try identity(args, "chunk_id")) orelse return error.UnknownChunk;
        const attempt_id = try identity(args, "attempt_id");
        const deadline = try num(u64, args, "deadline_ms");
        if (chunk.attempt_count == 1 and same(chunk.attempts[0].id, attempt_id) and chunk.attempts[0].deadline_ms == deadline) {
            try check(record, ctx, job, .admission, null);
            if (ctx.now_ms >= deadline) return error.AttemptExpired;
        } else try check(record, ctx, job, .lease, .{ .started_ms = ctx.now_ms, .deadline_ms = deadline });
    } else if (eq(op, "work_unknown")) {
        try keys(args, &.{ "expected_revision", "job_id", "chunk_id", "attempt_id", "generation" });
        _ = try selected(record, try transition(ctx, args));
    } else if (eq(op, "work_complete")) {
        if (ctx.principal != .fixture_b) return error.Forbidden;
        try keys(args, &.{ "expected_revision", "job_id", "chunk_id", "attempt_id", "generation", "source_digest", "input_digest", "value" });
        const attempt = try selected(record, try transition(ctx, args));
        _ = try digest(args, "source_digest");
        _ = try digest(args, "input_digest");
        _ = try num(i64, args, "value");
        try check(record, ctx, job, .completion, .{ .started_ms = attempt.started_ms, .deadline_ms = attempt.deadline_ms });
    } else if (eq(op, "work_cancel")) {
        try controller(ctx);
        try keys(args, &.{ "expected_revision", "job_id" });
        for (job.chunks[0..job.chunk_count]) |chunk| if (chunk.status == .queued) {
            try check(record, ctx, job, .admission, null);
            break;
        };
    }
}
fn accountingContext(record: *const records.Record, ctx: Context, job: *const b.Job) !c.Context {
    const grant = try findGrant(record, job.grant_id);
    return .{ .session_id = ctx.session, .now_ms = ctx.now_ms, .grant_id = job.grant_id, .grant_revision = job.grant_revision, .grant_expires_ms = grant.expires_ms, .grant_current = true };
}
fn operationId(request: t.Id, entitlement: t.Id) t.Id {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("rural.work.posting/1");
    hash.update(&request);
    hash.update(&entitlement);
    const full = hash.finalResult();
    return full[0..16].*;
}
pub fn plan(alloc: A, record: *const records.Record, ctx: Context, op: []const u8, args: Args, operation_id: t.Id) !state.Mutation {
    try authorize(alloc, record, ctx, op, args);
    if (!isCommand(op)) return error.UnsupportedOperation;
    if (try num(u64, args, "expected_revision") != record.revision) return error.RevisionConflict;
    var next = record.*;
    if (eq(op, "work_grant")) {
        const grant = try grantInput(ctx, args);
        if (record.findGrant(grant.id) != null) return error.RecordExists;
        if (next.grant_count == t.max_grants) return error.GrantLimit;
        next.grants[next.grant_count] = grant;
        next.grant_count += 1;
    } else if (eq(op, "work_revoke")) {
        const id = try identity(args, "grant_id");
        for (next.grants[0..next.grant_count]) |*grant| if (same(grant.id, id)) {
            grant.* = try a.revoke(grant.*, try num(u64, args, "expected_grant_revision"));
            break;
        };
    } else if (eq(op, "work_admit")) {
        const input = try admission(alloc, record, ctx, args);
        for (record.workflow.jobs[0..record.workflow.job_count]) |prior| if (same(prior.grant_id, input.grant_id)) return error.GrantAlreadyUsed;
        try next.workflow.admit(input);
        const job = next.workflow.findJob(input.job_id).?;
        const accounting = try accountingContext(record, ctx, job);
        for (job.chunks[0..job.chunk_count]) |chunk| try next.contributions.admit(accounting, .{ .job_id = job.id, .chunk_id = chunk.id, .entitlement_id = chunk.entitlement_id, .grant_id = job.grant_id, .grant_revision = job.grant_revision, .source_digest = job.input_digest, .input_digest = chunk.input_digest, .quote_units = chunk.quote_units }, job.values[chunk.offset..][0..chunk.count]);
    } else {
        const job = try findJob(record, try identity(args, "job_id"));
        const accounting = try accountingContext(record, ctx, job);
        if (eq(op, "work_lease")) {
            const grant = try findGrant(record, job.grant_id);
            const attempt = try next.workflow.lease(.{ .job_id = job.id, .chunk_id = try identity(args, "chunk_id"), .attempt_id = try identity(args, "attempt_id"), .session = ctx.session, .now_ms = ctx.now_ms, .deadline_ms = try num(u64, args, "deadline_ms"), .grant_expires_ms = grant.expires_ms });
            try next.contributions.lease(accounting, attempt.entitlement_id, .{ .id = attempt.id, .generation = attempt.generation, .issued_ms = attempt.started_ms, .deadline_ms = attempt.deadline_ms, .session_id = attempt.session });
        } else if (eq(op, "work_unknown")) {
            const input = try transition(ctx, args);
            const attempt = try selected(record, input);
            next.workflow.markUnknown(input) catch |err| if (err != error.NoChanges) return err;
            try next.contributions.markUnknown(accounting, attempt.entitlement_id);
        } else if (eq(op, "work_complete")) {
            const input = try transition(ctx, args);
            const attempt = try selected(record, input);
            const chunk = record.workflow.findChunk(job.id, input.chunk_id).?;
            const candidate: c.Claim = .{ .job_id = job.id, .chunk_id = chunk.id, .entitlement_id = chunk.entitlement_id, .attempt_id = attempt.id, .generation = input.generation, .provider = "fixture-b", .source_digest = try digest(args, "source_digest"), .input_digest = try digest(args, "input_digest"), .quote_units = chunk.quote_units, .result = try num(i64, args, "value") };
            _ = try next.contributions.complete(accounting, operationId(operation_id, chunk.entitlement_id), candidate);
            _ = try next.workflow.complete(.{ .transition = input, .provider_id = "fixture-b", .input_digest = candidate.input_digest, .value = candidate.result });
        } else if (eq(op, "work_cancel")) {
            for (job.chunks[0..job.chunk_count]) |chunk| switch (chunk.status) {
                .queued => try next.contributions.cancel(accounting, operationId(operation_id, chunk.entitlement_id), chunk.entitlement_id),
                .leased => try next.contributions.markUnknown(accounting, chunk.entitlement_id),
                else => {},
            };
            next.workflow.cancel(.{ .job_id = job.id, .session = ctx.session, .now_ms = ctx.now_ms }) catch |err| if (err != error.NoChanges) return err;
        }
    }
    next.revision = std.math.add(u64, next.revision, 1) catch return error.RevisionOverflow;
    next.clock_high_water = ctx.now_ms;
    return .{ .put = .{ .key = records.key, .value = try records.encode(alloc, &next) } };
}
fn dec(alloc: A, number: anytype) ![]u8 {
    return std.fmt.allocPrint(alloc, "{d}", .{number});
}
pub fn query(alloc: A, record: *const records.Record, ctx: Context, op: []const u8, args: Args) !V {
    try authorize(alloc, record, ctx, op, args);
    if (!isQuery(op)) return error.UnsupportedOperation;
    const job = try findJob(record, try identity(args, "job_id"));
    const Row = struct { chunk_id: []const u8, entitlement_id: []const u8, status: []const u8, generation: []const u8, quote_units: []const u8 };
    const rows = try alloc.alloc(Row, job.chunk_count);
    for (job.chunks[0..job.chunk_count], 0..) |chunk, i| rows[i] = .{ .chunk_id = try alloc.dupe(u8, &std.fmt.bytesToHex(chunk.id, .lower)), .entitlement_id = try alloc.dupe(u8, &std.fmt.bytesToHex(chunk.entitlement_id, .lower)), .status = @tagName(chunk.status), .generation = try dec(alloc, chunk.generation), .quote_units = try dec(alloc, chunk.quote_units) };
    const bytes = try std.json.Stringify.valueAlloc(alloc, .{ .codec = t.format_name, .revision = try dec(alloc, record.revision), .quarantined = !same(record.creating_session, ctx.session), .job = .{ .job_id = &std.fmt.bytesToHex(job.id, .lower), .grant_id = &std.fmt.bytesToHex(job.grant_id, .lower), .status = @tagName(job.summary()), .accepted_chunks = try dec(alloc, job.acceptedCount()), .total_chunks = try dec(alloc, job.chunk_count), .chunks = rows, .totals = .{ .pool = try dec(alloc, record.contributions.totals.pool), .provider = try dec(alloc, record.contributions.totals.provider), .held = try dec(alloc, record.contributions.totals.held), .postings = try dec(alloc, record.contributions.totals.postings) } } }, .{});
    if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
    return std.json.parseFromSliceLeaky(V, alloc, bytes, .{ .allocate = .alloc_always, .parse_numbers = false });
}
