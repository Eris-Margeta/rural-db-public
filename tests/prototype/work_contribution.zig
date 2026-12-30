const std = @import("std");
const rural = @import("rural");
const C = rural.work_contribution;
const T = rural.work_types;
const values = [_]i64{ 7, -2, 4 };
const golden: T.Digest = .{ 0xe1,0x67,0x76,0x6f,0xf2,0xdf,0x6f,0x45,0x55,0xad,0x99,0x05,0x3c,0x15,0xd5,0x84,0xb0,0xb8,0x5b,0x79,0x7e,0x77,0x4d,0x1a,0x9e,0xe8,0xcd,0x08,0x4b,0x10,0xa4,0x6d };
fn id(n: u8) T.Id { return .{n} ** 16; }
fn context() C.Context { return .{ .session_id = id(1), .now_ms = 10, .grant_id = id(2), .grant_revision = 1, .grant_expires_ms = 1000, .grant_current = true }; }
fn admission(n: u8, quote: i64) C.Admission { return .{ .job_id = id(3), .chunk_id = id(n), .entitlement_id = id(n + 32), .grant_id = id(2), .grant_revision = 1, .source_digest = .{5} ** 32, .input_digest = golden, .quote_units = quote }; }
fn attempt(n: u8) C.Attempt { return .{ .id = id(n), .generation = 1, .issued_ms = 10, .deadline_ms = 100, .session_id = id(1) }; }
fn claim(a: C.Admission, lease: C.Attempt) C.Claim { return .{ .job_id = a.job_id, .chunk_id = a.chunk_id, .entitlement_id = a.entitlement_id, .attempt_id = lease.id, .generation = lease.generation, .provider = "fixture-b", .source_digest = a.source_digest, .input_digest = a.input_digest, .quote_units = a.quote_units, .result = 9 }; }
fn equalTotals(s: C.Store, pool: i64, provider: i64, held: i64, postings: usize) !void {
    try std.testing.expectEqual(pool, s.totals.pool); try std.testing.expectEqual(provider, s.totals.provider);
    try std.testing.expectEqual(held, s.totals.held); try std.testing.expectEqual(postings, s.totals.postings);
    try std.testing.expectEqual(@as(i64, 10000), s.totals.pool + s.totals.provider);
    try s.validate();
}
fn ready() !C.Store {
    var store = try C.Store.init(id(1)); const a = admission(4, 100);
    try store.admit(context(), a, &values); try store.lease(context(), a.entitlement_id, attempt(20)); return store;
}

test "contribution literal vector golden and independent arithmetic settle one immutable quote" {
    try std.testing.expectEqualSlices(u8, &golden, &(try T.vectorDigest(&values)));
    var s = try ready(); var expected: i64 = 0; for (values) |v| expected += v;
    var c = claim(admission(4, 100), attempt(20)); c.result = expected;
    const accepted = try s.complete(context(), id(80), c);
    try std.testing.expectEqual(@as(i64, 9), accepted.result);
    try equalTotals(s, 9900, 100, 0, 1);
    const repeated = try s.complete(context(), id(81), c);
    try std.testing.expectEqualSlices(u8, &id(80), &repeated.operation_id);
    try equalTotals(s, 9900, 100, 0, 1);
    try s.admit(context(), admission(4, 100), &values);
    try equalTotals(s, 9900, 100, 0, 1);
}

test "contribution hostile claim fields and same-sum different input never credit" {
    var s = try ready(); const correct = claim(admission(4, 100), attempt(20));
    var cases = [_]C.Claim{correct} ** 10;
    cases[0].job_id = id(90); cases[1].chunk_id = id(90); cases[2].attempt_id = id(90);
    cases[3].generation = 2; cases[4].provider = "fixture-a"; cases[5].source_digest[0] ^= 1;
    cases[6].input_digest = try T.vectorDigest(&.{ 8, -3, 4 }); cases[7].quote_units = 99;
    cases[8].result = 10; cases[9].entitlement_id = id(99);
    for (cases) |bad| {
        if (s.complete(context(), id(80), bad)) |_| return error.UnexpectedAcceptance else |_| {}
        try equalTotals(s, 10000, 0, 100, 0);
    }
    _ = try s.complete(context(), id(80), correct);
    for (cases) |bad| {
        if (s.complete(context(), id(81), bad)) |_| return error.UnexpectedAcceptance else |_| {}
        try equalTotals(s, 9900, 100, 0, 1);
    }
}

test "contribution unknown still-live proof settles but expired unknown never releases" {
    var s = try ready(); const a = admission(4, 100);
    try s.markUnknown(context(), a.entitlement_id);
    try std.testing.expectError(error.UnknownHoldRequired, s.cancel(context(), id(81), a.entitlement_id));
    var late = context(); late.now_ms = 100;
    try std.testing.expectError(error.AttemptExpired, s.complete(late, id(80), claim(a, attempt(20))));
    try equalTotals(s, 10000, 0, 100, 0);
    var changed = attempt(21); changed.generation = 2;
    try std.testing.expectError(error.InvalidAttempt, s.lease(context(), a.entitlement_id, changed));
    var live = try ready(); try live.markUnknown(context(), a.entitlement_id);
    var within = context(); within.now_ms = 50;
    _ = try live.complete(within, id(80), claim(a, attempt(20)));
    try equalTotals(live, 9900, 100, 0, 1);
}

test "contribution authority branch grant session and clock checks precede replay" {
    var s = try ready(); const a = admission(4, 100); const c = claim(a, attempt(20));
    _ = try s.complete(context(), id(80), c);
    var checks = [_]C.Context{context()} ** 6;
    checks[0].branch_id = 3; checks[1].session_id = id(90); checks[2].grant_current = false;
    checks[3].grant_revision = 2; checks[4].now_ms = 1000; checks[5].now_ms = 9;
    const errors = [_]anyerror{ error.ControlBranchRequired, error.WorkQuarantined, error.GrantUnavailable, error.GrantUnavailable, error.GrantUnavailable, error.ClockRollback };
    for (checks, errors) |ctx, expected| {
        try std.testing.expectError(expected, s.complete(ctx, id(81), c));
        try equalTotals(s, 9900, 100, 0, 1);
    }
}

test "contribution independent mixed trace preserves unknown holds and queued cancellation" {
    var s = try C.Store.init(id(1));
    for (0..4) |i| try s.admit(context(), admission(@intCast(4+i), @intCast((i+1)*100)), &values);
    var expected_pool: i64 = 10000; var expected_provider: i64 = 0; var expected_hold: i64 = 1000;
    try equalTotals(s, expected_pool, expected_provider, expected_hold, 0);
    for (0..2) |i| {
        const a = admission(@intCast(4+i), @intCast((i+1)*100)); const l = attempt(@intCast(20+i));
        try s.lease(context(), a.entitlement_id, l);
        _ = try s.complete(context(), id(@intCast(80+i)), claim(a,l));
        expected_pool -= a.quote_units; expected_provider += a.quote_units; expected_hold -= a.quote_units;
        try equalTotals(s, expected_pool, expected_provider, expected_hold, i+1);
    }
    try s.cancel(context(), id(82), admission(6,300).entitlement_id); expected_hold -= 300;
    try s.lease(context(), admission(7,400).entitlement_id, attempt(22));
    try s.markUnknown(context(), admission(7,400).entitlement_id);
    try equalTotals(s, expected_pool, expected_provider, expected_hold, 2);
    try s.cancel(context(), id(83), admission(6,300).entitlement_id);
    try equalTotals(s, 9700, 300, 400, 2);
    // A freely moved aggregate has no pointers into its former address.
    var moved = s; try moved.validate();
    try std.testing.expectEqual(C.Status.unknown, moved.find(admission(7,400).entitlement_id).?.status);
}

test "contribution capacity and pool exhaustion fail before original state changes" {
    var s = try C.Store.init(id(1));
    for (0..10) |i| {
        var a = admission(@intCast(4+i), 1000); a.job_id = id(@intCast(100+i/4));
        try s.admit(context(), a, &values);
    }
    try equalTotals(s, 10000, 0, 10000, 0);
    var excess = admission(14,1); excess.job_id = id(102);
    try std.testing.expectError(error.InsufficientAvailableCredit, s.admit(context(), excess, &values));
    try std.testing.expectEqual(@as(usize,10), s.count); try equalTotals(s,10000,0,10000,0);
    var full = try C.Store.init(id(1));
    for (0..16) |i| { var a = admission(@intCast(4+i),1); a.job_id = id(@intCast(100+i/4)); try full.admit(context(),a,&values); }
    var extra = admission(30,1); extra.job_id = id(120);
    try std.testing.expectError(error.ContributionLimit,full.admit(context(),extra,&values));
    // Exact admission replay remains allowed at the retained entitlement cap.
    var original = admission(4,1); original.job_id = id(100); try full.admit(context(),original,&values);
    try equalTotals(full,10000,0,16,0);
}

test "contribution record decoder validation rejects altered fences totals and orphan status" {
    var s = try ready(); _ = try s.complete(context(),id(80),claim(admission(4,100),attempt(20)));
    var bad = s; bad.totals.provider += 1; try std.testing.expectError(error.InvalidContributionRecord,bad.validate());
    bad = s; bad.entries[0].accepted.?.result = 8; try std.testing.expectError(error.InvalidContributionRecord,bad.validate());
    bad = s; bad.entries[0].accepted.?.admission.quote_units = 99; try std.testing.expectError(error.InvalidContributionRecord,bad.validate());
    bad = s; bad.entries[0].attempt.?.deadline_ms = 10; try std.testing.expectError(error.InvalidContributionRecord,bad.validate());
    bad = s; bad.entries[0].status = .unknown; try std.testing.expectError(error.InvalidContributionRecord,bad.validate());
    bad = s; bad.entries[0].values[0] += 1;
    if (bad.validate()) |_| return error.UnexpectedValidation else |_| {}
    try equalTotals(s,9900,100,0,1);
}

test "contribution quote overflow invalid identities and effect ID conflicts are atomic" {
    var s = try C.Store.init(id(1)); var a = admission(4,0);
    try std.testing.expectError(error.InvalidQuote,s.admit(context(),a,&values));
    a.quote_units = 1001; try std.testing.expectError(error.InvalidQuote,s.admit(context(),a,&values));
    a = admission(4,100); a.entitlement_id = id(0); try std.testing.expectError(error.InvalidIdentity,s.admit(context(),a,&values));
    a = admission(4,100); a.input_digest = try T.vectorDigest(&.{ std.math.maxInt(i64),1 });
    try std.testing.expectError(error.Overflow,s.admit(context(),a,&.{ std.math.maxInt(i64),1 }));
    try std.testing.expectEqual(@as(usize,0),s.count); try equalTotals(s,10000,0,0,0);
    const first = admission(4,100); const second = admission(5,200);
    try s.admit(context(),first,&values); try s.admit(context(),second,&values);
    try s.lease(context(),first.entitlement_id,attempt(20)); try s.lease(context(),second.entitlement_id,attempt(21));
    _ = try s.complete(context(),id(80),claim(first,attempt(20)));
    try std.testing.expectError(error.InvalidContributionRecord,s.complete(context(),id(80),claim(second,attempt(21))));
    try equalTotals(s,9900,100,200,1);
}
