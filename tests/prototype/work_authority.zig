const std = @import("std");
const authority = @import("rural").work_authority;

fn grant() authority.Grant {
    return .{
        .id = .{1} ** 16,
        .scope = .{ .store_id = .{2} ** 16, .source_revision = 9, .source_digest = .{3} ** 32,
            .purpose = authority.Purpose.init("synthetic-sum") catch unreachable, .endpoint_id = .{4} ** 16 },
        .resources = .{ .values = 64, .chunks = 4, .attempts = 8, .input_bytes = 512, .output_bytes = 32, .quote_units = 1000 },
        .not_before_ms = 100, .expires_ms = 100000,
    };
}
fn binding(g: authority.Grant) authority.Binding {
    return .{ .grant_id = g.id, .grant_revision = g.revision, .grant_generation = g.generation, .scope = g.scope,
        .resources = .{ .values = 17, .chunks = 2, .attempts = 2, .input_bytes = 136, .output_bytes = 16, .quote_units = 500 } };
}
fn current() authority.Current {
    return .{ .principal = .fixture_a, .session = .{5} ** 16, .creating_session = .{5} ** 16,
        .expected_control_head = 7, .current_control_head = 7, .now_ms = 1000, .record_clock_floor = 900, .runtime_clock_floor = 950 };
}
fn admitted(g: authority.Grant, b: authority.Binding, c: authority.Current) authority.Error!void {
    return authority.checkCurrent(.admission, g, b, c, null);
}

test "grant creation scope, resources and supported placement are literal bounded facts" {
    const g = grant();
    try authority.validateGrant(g);
    try admitted(g, binding(g), current());
    var changed = g;
    changed.id = .{0} ** 16;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
    changed = g; changed.scope.store_id = .{0} ** 16;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
    changed = g; changed.scope.endpoint_id = .{0} ** 16;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
    changed = g; changed.scope.data_branch = 2;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
    changed = g; changed.scope.source_revision = 0;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
    changed = g; changed.issuer = .fixture_b;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
    changed = g; changed.recipient = .other;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
    for ([_]authority.Right{ .gift_access, .sale_use }) |right| {
        changed = g; changed.right = right;
        try std.testing.expectError(error.UnsupportedRight, authority.validateGrant(changed));
    }
    for ([_]authority.Privacy{ .remote_plaintext, .confidential_remote }) |privacy| {
        changed = g; changed.privacy = privacy;
        try std.testing.expectError(error.UnsupportedPrivacy, authority.validateGrant(changed));
    }
    changed = g; changed.role = .relay;
    try std.testing.expectError(error.UnsupportedRole, authority.validateGrant(changed));
    changed = g; changed.training = true;
    try std.testing.expectError(error.UnsupportedReuse, authority.validateGrant(changed));
    changed = g; changed.onward_sharing = true;
    try std.testing.expectError(error.UnsupportedReuse, authority.validateGrant(changed));
    changed = g; changed.persistent_retention = true;
    try std.testing.expectError(error.UnsupportedReuse, authority.validateGrant(changed));
}

test "purpose has owned bytes, occupied-prefix semantics and hostile length/UTF8 refusal" {
    var text = [_]u8{'A', 'B'};
    const p = try authority.Purpose.init(&text);
    text[0] = 'Z';
    try std.testing.expect(p.eql(try authority.Purpose.init("AB")));
    try std.testing.expectError(error.InvalidPurpose, authority.Purpose.init(""));
    try std.testing.expectError(error.InvalidPurpose, authority.Purpose.init("x" ** 81));
    try std.testing.expectError(error.InvalidPurpose, authority.Purpose.init("\xff"));
    try std.testing.expectError(error.InvalidPurpose, authority.Purpose.init("a\nb"));
    var malformed = p; malformed.len = 255;
    try std.testing.expectError(error.InvalidPurpose, malformed.validate());
    try std.testing.expect(!malformed.eql(p));
    malformed = p; malformed.bytes[79] = 255;
    try std.testing.expect(p.eql(malformed)); // Padding is never an authority field.
}

test "exact binding rejects recipient purpose store endpoint revision digest and grant identity substitution" {
    const g = grant(); const original = binding(g); const c = current();
    var b = original; b.recipient = .fixture_a;
    try std.testing.expectError(error.Forbidden, admitted(g, b, c));
    b = original; b.controller = .fixture_b;
    try std.testing.expectError(error.Forbidden, admitted(g, b, c));
    b = original; b.scope.purpose = try authority.Purpose.init("another-purpose");
    try std.testing.expectError(error.BindingMismatch, admitted(g, b, c));
    b = original; b.scope.source_digest[0] ^= 1;
    try std.testing.expectError(error.BindingMismatch, admitted(g, b, c));
    b = original; b.scope.source_revision += 1;
    try std.testing.expectError(error.BindingMismatch, admitted(g, b, c));
    b = original; b.scope.store_id[0] ^= 1;
    try std.testing.expectError(error.BindingMismatch, admitted(g, b, c));
    b = original; b.scope.endpoint_id[0] ^= 1;
    try std.testing.expectError(error.BindingMismatch, admitted(g, b, c));
    b = original; b.scope.data_branch = 3;
    try std.testing.expectError(error.BindingMismatch, admitted(g, b, c));
    b = original; b.grant_id[0] ^= 1;
    try std.testing.expectError(error.RevisionConflict, admitted(g, b, c));
    b = original; b.grant_revision += 1;
    try std.testing.expectError(error.RevisionConflict, admitted(g, b, c));
    b = original; b.grant_generation += 1;
    try std.testing.expectError(error.RevisionConflict, admitted(g, b, c));
    // Policy/operator are closed typed values, not caller strings/enum ordinals.
    try std.testing.expectEqual(.work_test_v1, b.scope.policy);
    try std.testing.expectEqual(.sum_i64_v1, b.scope.operator);
}

test "resource counters reject underreported bytes partition fanout quote and extreme unsigned values" {
    const g = grant(); const original = binding(g); const c = current();
    var b = original; b.resources.values = 65;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.values = std.math.maxInt(u64);
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.chunks = 1;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.input_bytes = 1;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.output_bytes = 8;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.attempts = 1;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.attempts = 5;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.quote_units = 1001;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    b = original; b.resources.quote_units = -1;
    try std.testing.expectError(error.ResourceLimit, admitted(g, b, c));
    var small = g; small.resources.quote_units = 499;
    try std.testing.expectError(error.ResourceLimit, admitted(small, original, c));
}

test "exclusive grant expiry and both clock floors apply even to raw release and replay stage" {
    const g = grant(); const b = binding(g);
    var c = current(); c.record_clock_floor = 0; c.runtime_clock_floor = 0; c.now_ms = 99;
    try std.testing.expectError(error.NotYetValid, admitted(g, b, c));
    c.now_ms = 100;
    try admitted(g, b, c);
    c.now_ms = g.expires_ms - 1;
    try admitted(g, b, c);
    c.now_ms = g.expires_ms;
    try std.testing.expectError(error.Expired, admitted(g, b, c));
    c = current(); c.runtime_clock_floor = c.now_ms + 1;
    try std.testing.expectError(error.ClockRollback, authority.checkCurrent(.release, g, b, c, null));
    c = current(); c.record_clock_floor = c.now_ms + 1;
    try std.testing.expectError(error.ClockRollback, admitted(g, b, c));
    var changed = g; changed.expires_ms = changed.not_before_ms + 3600000;
    try authority.validateGrant(changed);
    changed.expires_ms += 1;
    try std.testing.expectError(error.InvalidGrant, authority.validateGrant(changed));
}

test "current session and control head cannot be restored or supplied by another actor" {
    const g = grant(); const b = binding(g);
    var c = current(); c.session[0] ^= 1;
    try std.testing.expectError(error.Quarantined, admitted(g, b, c));
    c = current(); c.session = .{0} ** 16; c.creating_session = c.session;
    try std.testing.expectError(error.Quarantined, admitted(g, b, c));
    c = current(); c.current_control_head += 1;
    try std.testing.expectError(error.StaleAuthority, admitted(g, b, c));
    c = current(); c.principal = .fixture_b;
    try std.testing.expectError(error.Forbidden, admitted(g, b, c));
    c.principal = .other;
    try std.testing.expectError(error.Forbidden, authority.checkCurrent(.release, g, b, c, null));
}

test "lease deadline equality refuses settlement with no late-result override" {
    const g = grant(); const b = binding(g); var c = current();
    const lease: authority.Lease = .{ .started_ms = 1000, .deadline_ms = 61000 };
    try authority.checkCurrent(.lease, g, b, c, lease);
    c.principal = .fixture_b; c.now_ms = 61000 - 1;
    try authority.checkCurrent(.completion, g, b, c, lease);
    c.now_ms = 61000;
    try std.testing.expectError(error.LeaseExpired, authority.checkCurrent(.completion, g, b, c, lease));
    c = current();
    try std.testing.expectError(error.InvalidDeadline, authority.checkCurrent(.lease, g, b, c, null));
    try std.testing.expectError(error.InvalidDeadline, authority.checkCurrent(.lease, g, b, c, .{ .started_ms = 999, .deadline_ms = 1001 }));
    try std.testing.expectError(error.InvalidDeadline, authority.checkCurrent(.lease, g, b, c, .{ .started_ms = 1000, .deadline_ms = 61001 }));
    try std.testing.expectError(error.InvalidDeadline, authority.checkCurrent(.admission, g, b, c, lease));
    try std.testing.expectError(error.Forbidden, authority.checkCurrent(.completion, g, b, c, lease));
}

test "revocation increments only authority fields and never widens current or historical permission" {
    const g = grant();
    const revoked = try authority.revoke(g, 1);
    var expected = g; expected.status = .revoked; expected.revision = 2; expected.generation = 2;
    try std.testing.expectEqualDeep(expected, revoked);
    try std.testing.expectEqualDeep(revoked, try authority.revoke(revoked, 2));
    try std.testing.expectError(error.RevisionConflict, authority.revoke(revoked, 1));
    try std.testing.expectError(error.RevisionConflict, admitted(revoked, binding(g), current()));
    try std.testing.expectError(error.Revoked, admitted(revoked, binding(revoked), current()));
    var exhausted = g; exhausted.revision = std.math.maxInt(u64);
    try std.testing.expectError(error.Overflow, authority.revoke(exhausted, exhausted.revision));
    exhausted = g; exhausted.generation = std.math.maxInt(u64);
    try std.testing.expectError(error.Overflow, authority.revoke(exhausted, exhausted.revision));
    try std.testing.expectEqual(@as(u64, 1), g.revision);
}
