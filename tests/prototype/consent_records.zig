const std = @import("std");
const rural = @import("rural");
const consent = rural.intent_consent;
const records = rural.intent_records;
fn sample() !consent.Record {
    var value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    value.permitted_actions = "test_credit_transfer";
    value.permitted_evidence = "compass_summary";
    value.resource_ceiling = 800;
    value.participants[0] = "fixture-a";
    value.participant_count = 1;
    return .{ .kind = .shared, .mandate = .{ .id = .{1} ** 16, .compass_id = .{2} ** 16, .value = value } };
}
test "consent wrapper roundtrip owns bytes and standalone inner records are not outer consent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const original = try sample();
    const encoded = try consent.encode(a, original);
    const decoded = try consent.decode(a, encoded);
    try std.testing.expectEqualStrings(encoded, try consent.encode(a, decoded));
    try std.testing.expect(!consent.complete(decoded));
    const legacy = try records.encodeMandate(a, original.mandate);
    try std.testing.expectError(error.UnsupportedConsentFormat, consent.decode(a, legacy));
    try std.testing.expectError(error.UnsupportedConsentFormat, consent.decodeCatalog(a, legacy));
    try std.testing.expectEqual(original.mandate.id, (try consent.decodeCatalog(a, encoded)).id);
    @memset(encoded, 'x');
    try std.testing.expectEqualStrings("fixture-a", decoded.mandate.value.owner_id);
}
test "complete consent requires current identity revision expiry and disclosure" {
    var record = try sample();
    var c = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    c.disclosure = .shared_fragment;
    try std.testing.expect(!consent.eligible(record, &c, 99));
    try record.mandate.value.addParticipant("fixture-b");
    try std.testing.expect(consent.complete(record));
    try std.testing.expect(consent.eligible(record, &c, 99));
    try std.testing.expect(!consent.eligible(record, &c, 100));
    c.disclosure = .private;
    try std.testing.expect(!consent.eligible(record, &c, 99));
    c.disclosure = .shared_fragment;
    c.owner_id = "fixture-b";
    try std.testing.expect(!consent.eligible(record, &c, 99));
    c.owner_id = "fixture-a";
    c.revision = 2;
    try std.testing.expect(!consent.eligible(record, &c, 99));
    try std.testing.expect(!consent.rosterAllows(record, "owner"));
    try std.testing.expect(!consent.hasConsent(record, "owner"));
}
test "strict wrappers reject unknown duplicate roster terms and unsafe nested values" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const encoded = try consent.encode(a, try sample());
    for ([_][2][]const u8{
        .{ "\"format\":\"2\"", "\"format\":\"9\"" },
        .{ "\"format\":\"2\"", "\"format\":\"2\",\"extra\":true" },
        .{ "\"format\":\"2\"", "\"format\":\"2\",\"format\":\"2\"" },
        .{ "self-consent/1", "self-consent/2" },
        .{ "test_credit_transfer", "transfer" },
        .{ "compass_summary", "anything" },
        .{ "\"resource_ceiling\":\"800\"", "\"resource_ceiling\":\"0\"" },
        .{ "\"participants\":[\"fixture-a\"]", "\"participants\":[\"owner\"]" },
        .{ "\"participants\":[\"fixture-a\"]", "\"participants\":[\"fixture-a\",\"fixture-a\"]" },
        .{ "shared-project", "elsewhere" },
        .{ "fixture-a", "bad\xff" },
        .{ "\"participants\":[\"fixture-a\"]", "\"participants\":[[[[[[[[[[[[]]]]]]]]]]]]" },
    }) |change| {
        const changed = try std.mem.replaceOwned(u8, a, encoded, change[0], change[1]);
        if (consent.decode(a, changed)) |_| return error.InvalidAccepted else |_| {}
    }
    var personal = try sample();
    personal.kind = .personal;
    try std.testing.expect(consent.complete(personal));
    try personal.mandate.value.addParticipant("fixture-b");
    try std.testing.expectError(error.InvalidConsentRecord, consent.encode(a, personal));
    personal.mandate.value.participant_count = 9;
    try std.testing.expectError(error.InvalidConsentRecord, consent.encode(a, personal));
    const too_big = try a.alloc(u8, records.max_record_bytes + 1);
    @memset(too_big, ' ');
    try std.testing.expectError(error.IntentRecordLimit, consent.decode(a, too_big));
}
fn allocations(a: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const bytes = try consent.encode(aa, try sample());
    _ = try consent.decode(aa, bytes);
    _ = try consent.decodeCatalog(aa, bytes);
}
test "consent caller arena rolls back every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocations, .{});
}

test "task consent is a distinct format without wallet authority" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var r = try sample();
    r.mandate.value.permitted_actions = "local_task_create";
    r.mandate.value.resource_ceiling = 64;
    const raw = try consent.encode(a, r);
    const decoded = try consent.decode(a, raw);
    try std.testing.expect(std.mem.indexOf(u8, raw, "\"format\":\"3\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "self-consent/task/1") != null);
    var c = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    c.disclosure = .shared_fragment;
    try std.testing.expect(!consent.eligible(decoded, &c, 1));
    const wrong = try std.mem.replaceOwned(u8, a, raw, "\"format\":\"3\"", "\"format\":\"2\"");
    try std.testing.expectError(error.InvalidConsentRecord, consent.decode(a, wrong));
}

test "task usability allows consent gathering but rejects stale foreign and wallet action" {
    var r = try sample();
    r.mandate.value.permitted_actions = "local_task_create";
    r.mandate.value.resource_ceiling = 64;
    var c = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    c.disclosure = .shared_fragment;
    try std.testing.expect(consent.usable(r, &c, 99, "local_task_create"));
    try std.testing.expect(!consent.eligibleAction(r, &c, 99, "local_task_create"));
    try r.mandate.value.addParticipant("fixture-b");
    try std.testing.expect(consent.eligibleAction(r, &c, 99, "local_task_create"));
    try std.testing.expect(!consent.eligible(r, &c, 99));
    try std.testing.expect(!consent.usable(r, &c, 100, "local_task_create"));
    try std.testing.expect(!consent.usable(r, &c, 1, "test_credit_transfer"));
    c.disclosure = .private;
    try std.testing.expect(!consent.usable(r, &c, 1, "local_task_create"));
    c.disclosure = .shared_fragment;
    c.revision = 2;
    try std.testing.expect(!consent.usable(r, &c, 1, "local_task_create"));
    c.revision = 1;
    c.owner_id = "fixture-b";
    try std.testing.expect(!consent.usable(r, &c, 1, "local_task_create"));
    c.owner_id = "fixture-a";
    r.mandate.value.resource_ceiling = 65;
    try std.testing.expect(!consent.usable(r, &c, 1, "local_task_create"));
}
fn taskAlloc(a: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var r = try sample();
    r.mandate.value.permitted_actions = "local_task_create";
    r.mandate.value.resource_ceiling = 1;
    const decoded = try consent.decode(aa, try consent.encode(aa, r));
    try std.testing.expectEqualStrings("local_task_create", decoded.mandate.value.permitted_actions);
}
test "task consent allocation rollback" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, taskAlloc, .{});
}


test "standalone mandate outer edition refuses catalog consent decoding" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const original = try sample();
    const standalone = try records.encodeMandate(a, original.mandate);
    const before = try a.dupe(u8, standalone);
    try std.testing.expectError(error.UnsupportedConsentFormat, consent.decodeCatalog(a, standalone));
    try std.testing.expectEqualSlices(u8, before, standalone);
    // The same format-1 bytes remain the current wrapper's inner domain record.
    try std.testing.expectEqual(original.mandate.id, (try records.decodeMandate(a, standalone)).id);
    for ([_][]const u8{ "test_credit_transfer", "local_task_create" }) |action| {
        var current = original;
        current.mandate.value.permitted_actions = action;
        if (std.mem.eql(u8, action, "local_task_create")) current.mandate.value.resource_ceiling = 1;
        const wrapped = try consent.encode(a, current);
        try std.testing.expectEqual(current.mandate.id, (try consent.decodeCatalog(a, wrapped)).id);
        const decoded = try consent.decode(a, wrapped);
        try std.testing.expectEqualStrings(action, decoded.mandate.value.permitted_actions);
        try std.testing.expect(!consent.complete(decoded));
    }
}
