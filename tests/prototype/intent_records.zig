const std = @import("std");
const rural = @import("rural");
const records = rural.intent_records;
const a = std.testing.allocator;
const compass_json =
    \\{"format":"1","id":"11111111111111111111111111111111","owner_id":"fixture-a","context":"garden","revision":"18446744073709551615","disclosure":"shared_fragment","state":"active","priorities":[{"name":"rest","definition":"protect recovery","desired_outcome":"Čakovec","preferred_tradeoff":"less output","hard_boundary":"consent","value":{"kind":"quantitative","amount":"-9223372036854775808","unit":"hours"},"retired":true},{"name":"care","definition":"care","desired_outcome":"","preferred_tradeoff":"","hard_boundary":"consent","value":{"kind":"qualitative","text":"important"},"retired":false}],"signals":[{"source":"journal","observed_at_ms":"18446744073709551615","unit":null,"coverage":"unknown","confidence_per_mille":"1000","kind":"inference","value":{"kind":"unmeasured"}}]}
;
const mandate_json =
    \\{"format":"1","id":"22222222222222222222222222222222","compass_id":"11111111111111111111111111111111","compass_branch":"1","owner_id":"fixture-a","scope_id":"garden","compass_revision":"18446744073709551615","adoption":"explicit_amendment","permitted_evidence":"shared journal","permitted_actions":"prepare","resource_ceiling":"18446744073709551615","expires_at_ms":"18446744073709551615","revision":"7","status":"active","participants":["fixture-a","fixture-b"]}
;

test "format1 roundtrip preserves exact extrema history ordering and owned strings" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const input = try a.dupe(u8, compass_json);
    const c = try records.decodeCompass(aa, input);
    @memset(input, 'x');
    a.free(input);
    try std.testing.expectEqualStrings("Čakovec", c.value.priorities[0].desired_outcome);
    try std.testing.expect(c.value.priorities[0].retired);
    try std.testing.expectEqual(std.math.minInt(i64), c.value.priorities[0].value.quantitative.amount);
    try std.testing.expectEqual(std.math.maxInt(u64), c.value.revision);
    try std.testing.expectEqualStrings(compass_json, try records.encodeCompass(aa, c));
    const m = try records.decodeMandate(aa, mandate_json);
    try std.testing.expectEqualStrings(mandate_json, try records.encodeMandate(aa, m));
    try std.testing.expectEqualStrings("fixture-b", m.value.participants[1]);
    try std.testing.expectEqualStrings("compass/11111111111111111111111111111111", try records.compassKey(aa, c.id));
    try std.testing.expectEqualStrings("control/mandate/22222222222222222222222222222222", try records.mandateKey(aa, m.id));
}
fn altered(aa: std.mem.Allocator, input: []const u8, from: []const u8, to: []const u8) ![]const u8 {
    const index = std.mem.indexOf(u8, input, from) orelse return error.MissingFixtureText;
    return std.mem.concat(aa, u8, &.{ input[0..index], to, input[index + from.len ..] });
}
fn refuses(input: []const u8, is_mandate: bool) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    if (is_mandate) {
        if (records.decodeMandate(arena.allocator(), input)) |_| return error.MalformedAccepted else |_| {}
    } else if (records.decodeCompass(arena.allocator(), input)) |_| return error.MalformedAccepted else |_| {}
}
test "strict format unknown duplicate numeric UTF8 variant and domain inputs fail" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const mutations = [_][2][]const u8{
        .{ "\"format\":\"1\"", "\"format\":\"2\"" },
        .{ "\"format\":\"1\"", "\"format\":\"1\",\"extra\":true" },
        .{ "\"format\":\"1\"", "\"format\":\"1\",\"format\":\"1\"" },
        .{ "\"revision\":\"18446744073709551615\"", "\"revision\":\"0\"" },
        .{ "\"confidence_per_mille\":\"1000\"", "\"confidence_per_mille\":\"1001\"" },
        .{ "\"confidence_per_mille\":\"1000\"", "\"confidence_per_mille\":1000" },
        .{ "\"amount\":\"-9223372036854775808\"", "\"amount\":\"-0\"" },
        .{ "\"amount\":\"-9223372036854775808\"", "\"amount\":\"01\"" },
        .{ "\"amount\":\"-9223372036854775808\"", "\"amount\":\"1e2\"" },
        .{ "\"kind\":\"unmeasured\"", "\"kind\":\"unmeasured\",\"text\":null" },
        .{ "\"kind\":\"quantitative\"", "\"kind\":\"quantitative\",\"text\":\"x\"" },
        .{ "\"name\":\"care\"", "\"name\":\"rest\"" },
        .{ "\"owner_id\":\"fixture-a\"", "\"owner_id\":\"\"" },
        .{ "11111111111111111111111111111111", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
        .{ "protect recovery", "bad\xff" },
    };
    for (mutations) |m| try refuses(try altered(aa, compass_json, m[0], m[1]), false);
    try refuses(try altered(aa, mandate_json, "\"compass_branch\":\"1\"", "\"compass_branch\":\"3\""), true);
    try refuses(try altered(aa, mandate_json, "\"fixture-b\"", "\"fixture-a\""), true);
    try refuses(try altered(aa, mandate_json, "\"revision\":\"7\"", "\"revision\":\"07\""), true);
}
test "encoding validates limits before initialized array slicing and record size" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var c = try records.decodeCompass(aa, compass_json);
    c.value.priority_count = 17;
    try std.testing.expectError(error.IntentRecordLimit, records.encodeCompass(aa, c));
    c.value.priority_count = 2;
    c.value.revision = 0;
    try std.testing.expectError(error.InvalidIntentRecord, records.encodeCompass(aa, c));
    var m = try records.decodeMandate(aa, mandate_json);
    m.value.participant_count = 9;
    try std.testing.expectError(error.IntentRecordLimit, records.encodeMandate(aa, m));
    m.value.participant_count = 2;
    m.compass_branch = 2;
    try std.testing.expectError(error.InvalidIntentRecord, records.encodeMandate(aa, m));
    const oversized = try aa.alloc(u8, records.max_record_bytes + 1);
    @memset(oversized, ' ');
    try std.testing.expectError(error.IntentRecordLimit, records.decodeCompass(aa, oversized));
    c = try records.decodeCompass(aa, compass_json);
    const prose = try aa.alloc(u8, 4096);
    @memset(prose, 'p');
    for (0..16) |i| {
        c.value.priorities[i] = c.value.priorities[0];
        c.value.priorities[i].name = try std.fmt.allocPrint(aa, "p{d}", .{i});
        c.value.priorities[i].definition = prose;
    }
    c.value.priority_count = 16;
    try std.testing.expectError(error.IntentRecordLimit, records.encodeCompass(aa, c));
}
fn allocationScenario(allocator: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const c = try records.decodeCompass(aa, compass_json);
    _ = try records.encodeCompass(aa, c);
    const m = try records.decodeMandate(aa, mandate_json);
    _ = try records.encodeMandate(aa, m);
}
test "caller arena rolls back every codec allocation failure" {
    try std.testing.checkAllAllocationFailures(a, allocationScenario, .{});
}

test "decoded collection and text bounds refuse oversized domains" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    for ([_]struct { field: []const u8, count: usize, mandate: bool }{
        .{ .field = "priorities", .count = 17, .mandate = false },
        .{ .field = "signals", .count = 65, .mandate = false },
        .{ .field = "participants", .count = 9, .mandate = true },
    }) |case| {
        var parsed = try std.json.parseFromSliceLeaky(std.json.Value, aa, if (case.mandate) mandate_json else compass_json, .{});
        var list = &parsed.object.getPtr(case.field).?.array;
        const first = list.items[0];
        while (list.items.len < case.count) try list.append(first);
        const bytes = try std.json.Stringify.valueAlloc(aa, parsed, .{});
        if (case.mandate) try std.testing.expectError(error.IntentRecordLimit, records.decodeMandate(aa, bytes)) else try std.testing.expectError(error.IntentRecordLimit, records.decodeCompass(aa, bytes));
    }
    const identifier = try aa.alloc(u8, 161);
    @memset(identifier, 'i');
    try refuses(try altered(aa, compass_json, "fixture-a", identifier), false);
    const prose = try aa.alloc(u8, 4097);
    @memset(prose, 'p');
    try refuses(try altered(aa, compass_json, "protect recovery", prose), false);
    try refuses(try altered(aa, compass_json, "important", "\\ud800"), false);
}
