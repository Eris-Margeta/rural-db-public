const std = @import("std");
const rural = @import("rural");
const profile = rural.cell_profile;
const a = std.testing.allocator;

fn limits() rural.state_engine.Limits {
    return .{ .max_mutations = 16, .max_key_bytes = 256, .max_value_bytes = 4096,
        .max_request_bytes = 8192, .max_records_per_branch = 32, .max_branches = 4, .max_receipts = 1024 };
}
fn descriptor() profile.Descriptor {
    return .{ .cell_id = .{7} ** 16, .backing_kind = .native_local, .durability = .journal_synced,
        .catalog_version = 1, .authority_epoch = 3, .limits = limits() };
}
fn runtime(d: profile.Descriptor) profile.Runtime {
    return .{ .cell_id = d.cell_id, .backing_kind = d.backing_kind, .catalog_version = d.catalog_version,
        .authority_epoch = d.authority_epoch, .limits = d.limits };
}
fn field(value: std.json.Value, key: []const u8) ![]const u8 {
    const v = value.object.get(key) orelse return error.MissingFixtureField;
    if (v != .string) return error.InvalidFixtureField;
    return v.string;
}
fn is(id: []const u8, name: []const u8) bool { return std.mem.eql(u8, id, name); }
fn checkProfile(case: std.json.Value, id: []const u8, expected: []const u8) !void {
    var d = descriptor();
    var r = runtime(d);
    if (is(id, "ram") or is(id, "browser") or is(id, "ram_journal")) {
        d.backing_kind = if (is(id, "browser")) .browser_memory else .ram_ephemeral;
        d.durability = .ephemeral;
        d.limits.max_receipts = 32;
        r = runtime(d);
    }
    if (is(id, "native")) d.limits.max_mutations = 8
    else if (is(id, "unknown_version")) d.version = 2
    else if (is(id, "zero_identity")) d.cell_id = .{0} ** 16
    else if (is(id, "different_identity")) d.cell_id = .{8} ** 16
    else if (is(id, "zero_authority_epoch")) d.authority_epoch = 0
    else if (is(id, "different_catalog")) d.catalog_version = 2
    else if (is(id, "replicated")) d.backing_kind = .replicated_group
    else if (is(id, "offline")) d.backing_kind = .offline_peer
    else if (is(id, "group_scope")) d.publication_scope = .coordinated_group
    else if (is(id, "native_ephemeral")) d.durability = .ephemeral
    else if (is(id, "ram_journal")) d.durability = .journal_synced
    else if (is(id, "below_native_receipt_min")) d.limits.max_receipts = 1023
    else if (is(id, "zero_budget")) d.limits.max_mutations = 0
    else if (is(id, "above_runtime_budget")) d.limits.max_value_bytes = r.limits.max_value_bytes + 1
    else if (is(id, "above_native_receipt_cap")) {
        d.limits.max_receipts = 1_000_001;
        r.limits.max_receipts = 1_000_001;
    } else if (std.mem.startsWith(u8, id, "future_")) d.value_contract = try field(case, "tag")
    else if (!is(id, "ram") and !is(id, "browser")) return error.UnrecognizedFixtureCase;

    // The fixture declares expected outcomes independently of validator errors.
    const result = profile.validate(d, r);
    if (result) |accepted| {
        try std.testing.expectEqualStrings(expected, @tagName(accepted.durability));
        try std.testing.expectEqual(profile.Availability.local_owner_only, accepted.availability);
    } else |err| try std.testing.expectEqualStrings(expected, @errorName(err));
}
fn checkValue(case: std.json.Value, id: []const u8, expected: []const u8) !void {
    if (is(id, "missing_required") or is(id, "null_forbidden") or is(id, "null_allowed")) {
        const parsed = try std.json.parseFromSlice(std.json.Value, a, try field(case, "body"), .{});
        defer parsed.deinit();
        const definition: rural.document_schema.Definition = .{ .id = "fixture.value", .version = 1,
            .fields = &.{.{ .name = "value", .primitive = .integer, .required = true, .nullable = is(id, "null_allowed") }} };
        if (rural.document_schema.validate(definition, parsed.value)) |_| {
            try std.testing.expectEqualStrings("present_null", expected);
            try std.testing.expect(parsed.value.object.get("value").? == .null);
        } else |err| try std.testing.expectEqualStrings(expected, @errorName(err));
    } else if (is(id, "i64_min") or is(id, "i64_max") or is(id, "i64_overflow")) {
        if (rural.product_wire.parseSignedInteger(try field(case, "token"))) |value| {
            const literal: i64 = if (is(expected, "i64_min")) -9223372036854775808 else if (is(expected, "i64_max")) 9223372036854775807 else return error.InvalidFixtureExpectation;
            try std.testing.expectEqual(literal, value);
        } else |err| try std.testing.expectEqualStrings(expected, @errorName(err));
    } else if (is(id, "u64_max_distinct")) {
        try std.testing.expectEqualStrings("unsigned_exact_signed_distinct", expected);
        const bytes = [_]u8{1,2,255,255,255,255,255,255,255,255};
        const value = try rural.numeric_kv.decode(&bytes);
        try std.testing.expectEqual(@as(u64, 18446744073709551615), value.unsigned);
        try std.testing.expectEqualSlices(u8, &bytes, &rural.numeric_kv.encode(value));
        try std.testing.expect(!rural.numeric_kv.equal(.{ .signed = 0 }, .{ .unsigned = 0 }));
    } else if (is(id, "bytewise_no_normalization")) {
        try std.testing.expectEqualStrings("left_greater_distinct", expected);
        const left = try field(case, "left");
        const right = try field(case, "right");
        try std.testing.expect(!std.mem.eql(u8, left, right));
        try std.testing.expectEqual(std.math.Order.gt, std.mem.order(u8, left, right));
    } else return error.UnrecognizedFixtureCase;
}

test "cell profile frozen tiny oracle admits exact local profiles and refuses stronger claims" {
    const fixture = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "tests/fixtures/prototype/v1/cell-profile-values.json", a, .limited(64 * 1024));
    defer a.free(fixture);
    try std.testing.expect(fixture.len <= 64 * 1024);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, fixture, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("fixture_version").?.integer);
    const cases = parsed.value.object.get("cases").?.array.items;
    try std.testing.expectEqual(@as(usize, 32), cases.len);
    for (cases) |case| {
        const id = try field(case, "id");
        const expected = try field(case, "expected");
        if (case.object.contains("body") or case.object.contains("token") or is(id, "u64_max_distinct") or is(id, "bytewise_no_normalization"))
            try checkValue(case, id, expected)
        else
            try checkProfile(case, id, expected);
    }
}
