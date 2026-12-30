const std = @import("std");

const recipe_path = "tests/fixtures/prototype/v1/recipe.json";
const expected_path = "tests/fixtures/prototype/v1/expected.json";

const Answers = struct {
    accepted: u32,
    duplicates: u32,
    rejected: u32,
    signups_a: u32,
    signups_b: u32,
    purchases_a: u32,
    purchases_b: u32,
    revenue_a: i64,
    revenue_b: i64,
    conversion_a: u32,
    conversion_b: u32,
    issuer_balance: i64,
    shared_balance: i64,
};

// This is intentionally not a query implementation. It uses scalar counters and
// fixed fixture cases so production analytics cannot accidentally define its oracle.
fn referenceModel() Answers {
    var signups_a: u32 = 0;
    var signups_b: u32 = 0;
    var purchases_a: u32 = 0;
    var purchases_b: u32 = 0;
    var revenue_a: i64 = 0;
    var revenue_b: i64 = 0;

    var event: u32 = 0;
    while (event < 19_990) : (event += 1) {
        const on_a = event % 2 == 0;
        if (event % 5 == 0) {
            if (on_a) signups_a += 1 else signups_b += 1;
        } else {
            if (on_a) {
                purchases_a += 1;
                revenue_a += 100;
            } else {
                purchases_b += 1;
                revenue_b += 100;
            }
        }
    }

    // Named cases from recipe.json. A correction replaces 100 with 103 rather
    // than adding to it; the deleted 175 never contributes to active totals.
    signups_a += 2; // late signup and the named final signup
    purchases_a += 2; // late purchase and the corrected report
    revenue_a += 125 + 103 - 250;
    purchases_b += 2; // duplicate target accepted once, plus purchase-400
    revenue_b += 100 + 400;

    return .{
        .accepted = 19_999,
        .duplicates = 1,
        .rejected = 1,
        .signups_a = signups_a,
        .signups_b = signups_b,
        .purchases_a = purchases_a,
        .purchases_b = purchases_b,
        .revenue_a = revenue_a,
        .revenue_b = revenue_b,
        .conversion_a = @as(u32, @intCast((@as(u64, purchases_a) * 1_000_000) / signups_a)),
        .conversion_b = @as(u32, @intCast((@as(u64, purchases_b) * 1_000_000) / signups_b)),
        .issuer_balance = 1_000_000 - 250,
        .shared_balance = 250,
    };
}

fn requireContains(haystack: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, haystack, needle) == null) return error.InvalidFixture;
}

fn verifyFiles(allocator: std.mem.Allocator, io: std.Io) !Answers {
    const recipe = try std.Io.Dir.cwd().readFileAlloc(io, recipe_path, allocator, .limited(128 * 1024));
    defer allocator.free(recipe);
    const expected = try std.Io.Dir.cwd().readFileAlloc(io, expected_path, allocator, .limited(128 * 1024));
    defer allocator.free(expected);

    const required_recipe_terms = [_][]const u8{
        "rural-prototype-v1-fixture-seed", "canonical_event_count\": 20000", "island-a", "island-b",
        "project-river", "survey-followup", "compass-ana-v1", "compass-bruno-v1", "mandate-river-v1",
        "TEST_CREDIT", "duplicate-retry", "late-arrival", "report-correction-103", "reversal-250", "delete-175",
    };
    for (required_recipe_terms) |term| try requireContains(recipe, term);

    const answers = referenceModel();
    try std.testing.expectEqual(@as(u32, 2_001), answers.signups_a);
    try std.testing.expectEqual(@as(u32, 1_999), answers.signups_b);
    try std.testing.expectEqual(@as(u32, 7_998), answers.purchases_a);
    try std.testing.expectEqual(@as(u32, 7_998), answers.purchases_b);
    try std.testing.expectEqual(@as(i64, 799_578), answers.revenue_a);
    try std.testing.expectEqual(@as(i64, 800_100), answers.revenue_b);
    try std.testing.expectEqual(@as(u32, 3_997_001), answers.conversion_a);
    try std.testing.expectEqual(@as(u32, 4_001_000), answers.conversion_b);

    var number_buf: [64]u8 = undefined;
    const expected_numbers = [_]i64{ answers.accepted, answers.duplicates, answers.rejected, answers.revenue_a, answers.revenue_b, answers.issuer_balance, answers.shared_balance };
    for (expected_numbers) |number| {
        const rendered = try std.fmt.bufPrint(&number_buf, "{d}", .{number});
        try requireContains(expected, rendered);
    }
    try requireContains(expected, "island_signups_purchases");
    try requireContains(expected, "compatible_conversion_per_million");
    try requireContains(expected, "changes_around_deployment");
    try requireContains(expected, "projects_on_older_governance");
    try requireContains(expected, "revenue_after_refunds_by_asset");
    try requireContains(expected, "\"signups\": 2001");
    try requireContains(expected, "\"signups\": 1999");
    try requireContains(expected, "\"island-a\": 3997001");
    try requireContains(expected, "\"island-b\": 4001000");
    return answers;
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2 or !std.mem.eql(u8, args[1], "--verify")) {
        std.debug.print("usage: fixture_gen --verify\n", .{});
        return error.InvalidArguments;
    }
    const answers = try verifyFiles(init.gpa, init.io);
    var output: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&output, "fixture verified: canonical=20000 accepted={d} revenue_a={d} revenue_b={d}\n", .{ answers.accepted, answers.revenue_a, answers.revenue_b });
    try std.Io.File.stdout().writeStreamingAll(init.io, line);
}

test "reference model fixes all fixture boundary totals" {
    const answers = try verifyFiles(std.testing.allocator, std.testing.io);
    try std.testing.expectEqual(@as(i64, 999_750), answers.issuer_balance);
    try std.testing.expectEqual(@as(i64, 250), answers.shared_balance);
}
