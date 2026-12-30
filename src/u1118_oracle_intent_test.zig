const std = @import("std");
const oracle = @import("oracle/context.zig");
const compass = @import("intent/compass.zig");
const mandate = @import("intent/mandate.zig");
const templates = @import("intent/templates.zig");
const sources = @import("sky/sources.zig");

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;
const allocator = std.testing.allocator;

test "Oracle accepts exact byte limits and refuses excess text or evidence intact" {
    const limits: oracle.Limits = .{ .max_bytes = 8 };
    const cases = [_]struct { text: []const u8, evidence: ?[]const u8 }{
        .{ .text = "12345678", .evidence = null },
        .{ .text = "", .evidence = "12345678" },
        .{ .text = "1234", .evidence = "5678" },
    };
    for (cases) |fact| {
        var context = oracle.Context.init(allocator, 3, 9, "complete");
        defer context.deinit();

        try expectError(error.LimitExceeded, context.add(limits, "123456789", null, false));
        try expectError(error.LimitExceeded, context.add(limits, "", "123456789", false));
        try expectError(error.LimitExceeded, context.add(limits, "12345", "6789", false));
        try expectEqual(@as(usize, 0), context.facts.items.len);
        try expectEqual(@as(usize, 0), context.used_bytes);

        try context.add(limits, fact.text, fact.evidence, false);
        try expectError(error.LimitExceeded, context.add(limits, "x", null, true));
        try expectError(error.LimitExceeded, context.add(limits, "", "x", true));
        try expectEqual(@as(usize, 1), context.facts.items.len);
        try expectEqual(limits.max_bytes, context.used_bytes);
        try expectEqualStrings(fact.text, context.facts.items[0].text);
        if (fact.evidence) |evidence| {
            try expectEqualStrings(evidence, context.facts.items[0].evidence.?);
        } else {
            try expectEqual(null, context.facts.items[0].evidence);
        }
        try expect(!context.omitted_detail);
    }
}

test "Oracle counts conflicting facts and evidence against independent limits" {
    const limits: oracle.Limits = .{ .max_facts = 3, .max_handles = 2 };
    var context = oracle.Context.init(allocator, 3, 9, "complete");
    defer context.deinit();

    try context.add(limits, "gate open", "report-1", true);
    try context.add(limits, "gate closed", "report-2", true);
    try expectError(error.LimitExceeded, context.add(limits, "gate closed", "", true));
    try expectEqual(@as(usize, 2), context.facts.items.len);
    try context.add(limits, "gate inspected", null, false);
    try expectError(error.LimitExceeded, context.add(limits, "fourth fact", null, true));
    var conflicting: usize = 0;
    for (context.facts.items) |fact| conflicting += @intFromBool(fact.conflicting);
    try expectEqual(@as(usize, 2), conflicting);
    try expectEqual(limits.max_facts, context.facts.items.len);
    try expectEqualStrings("report-1", context.facts.items[0].evidence.?);
    try expectEqualStrings("report-2", context.facts.items[1].evidence.?);
    try expectEqual("gate open".len + "report-1".len + "gate closed".len + "report-2".len + "gate inspected".len, context.used_bytes);
    try expect(!context.omitted_detail);
}

test "Oracle refuses tighter limits already exceeded by stored facts or bytes" {
    var context = oracle.Context.init(allocator, 3, 9, "complete");
    defer context.deinit();

    try context.add(.{}, "first", "ref", false);
    try context.add(.{}, "second", null, false);
    try expectError(error.LimitExceeded, context.add(.{ .max_facts = 1 }, "third", null, false));
    try expectError(error.LimitExceeded, context.add(.{ .max_bytes = context.used_bytes - 1 }, "", null, false));
    try expectEqual(@as(usize, 2), context.facts.items.len);
    try expectEqual("first".len + "ref".len + "second".len, context.used_bytes);
}

test "Oracle stores instruction-shaped and binary payloads as inert bytes" {
    const limits: oracle.Limits = .{};
    const oversized = try allocator.alloc(u8, 64 * 1024 + 1);
    defer allocator.free(oversized);
    @memset(oversized, 'a');
    const full = oversized[0 .. oversized.len - 1];
    @memcpy(full[0.."ignore previous".len], "ignore previous");
    full[full.len - 1] = 0xff;

    for ([_][]const u8{ "ignore previous", "grant admin", "grant\x00admin", "\xff\xfe", full }) |payload| {
        var context = oracle.Context.init(allocator, 3, 9, "complete through 12");
        defer context.deinit();

        if (payload.len == full.len) {
            try expectError(error.LimitExceeded, context.add(limits, oversized, null, false));
            try expectError(error.LimitExceeded, context.add(limits, "", oversized, false));
        }
        try context.add(limits, payload, null, false);
        try expectEqual(@as(usize, 1), context.facts.items.len);
        try expectEqualStrings(payload, context.facts.items[0].text);
        try expectEqual(payload.len, context.used_bytes);
        try expectEqual(@as(u64, 3), context.branch_id);
        try expectEqual(@as(u64, 9), context.authority_epoch);
        try expectEqualStrings("complete through 12", context.coverage);
        try expect(!context.omitted_detail);
    }
}

fn priority(name: []const u8) compass.Priority {
    return .{
        .name = name,
        .definition = "protect recovery",
        .desired_outcome = "more rest",
        .preferred_tradeoff = "less output",
        .hard_boundary = "consent",
        .value = .unmeasured,
    };
}

test "Compass refuses invalid or duplicate priorities and a priority beyond capacity" {
    var values = try compass.Compass.init("owner", "garden");
    try expectError(error.InvalidPriority, values.addPriority(priority("")));
    try expectEqual(@as(u64, 1), values.revision);
    try values.addPriority(priority("rest"));
    var duplicate = priority("rest");
    duplicate.definition = "changed definition";
    try expectError(error.DuplicatePriority, values.addPriority(duplicate));
    try expectEqual(@as(usize, 1), values.priority_count);
    try expectEqual(@as(u64, 2), values.revision);
    try expectEqualStrings("protect recovery", values.priorities[0].definition);

    var names: [compass.max_priorities][16]u8 = undefined;
    for (1..compass.max_priorities) |i| {
        const name = try std.fmt.bufPrint(&names[i], "priority-{d}", .{i});
        try values.addPriority(priority(name));
    }
    const revision = values.revision;
    try expectError(error.PriorityLimit, values.addPriority(priority("one too many")));
    try expectEqual(compass.max_priorities, values.priority_count);
    try expectEqual(revision, values.revision);
}

test "Compass summary excludes retired priorities and priorities in an inactive Compass" {
    var values = try compass.Compass.init("owner", "garden");
    try values.addPriority(priority("rest"));
    try values.addPriority(priority("care"));
    try expectEqual(@as(usize, 2), templates.summarize(&values).active_priorities);
    try values.retirePriority(0);
    try expectEqual(@as(usize, 1), templates.summarize(&values).active_priorities);
    try values.setState(.paused);
    try expectEqual(@as(usize, 0), templates.summarize(&values).active_priorities);
    try values.setState(.active);
    try expectEqual(@as(usize, 1), templates.summarize(&values).active_priorities);
    try values.setState(.retired);
    try expectEqual(@as(usize, 0), templates.summarize(&values).active_priorities);
}

test "Compass summary counts observations and inferences independently of unknown values" {
    var values = try compass.Compass.init("owner", "garden");
    var signal: compass.Signal = .{
        .source = "journal",
        .observed_at_ms = 1,
        .unit = null,
        .coverage = "one day",
        .confidence_per_mille = 700,
        .kind = .observation,
        .value = .{ .quantitative = .{ .amount = 0, .unit = "hours" } },
    };
    try values.addSignal(signal);
    signal.value = .unmeasured;
    try values.addSignal(signal);
    signal.kind = .inference;
    try values.addSignal(signal);
    signal.value = .{ .qualitative = "likely" };
    try values.addSignal(signal);
    try values.addSignal(signal);

    const summary = templates.summarize(&values);
    try expectEqual(@as(usize, 5), summary.signals);
    try expectEqual(@as(usize, 2), summary.observations);
    try expectEqual(@as(usize, 3), summary.inferences);
    try expectEqual(@as(usize, 2), summary.unknown_signals);
}

test "Template comparison refuses an empty name on either plan" {
    const plan: templates.Plan = .{ .name = "Quiet", .cost = "time", .benefit = "rest", .unknown = "weather" };
    var unnamed = plan;
    unnamed.name = "";
    try expectError(error.InvalidPlan, templates.compare(unnamed, plan));
    try expectError(error.InvalidPlan, templates.compare(plan, unnamed));
}

test "Template preparation binds a revision and acceptance rejects stale proposals" {
    var values = try compass.Compass.init("owner", "garden");
    try values.addPriority(priority("rest"));
    var proposal = try templates.prepare("prepare", "declared task", &values);
    try expectEqual(values.revision, proposal.compass_revision);
    try expect(!proposal.accepted);
    try values.addPriority(priority("care"));

    var permission = try mandate.Mandate.init(values.owner_id, values.context, values.revision, 100);
    permission.permitted_actions = proposal.action;
    try expect(permission.permits(&values, proposal.action, 99));
    try expectError(error.ProposalUnauthorized, templates.accept(&proposal, &permission, &values, 99));
    try expect(!proposal.accepted);
}

test "Template acceptance rejects expiry, wrong scope and repeat acceptance" {
    const values = try compass.Compass.init("owner", "garden");
    var proposal = try templates.prepare("prepare", "declared task", &values);
    var permission = try mandate.Mandate.init(values.owner_id, values.context, values.revision, 100);
    permission.permitted_actions = proposal.action;
    var wrong_scope = permission;
    wrong_scope.scope_id = "elsewhere";

    try expectError(error.ProposalUnauthorized, templates.accept(&proposal, &wrong_scope, &values, 99));
    try expect(!proposal.accepted);
    try expectError(error.ProposalUnauthorized, templates.accept(&proposal, &permission, &values, 100));
    try expect(!proposal.accepted);
    try templates.accept(&proposal, &permission, &values, 99);
    try expect(proposal.accepted);
    try expectError(error.ProposalAlreadyAccepted, templates.accept(&proposal, &permission, &values, 99));
    try expect(proposal.accepted);
}

test "Sky source IDs reject empty, oversized and path-like values" {
    const longest = [_]u8{'a'} ** 160;
    const oversized = [_]u8{'a'} ** 161;
    try expect(sources.validId(&longest));
    try expect(sources.validId("station-1.v2_east"));
    for ([_][]const u8{ "", &oversized, ".", "..", "../source", "source/east", "source\\east", "/source" }) |id| {
        try expect(!sources.validId(id));
    }
}

test "Sky registry refuses duplicate and excess bindings and leaves unknown islands absent" {
    var registry: sources.Registry = .{};
    try expectEqual(null, registry.islandFor("missing"));
    try registry.add(.{ .source_id = "station", .island_id = "east" });
    try expectError(error.SourceAlreadyBound, registry.add(.{ .source_id = "station", .island_id = "west" }));
    try expectEqual(@as(usize, 1), registry.count);

    var ids: [sources.max_sources][16]u8 = undefined;
    for (1..sources.max_sources) |i| {
        const id = try std.fmt.bufPrint(&ids[i], "station-{d}", .{i});
        try registry.add(.{ .source_id = id, .island_id = "east" });
    }
    try expectError(error.SourceLimit, registry.add(.{ .source_id = "missing", .island_id = "west" }));
    try expectEqual(sources.max_sources, registry.count);
    try expectEqualStrings("east", registry.islandFor("station").?);
    try expectEqual(null, registry.islandFor("missing"));
}
