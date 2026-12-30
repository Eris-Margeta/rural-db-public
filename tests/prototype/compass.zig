const std = @import("std");
const rural = @import("rural");
const compass = rural.intent_compass;
const mandate = rural.intent_mandate;
const templates = rural.intent_templates;

test "mandate permits only its exact nonempty action identifier" {
    const values = try compass.Compass.init("owner", "garden");
    var permission = try mandate.Mandate.init("owner", "garden", values.revision, 100);
    permission.permitted_actions = "prepare";
    try std.testing.expect(permission.permits(&values, "prepare", 99));
    for ([_][]const u8{ "", "prep", "pare", "prepare-more", "*" }) |action|
        try std.testing.expect(!permission.permits(&values, action, 99));
    permission.permitted_actions = "";
    try std.testing.expect(!permission.permits(&values, "", 99));
}

test "mandate binds equal-revision Compass owner and context" {
    const other_owner = try compass.Compass.init("other", "garden");
    const other_context = try compass.Compass.init("owner", "elsewhere");
    var permission = try mandate.Mandate.init("owner", "garden", 1, 100);
    permission.permitted_actions = "prepare";
    try std.testing.expect(!permission.permits(&other_owner, "prepare", 1));
    try std.testing.expect(!permission.permits(&other_context, "prepare", 1));
    var proposal = try templates.prepare("prepare", "wrong scope", &other_context);
    try std.testing.expectError(error.ProposalUnauthorized, templates.accept(&proposal, &permission, &other_context, 1));
    try std.testing.expect(!proposal.accepted);
}

test "mandate expiry is an exclusive deadline for proposal acceptance" {
    const values = try compass.Compass.init("owner", "garden");
    var permission = try mandate.Mandate.init("owner", "garden", values.revision, 100);
    permission.permitted_actions = "prepare";
    try std.testing.expect(permission.permits(&values, "prepare", 99));
    try std.testing.expect(!permission.permits(&values, "prepare", 100));
    try std.testing.expect(!permission.permits(&values, "prepare", 101));
    var proposal = try templates.prepare("prepare", "expired", &values);
    try std.testing.expectError(error.ProposalUnauthorized, templates.accept(&proposal, &permission, &values, 100));
    try std.testing.expect(!proposal.accepted);
}

test "Compass retains qualitative and unknown evidence without granting authority" {
    var values = try compass.Compass.init("owner", "garden");
    try values.addPriority(.{ .name = "rest", .definition = "protect recovery", .desired_outcome = "more rest", .preferred_tradeoff = "less output", .hard_boundary = "no night work", .value = .{ .qualitative = "important" } });
    try values.addSignal(.{ .source = "journal", .observed_at_ms = 1, .unit = null, .coverage = "one day", .confidence_per_mille = 400, .kind = .inference, .value = .unmeasured });
    const summary = templates.summarize(&values);
    try std.testing.expectEqual(@as(usize, 1), summary.unknown_signals);
    var permission = try mandate.Mandate.init("owner", "garden", values.revision, 100);
    permission.permitted_actions = "prepare";
    try std.testing.expect(!permission.permits(&values, "publish", 1));
}

test "amendment and retirement revalidate queued proposal dispatch" {
    var values = try compass.Compass.init("owner", "shared-project");
    try values.addPriority(.{ .name = "care", .definition = "care", .desired_outcome = "care", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .{ .quantitative = .{ .amount = 2, .unit = "hours" } } });
    var permission = try mandate.Mandate.init("owner", "shared-project", values.revision, 100);
    permission.permitted_actions = "prepare";
    try permission.addParticipant("fixture-a");
    try permission.addParticipant("fixture-b");
    var proposal = try templates.prepare("prepare", "declared task", &values);
    try templates.accept(&proposal, &permission, &values, 1);
    try std.testing.expect(proposal.accepted);
    try values.setState(.retired);
    var queued = try templates.prepare("prepare", "blocked", &.{ .owner_id = "owner", .context = "shared-project" });
    try std.testing.expectError(error.ProposalUnauthorized, templates.accept(&queued, &permission, &values, 1));
    try permission.exit("fixture-a");
    try std.testing.expectEqual(@as(usize, 1), permission.participant_count);
}

test "comparison preserves separate plan dimensions" {
    const left: templates.Plan = .{ .name = "Quiet", .cost = "two hours", .benefit = "quiet", .unknown = "weather" };
    const right: templates.Plan = .{ .name = "Fast", .cost = "one hour", .benefit = "speed", .unknown = "quality" };
    const plans = try templates.compare(left, right);
    try std.testing.expectEqualStrings("Quiet", plans[0].name);
    try std.testing.expectEqualStrings("quiet", plans[0].benefit);
    try std.testing.expectEqualStrings("quality", plans[1].unknown);
}

test "Compass presentation marks exact expiry unavailable" {
    const values = try compass.Compass.init("owner", "garden");
    var permission = try mandate.Mandate.init("owner", "garden", 1, 100);
    permission.permitted_actions = "prepare";
    try std.testing.expectEqual(@as(?bool, true), rural.visual_compass.build(&values, false, &permission, 99).mandate_current);
    try std.testing.expectEqual(@as(?bool, false), rural.visual_compass.build(&values, false, &permission, 100).mandate_current);
}

test "Compass presentation rejects foreign equal-revision identity" {
    var permission = try mandate.Mandate.init("owner", "garden", 1, 100);
    permission.permitted_actions = "prepare";
    for ([_]compass.Compass{ try compass.Compass.init("other", "garden"), try compass.Compass.init("owner", "other") }) |values|
        try std.testing.expectEqual(@as(?bool, false), rural.visual_compass.build(&values, false, &permission, 99).mandate_current);
}

test "Compass presentation preserves unavailable and private states" {
    var values = try compass.Compass.init("owner", "garden");
    var permission = try mandate.Mandate.init("owner", "garden", 1, 100);
    try std.testing.expectEqual(@as(?bool, false), rural.visual_compass.build(&values, false, &permission, 1).mandate_current);
    permission.permitted_actions = "prepare";
    const hidden = rural.visual_compass.build(&values, true, &permission, 1);
    try std.testing.expectEqualStrings("", hidden.owner_id);
    try std.testing.expectEqual(@as(?bool, false), hidden.mandate_current);
    permission.status = .retired;
    try std.testing.expectEqual(@as(?bool, false), rural.visual_compass.build(&values, false, &permission, 1).mandate_current);
    permission.status = .active;
    try values.setState(.paused);
    try std.testing.expectEqual(@as(?bool, false), rural.visual_compass.build(&values, false, &permission, 1).mandate_current);
    try std.testing.expectEqual(@as(?bool, null), rural.visual_compass.build(&values, false, null, 1).mandate_current);
}

test "same mandate amendment leaves revision unchanged" {
    var item = try mandate.Mandate.init("owner", "scope", 1, 100);
    try item.amend(2);
    const before = item.revision;
    try item.amend(2);
    try std.testing.expectEqual(before, item.revision);
}

test "Compass overflow refuses state change without effects" {
    var item = try compass.Compass.init("owner", "scope");
    item.revision = std.math.maxInt(u64);
    try std.testing.expectError(error.RevisionOverflow, item.setState(.paused));
    try std.testing.expectEqual(compass.State.active, item.state);
    try std.testing.expectEqual(std.math.maxInt(u64), item.revision);
}

fn priority() compass.Priority {
    return .{ .name = "care", .definition = "rest", .desired_outcome = "recovery", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured };
}

test "priority replacement preserves name and retirement retains historical bytes" {
    var item = try compass.Compass.init("owner", "scope");
    try item.addPriority(priority());
    var updated = priority();
    updated.value = .{ .qualitative = "important" };
    try item.replacePriority(0, updated);
    const revision = item.revision;
    var copied: [9]u8 = "important".*;
    updated.value = .{ .qualitative = &copied };
    try item.replacePriority(0, updated);
    try std.testing.expectEqual(revision, item.revision);
    updated.name = "changed";
    try std.testing.expectError(error.InvalidPriority, item.replacePriority(0, updated));
    try item.retirePriority(0);
    const retired_revision = item.revision;
    try item.retirePriority(0);
    try std.testing.expectEqual(retired_revision, item.revision);
    try std.testing.expectEqualStrings("important", item.priorities[0].value.qualitative);
    try std.testing.expectEqual(@as(usize, 1), item.priority_count);
    try std.testing.expectEqual(@as(usize, 0), templates.summarize(&item).active_priorities);
    try std.testing.expectError(error.PriorityRetired, item.replacePriority(0, priority()));
}

test "all semantic mutation overflow paths preserve initialized state" {
    var c = try compass.Compass.init("owner", "scope");
    try c.addPriority(priority());
    c.revision = std.math.maxInt(u64);
    var other = priority();
    other.name = "other";
    try std.testing.expectError(error.RevisionOverflow, c.addPriority(other));
    try std.testing.expectEqual(@as(usize, 1), c.priority_count);
    try std.testing.expectError(error.RevisionOverflow, c.addSignal(.{ .source = "s", .observed_at_ms = 1, .unit = null, .coverage = "c", .confidence_per_mille = 1, .kind = .observation, .value = .unmeasured }));
    try std.testing.expectEqual(@as(usize, 0), c.signal_count);
    other = priority();
    other.definition = "changed";
    try std.testing.expectError(error.RevisionOverflow, c.replacePriority(0, other));
    try std.testing.expectEqualStrings("rest", c.priorities[0].definition);
    try std.testing.expectError(error.RevisionOverflow, c.retirePriority(0));
    try std.testing.expect(!c.priorities[0].retired);
    try c.replacePriority(0, priority());
    try c.setState(.active);
    var m = try mandate.Mandate.init("owner", "scope", 1, 100);
    try m.addParticipant("one");
    m.revision = std.math.maxInt(u64);
    try std.testing.expectError(error.RevisionOverflow, m.addParticipant("two"));
    try std.testing.expectError(error.RevisionOverflow, m.exit("one"));
    try std.testing.expectEqual(@as(usize, 1), m.participant_count);
    try std.testing.expectEqualStrings("one", m.participants[0]);
    try std.testing.expectError(error.RevisionOverflow, m.amend(2));
    try std.testing.expectEqual(@as(u64, 1), m.compass_revision);
    try std.testing.expectEqual(mandate.Adoption.exact_revision, m.adoption);
    try std.testing.expectError(error.RevisionOverflow, m.retire());
    try std.testing.expectEqual(mandate.Status.active, m.status);
    m.revision = 1;
    try m.retire();
    const revision = m.revision;
    try m.retire();
    try std.testing.expectEqual(revision, m.revision);
}

test "last participant can exit retired mandate without rewriting retirement" {
    var item = try mandate.Mandate.init("owner", "scope", 1, 100);
    try item.addParticipant("one");
    try item.retire();
    const revision = item.revision;
    try item.exit("one");
    try std.testing.expectEqual(@as(usize, 0), item.participant_count);
    try std.testing.expectEqual(revision + 1, item.revision);
    try std.testing.expectEqual(mandate.Status.retired, item.status);
}

test "two plans retain Unicode unknowns and reject invalid field bounds" {
    const p: templates.Plan = .{ .name = "Čarolija", .cost = "time", .benefit = "quiet", .unknown = "unmeasured" };
    const pair = try templates.compare(p, p);
    try std.testing.expectEqualStrings(p.name, pair[0].name);
    try std.testing.expectEqualStrings("unmeasured", pair[1].unknown);
    var bad = p;
    bad.name = "";
    try std.testing.expectError(error.InvalidPlan, templates.compare(p, bad));
    bad = p;
    bad.cost = "\xff";
    try std.testing.expectError(error.InvalidPlan, templates.compare(bad, p));
    var long: [4097]u8 = undefined;
    @memset(&long, 'a');
    bad = p;
    bad.benefit = &long;
    try std.testing.expectError(error.InvalidPlan, templates.compare(p, bad));
    bad = p;
    bad.name = long[0..161];
    try std.testing.expectError(error.InvalidPlan, templates.compare(bad, p));
}
