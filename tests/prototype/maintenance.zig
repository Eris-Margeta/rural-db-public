const std = @import("std");
const a = @import("rural").work_authority;
const m = @import("rural").work_maintenance;
fn grant() a.Grant { return .{ .id=.{1}**16, .scope=.{ .store_id=.{2}**16, .source_revision=9, .source_digest=.{3}**32, .purpose=a.Purpose.init("synthetic-sum") catch unreachable, .endpoint_id=.{4}**16 }, .resources=.{ .values=64,.chunks=4,.attempts=8,.input_bytes=512,.output_bytes=32,.quote_units=1000 },.not_before_ms=100,.expires_ms=100000 }; }
fn binding(g:a.Grant) a.Binding { return .{ .grant_id=g.id,.grant_revision=g.revision,.grant_generation=g.generation,.scope=g.scope,.resources=.{ .values=17,.chunks=2,.attempts=2,.input_bytes=136,.output_bytes=16,.quote_units=500 } }; }
fn current() a.Current { return .{ .principal=.fixture_a,.session=.{5}**16,.creating_session=.{5}**16,.expected_control_head=7,.current_control_head=7,.now_ms=1000,.record_clock_floor=900,.runtime_clock_floor=950 }; }
const observed:m.Observation=.{ .input_bytes=136,.steps=3,.nodes=2,.needs_verification=true,.allow_verify=true };
fn plan() !m.Plan { const g=grant();return m.prepare(g,binding(g),current(),observed,.{}); }
fn completion() a.Current { var c=current();c.principal=.fixture_b;c.now_ms=2000;return c; }
test "bounded owner plan chooses only permitted local strategy and verifies current executor" {
 const p=try plan();try std.testing.expectEqual(m.Strategy.verify_local,p.strategy);try std.testing.expectEqual(@as(u64,61000),p.lease.deadline_ms);try m.verify(p,grant(),completion(),observed);
 var o=observed;o.allow_verify=false;const g=grant();const inspection=try m.prepare(g,binding(g),current(),o,.{});try std.testing.expectEqual(m.Strategy.inspect_local,inspection.strategy);
 o.allow_inspect=false;try std.testing.expectError(error.NoAuthorizedStrategy,m.prepare(g,binding(g),current(),o,.{}));
}
test "owner shutdown export and unknown outrank grants and never propose writes" {
 const g=grant();var o=observed;o.shutdown=true;o.unknown=true;try std.testing.expectError(error.OwnerShutdown,m.prepare(g,binding(g),current(),o,.{}));
 o.shutdown=false;o.export_requested=true;try std.testing.expectError(error.OwnerExport,m.prepare(g,binding(g),current(),o,.{}));
 o.export_requested=false;try std.testing.expectError(error.UnknownObservation,m.prepare(g,binding(g),current(),o,.{}));
}
test "revocation after plan and stale control cannot authorize retry" {
 const p=try plan();var g=grant();g.status=.revoked;try std.testing.expectError(error.Revoked,m.verify(p,g,completion(),observed));
 var c=completion();c.current_control_head=8;c.expected_control_head=8;try std.testing.expectError(error.StaleAuthority,m.verify(p,grant(),c,observed));
}
test "restart rollback expiry and resource growth refuse" {
 const p=try plan();var c=completion();c.session=.{6}**16;c.creating_session=c.session;try std.testing.expectError(error.Quarantined,m.verify(p,grant(),c,observed));
 c=completion();c.now_ms=949;try std.testing.expectError(error.ClockRollback,m.verify(p,grant(),c,observed));
 c=completion();c.now_ms=61000;try std.testing.expectError(error.LeaseExpired,m.verify(p,grant(),c,observed));
 var o=observed;o.input_bytes=137;try std.testing.expectError(error.ChangedObservation,m.verify(p,grant(),completion(),o));
 const g=grant();o=observed;o.nodes=4;try std.testing.expectError(error.ResourceLimit,m.prepare(g,binding(g),current(),o,.{}));
}
test "unknown or owner shutdown at completion wins and compute grant is not repair authority" {
 const p=try plan();var o=observed;o.fenced=true;try std.testing.expectError(error.UnknownObservation,m.verify(p,grant(),completion(),o));
 o.shutdown=true;try std.testing.expectError(error.OwnerShutdown,m.verify(p,grant(),completion(),o));
 var g=grant();g.right=.gift_access;try std.testing.expectError(error.UnsupportedRight,m.prepare(g,binding(g),current(),observed,.{}));
}

test "single-use dry-run emits exact stages and cannot execute effects or reopen completion" {
 var runner:m.DryRun=.{};const g=grant();const record=try runner.run(g,binding(g),current(),completion(),observed,observed,.{});
 try std.testing.expectEqual(m.DryTerminal.verified,record.terminal);try std.testing.expectEqual(@as(u8,4),record.stage_count);
 try std.testing.expectEqualSlices(m.DryStage,&.{ .inspect,.propose,.authorized_plan,.verified },&record.stages);
 try std.testing.expectError(error.AlreadyFinished,runner.run(g,binding(g),current(),completion(),observed,observed,.{}));
 runner.close();try std.testing.expectError(error.OwnerShutdown,runner.run(g,binding(g),current(),completion(),observed,observed,.{}));
}
test "dry-run unknown completion stays fenced across retry and owner close wins" {
 var runner:m.DryRun=.{};const g=grant();var after=observed;after.unknown=true;
 const record=try runner.run(g,binding(g),current(),completion(),observed,after,.{});
 try std.testing.expectEqual(m.DryTerminal.unknown,record.terminal);try std.testing.expectEqualStrings("UnknownObservation",record.reason.?);
 try std.testing.expectEqual(m.DryStage.unknown,record.stages[3]);
 try std.testing.expectError(error.UnknownResult,runner.run(g,binding(g),current(),completion(),observed,observed,.{}));
 runner.close();try std.testing.expectError(error.OwnerShutdown,runner.run(g,binding(g),current(),completion(),observed,observed,.{}));
}
