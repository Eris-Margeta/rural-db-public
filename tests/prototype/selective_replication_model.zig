//! Independently authored literal finite-model oracles; assumed authentication,
//! no transport/PQ/Byzantine certification, no deletion of prior copies.
const std = @import("std");
const m = @import("rural").selective_replication;
fn peer() m.Peer { return .{ .namespace=11,.authority_revision=1,.allowed_sources=0b111,.mode=.attached }; }
fn observation() m.Observation { return .{ .namespace=11,.authority_revision=1,.authentication=.accepted }; }
fn message(source:u8,sequence:u16,context:[3]u16,content:u64) m.Message { return .{ .namespace=11,.authority_revision=1,.source=source,.sequence=sequence,.context=context,.content_id=content }; }
test "literal causal dependency gap and exact duplicate versus equivocation" {
 var p=peer();const o=observation();const first=message(0,1,.{0,0,0},101);
 try std.testing.expectEqual(m.Outcome.deferred,try m.deliver(&p,message(1,1,.{1,0,0},201),o));
 try std.testing.expectEqual([3]u16{0,0,0},p.clock);
 try std.testing.expectEqual(m.Outcome.accepted,try m.deliver(&p,first,o));
 try std.testing.expectEqual(m.Outcome.duplicate,try m.deliver(&p,first,o));
 try std.testing.expectError(error.Equivocation,m.deliver(&p,message(0,1,.{0,0,0},102),o));
 try std.testing.expectEqual(m.Outcome.accepted,try m.deliver(&p,message(1,1,.{1,0,0},201),o));
 try std.testing.expectEqual(m.Outcome.deferred,try m.deliver(&p,message(0,3,.{2,1,0},103),o));
 try std.testing.expectEqual([3]u16{1,1,0},p.clock);
}
test "namespace current authority and revocation precede duplicate disclosure" {
 var p=peer();const first=message(0,1,.{0,0,0},101);_ = try m.deliver(&p,first,observation());
 var o=observation();o.namespace=12;try std.testing.expectError(error.WrongNamespace,m.deliver(&p,first,o));
 o=observation();o.authority_revision=2;try std.testing.expectError(error.StaleAuthority,m.deliver(&p,first,o));
 o=observation();o.revoked=true;try std.testing.expectError(error.Revoked,m.deliver(&p,first,o));
 o=observation();o.lease_valid=false;try std.testing.expectError(error.LeaseExpired,m.deliver(&p,first,o));
 try std.testing.expectEqual([3]u16{1,0,0},p.clock);
}
test "selective narrowing preserves copies and never grows permission" {
 var p=peer();_ = try m.deliver(&p,message(0,1,.{0,0,0},101),observation());
 try m.narrow(&p,2,0b110);try std.testing.expectEqual([3]u16{1,0,0},p.clock);
 try std.testing.expect(p.seen[0][0]!=null);
 try std.testing.expectError(error.AuthorityGrowth,m.narrow(&p,3,0b111));
 var o=observation();o.authority_revision=2;var old=message(0,1,.{0,0,0},101);old.authority_revision=2;
 try std.testing.expectError(error.InvisibleSource,m.deliver(&p,old,o));
 try std.testing.expectEqual(@as(u64,2),p.authority_revision);
}
test "partition rejoin current observation preserves causal state; detach irreversible" {
 var p=peer();const o=observation();_ = try m.deliver(&p,message(0,1,.{0,0,0},101),o);
 try m.partition(&p,o);try std.testing.expectEqual(m.Outcome.deferred,try m.deliver(&p,message(1,1,.{1,0,0},201),o));
 var stale=o;stale.authority_revision=2;try std.testing.expectError(error.StaleAuthority,m.rejoin(&p,stale));
 try m.rejoin(&p,o);try std.testing.expectEqual([3]u16{1,0,0},p.clock);
 try std.testing.expectEqual(m.Outcome.accepted,try m.deliver(&p,message(1,1,.{1,0,0},201),o));
 m.detach(&p);try std.testing.expectError(error.Detached,m.rejoin(&p,o));
 try std.testing.expectError(error.Detached,m.deliver(&p,message(2,1,.{1,1,0},301),o));
 try std.testing.expectEqual([3]u16{1,1,0},p.clock);
}
test "unknown authentication fences no progress; foreign unknown cannot alter owner" {
 var p=peer();var o=observation();o.authentication=.unknown;o.namespace=12;
 try std.testing.expectError(error.WrongNamespace,m.deliver(&p,message(0,1,.{0,0,0},101),o));
 try std.testing.expectEqual(m.Mode.attached,p.mode);o.namespace=11;
 try std.testing.expectError(error.UnknownAuthentication,m.deliver(&p,message(0,1,.{0,0,0},101),o));
 try std.testing.expectEqual([3]u16{0,0,0},p.clock);
 try std.testing.expectError(error.FencedUnknown,m.rejoin(&p,observation()));
 try std.testing.expectError(error.FencedUnknown,m.deliver(&p,message(0,1,.{0,0,0},101),observation()));
}
test "literal malformed indices sequence and context refuse before mutation" {
 var p=peer();const o=observation();const malformed=[_]m.Message{message(3,1,.{0,0,0},1),message(0,0,.{0,0,0},1),message(0,9,.{8,0,0},1),message(0,1,.{0,9,0},1),message(0,1,.{0,0,0},0)};
 for(malformed)|bad|{try std.testing.expectError(error.InvalidMessage,m.deliver(&p,bad,o));try std.testing.expectEqual([3]u16{0,0,0},p.clock);}
}
test "finite horizon eight no wrap and three independent scopes" {
 var peers=[_]m.Peer{peer(),peer(),peer()};peers[1].allowed_sources=0b010;peers[2].namespace=12;
 const o=observation();var seq:u16=1;while(seq<=8):(seq+=1){try std.testing.expectEqual(m.Outcome.accepted,try m.deliver(&peers[0],message(0,seq,.{seq-1,0,0},100+seq),o));}
 try std.testing.expectEqual([3]u16{8,0,0},peers[0].clock);
 try std.testing.expectError(error.InvalidMessage,m.deliver(&peers[0],message(0,9,.{8,0,0},109),o));
 try std.testing.expectError(error.InvisibleSource,m.deliver(&peers[1],message(0,1,.{0,0,0},101),o));
 try std.testing.expectError(error.WrongNamespace,m.deliver(&peers[2],message(0,1,.{0,0,0},101),o));
 try std.testing.expectEqual([3]u16{0,0,0},peers[1].clock);try std.testing.expectEqual([3]u16{0,0,0},peers[2].clock);
}
