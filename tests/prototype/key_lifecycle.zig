const std = @import("std");
const rural = @import("rural");
const envelope = rural.security_envelope;
const lifecycle = rural.key_lifecycle;
const identity: envelope.Identity = .{ .key_id=.{1} ** 32,.namespace=.{2} ** 16 };
fn header(sequence: u64) envelope.Header { return .{ .identity=identity,.direction=.initiator_to_responder,.sequence=sequence }; }

test "P1 canonical literal header and exact borrowed payload" {
    var bytes: [80]u8=.{0} ** 80;
    @memcpy(bytes[0..14],"RPQE\x01\x00\x00\x01\x00\x01\x00\x01\x01\x00");
    @memset(bytes[14..46],1);@memset(bytes[46..62],2);
    bytes[63]=1;bytes[71]=9;bytes[75]=4;@memcpy(bytes[76..],"test");
    const parsed=try envelope.parse(&bytes);
    try std.testing.expectEqual(@as(u64,9),parsed.header.sequence);
    try std.testing.expectEqualSlices(u8,"test",parsed.payload);
    try std.testing.expect(parsed.payload.ptr==bytes[76..].ptr);
    var encoded: [80]u8=undefined;
    try std.testing.expectEqualSlices(u8,&bytes,try envelope.encodeInto(&encoded,header(9),"test"));
    try std.testing.expectError(error.InvalidEnvelope,envelope.parse(bytes[0..79]));
    var extra: [81]u8=undefined;@memcpy(extra[0..80],&bytes);extra[80]=0;
    try std.testing.expectError(error.InvalidEnvelope,envelope.parse(&extra));
    for ([_]usize{5,13}) |offset| { var bad=bytes;bad[offset]=1;try std.testing.expectError(error.InvalidEnvelope,envelope.parse(&bad)); }
    var bad=bytes;bad[4]=0;try std.testing.expectError(error.UnsupportedVersion,envelope.parse(&bad));
    bad=bytes;bad[7]=2;try std.testing.expectError(error.UnsupportedAlgorithm,envelope.parse(&bad));
    bad=bytes;bad[12]=3;try std.testing.expectError(error.InvalidDirection,envelope.parse(&bad));
    bad=bytes;bad[63]=2;try std.testing.expectError(error.UnsupportedDomain,envelope.parse(&bad));
    bad=bytes;@memset(bad[14..46],0);try std.testing.expectError(error.InvalidIdentity,envelope.parse(&bad));
    bad=bytes;bad[72]=0xff;try std.testing.expectError(error.PayloadTooLarge,envelope.parse(&bad));
}
test "P1 payload cap and failed output preserve caller bytes" {
    const payload: [16385]u8=.{7} ** 16385;
    var output: [16460]u8=.{8} ** 16460;
    try std.testing.expectError(error.PayloadTooLarge,envelope.encodeInto(&output,header(0),&payload));
    try std.testing.expectEqual(@as(u8,8),output[0]);
    try std.testing.expectError(error.BufferTooSmall,envelope.encodeInto(output[0..75],header(0),""));
    try std.testing.expectEqual(@as(usize,16460),(try envelope.encodeInto(&output,header(0),payload[0..16384])).len);
}
test "P1 irreversible send, serialized receive and stale canceled ticket" {
    var owner=try lifecycle.State.init(identity,.initiator_to_responder);
    try std.testing.expectEqual(@as(u64,0),try owner.reserveSend());
    // A later allocation/effect refusal has no reset API: next sequence is one.
    try std.testing.expectEqual(@as(u64,1),try owner.reserveSend());
    const first=try owner.reserveReceive(header(0));
    try std.testing.expectError(error.ReceiveBusy,owner.reserveReceive(header(0)));
    try owner.finishReceive(first,.definite_no_effect);
    const second=try owner.reserveReceive(header(0));
    try std.testing.expect(first.nonce!=second.nonce);
    try std.testing.expectError(error.StaleTicket,owner.finishReceive(first,.authenticated_accepted));
    try owner.finishReceive(second,.authenticated_accepted);
    try std.testing.expectError(error.Replay,owner.reserveReceive(header(0)));
    try std.testing.expectError(error.OutOfOrder,owner.reserveReceive(header(2)));
    var foreign=header(1);foreign.identity.namespace=.{3} ** 16;
    try std.testing.expectError(error.WrongIdentity,owner.reserveReceive(foreign));
    foreign=header(1);foreign.direction=.responder_to_initiator;
    try std.testing.expectError(error.WrongDirection,owner.reserveReceive(foreign));
}
test "P1 unknown applied effect fences replay rotation and resumption" {
    var owner=try lifecycle.State.init(identity,.initiator_to_responder);
    const ticket=try owner.reserveReceive(header(0));
    try owner.finishReceive(ticket,.unknown_effect);
    try std.testing.expectEqual(lifecycle.Mode.fenced_unknown,owner.mode);
    try std.testing.expectError(error.OwnerInactive,owner.reserveReceive(header(0)));
    try std.testing.expectError(error.OwnerInactive,owner.rotate(1,.{.key_id=.{3} ** 32,.namespace=.{4} ** 16}));
    try std.testing.expectEqual(@as(u64,0),owner.receive_next);
}
test "P1 rotation close revocation and nonwrapping boundaries" {
    var owner=try lifecycle.State.init(identity,.initiator_to_responder);
    try std.testing.expectError(error.ReusedKey,owner.rotate(1,identity));
    try std.testing.expectError(error.WrongRevision,owner.rotate(2,.{.key_id=.{3} ** 32,.namespace=.{4} ** 16}));
    const pending=try owner.reserveReceive(header(0));
    try std.testing.expectError(error.ReceiveBusy,owner.rotate(1,.{.key_id=.{3} ** 32,.namespace=.{4} ** 16}));
    owner.beginClose();try std.testing.expectError(error.OwnerInactive,owner.reserveSend());
    try std.testing.expectError(error.ReceiveBusy,owner.finishClose());
    try owner.finishReceive(pending,.definite_no_effect);try owner.finishClose();
    try std.testing.expectError(error.OwnerInactive,owner.reserveSend());
    owner=try lifecycle.State.init(identity,.initiator_to_responder);
    const revoked=try owner.reserveReceive(header(0));owner.revoke();
    try std.testing.expectError(error.OwnerInactive,owner.finishReceive(revoked,.authenticated_accepted));
    try std.testing.expectEqual(lifecycle.Mode.fenced_unknown,owner.mode);
    owner=try lifecycle.State.init(identity,.initiator_to_responder);
    owner.send_next=std.math.maxInt(u64);owner.receive_next=std.math.maxInt(u64);
    try std.testing.expectError(error.SequenceExhausted,owner.reserveSend());
    try std.testing.expectError(error.SequenceExhausted,owner.reserveReceive(header(std.math.maxInt(u64))));
    try std.testing.expectEqual(std.math.maxInt(u64),owner.send_next);
    try std.testing.expect(owner.send_exhausted and owner.receive_exhausted);
    owner=try lifecycle.State.init(identity,.initiator_to_responder);
    try owner.rotate(1,.{.key_id=.{3} ** 32,.namespace=.{4} ** 16});
    try std.testing.expectEqual(@as(u64,2),owner.revision);
    try std.testing.expectError(error.WrongIdentity,owner.reserveReceive(header(0)));
}
