//! RPQE metadata codec for local experimental protocols. Parsing grants no authority.
//! Parsed payload borrows input; encodeInto borrows caller output. No allocations/secrets.
const std = @import("std");
pub const header_bytes: usize = 76;
pub const max_payload: usize = 16384;
pub const Direction = enum(u8) { initiator_to_responder = 1, responder_to_initiator = 2 };
pub const Identity = struct { key_id: [32]u8, namespace: [16]u8 };
pub const Header = struct { identity: Identity, direction: Direction, sequence: u64 };
pub const Parsed = struct { header: Header, payload: []const u8 };
fn nonzero(bytes: []const u8) bool {
    for (bytes) |b| if (b != 0) return true;
    return false;
}
fn validate(h: Header) !void {
    if (!nonzero(&h.identity.key_id) or !nonzero(&h.identity.namespace)) return error.InvalidIdentity;
}
pub fn sameIdentity(a: Identity, b: Identity) bool {
    return std.mem.eql(u8, &a.key_id, &b.key_id) and std.mem.eql(u8, &a.namespace, &b.namespace);
}
pub fn encodeInto(output: []u8, h: Header, payload: []const u8) ![]u8 {
    try validate(h);
    if (payload.len > max_payload) return error.PayloadTooLarge;
    const size = header_bytes + payload.len;
    if (output.len < size) return error.BufferTooSmall;
    const out = output[0..size];
    @memcpy(out[0..4], "RPQE");
    out[4] = 1;
    out[5] = 0;
    std.mem.writeInt(u16, out[6..8], 1, .big);
    std.mem.writeInt(u16, out[8..10], 1, .big);
    std.mem.writeInt(u16, out[10..12], 1, .big);
    out[12] = @intFromEnum(h.direction);
    out[13] = 0;
    @memcpy(out[14..46], &h.identity.key_id);
    @memcpy(out[46..62], &h.identity.namespace);
    std.mem.writeInt(u16, out[62..64], 1, .big);
    std.mem.writeInt(u64, out[64..72], h.sequence, .big);
    std.mem.writeInt(u32, out[72..76], @intCast(payload.len), .big);
    @memcpy(out[76..], payload);
    return out;
}
pub fn parse(input: []const u8) !Parsed {
    if (input.len < header_bytes or !std.mem.eql(u8, input[0..4], "RPQE")) return error.InvalidEnvelope;
    if (input[4] != 1) return error.UnsupportedVersion;
    if (input[5] != 0 or input[13] != 0) return error.InvalidEnvelope;
    if (std.mem.readInt(u16, input[6..8], .big) != 1 or std.mem.readInt(u16, input[8..10], .big) != 1 or std.mem.readInt(u16, input[10..12], .big) != 1) return error.UnsupportedAlgorithm;
    const direction: Direction = switch (input[12]) {
        1 => .initiator_to_responder,
        2 => .responder_to_initiator,
        else => return error.InvalidDirection,
    };
    if (std.mem.readInt(u16, input[62..64], .big) != 1) return error.UnsupportedDomain;
    const length: usize = std.mem.readInt(u32, input[72..76], .big);
    if (length > max_payload) return error.PayloadTooLarge;
    if (input.len != header_bytes + length) return error.InvalidEnvelope;
    const h: Header = .{ .identity = .{ .key_id = input[14..46].*, .namespace = input[46..62].* }, .direction = direction, .sequence = std.mem.readInt(u64, input[64..72], .big) };
    try validate(h);
    return .{ .header = h, .payload = input[76..] };
}
/// Compare against an already selected trusted owner; wire identifiers never select keys.
pub fn bind(h: Header, identity: Identity, direction: Direction) !void {
    if (!sameIdentity(h.identity, identity)) return error.WrongIdentity;
    if (h.direction != direction) return error.WrongDirection;
}

test "bind rejects header direction mismatch in both directions" {
    const key_id = [_]u8{1} ** 32;
    const namespace = [_]u8{2} ** 16;
    const identity: Identity = .{ .key_id = key_id, .namespace = namespace };

    const from_initiator: Header = .{ .identity = identity, .direction = .initiator_to_responder, .sequence = 1 };
    try std.testing.expectError(error.WrongDirection, bind(from_initiator, identity, .responder_to_initiator));

    const from_responder: Header = .{ .identity = identity, .direction = .responder_to_initiator, .sequence = 2 };
    try std.testing.expectError(error.WrongDirection, bind(from_responder, identity, .initiator_to_responder));
}
