//! Fixed-width wire encodings for RURAL pipe handshake flights.
//! Decoded fields remain untrusted. Validate all fields before use.

const std = @import("std");

pub const hello_len = 1232;
pub const welcome_len = 1164;
pub const cookie_len = 64;

pub const Kind = enum(u8) {
    hello = 0x01,
    welcome = 0x02,
    cookie = 0x03,
};

pub const Suite = enum(u8) {
    chacha20_poly1305 = 0x01,
    aes_256_gcm = 0x02,

    fn decode(byte: u8) WireError!Suite {
        return switch (byte) {
            @intFromEnum(Suite.chacha20_poly1305) => .chacha20_poly1305,
            @intFromEnum(Suite.aes_256_gcm) => .aes_256_gcm,
            else => error.InvalidSuite,
        };
    }
};

pub const WireError = error{
    InvalidLength,
    InvalidKind,
    InvalidSuite,
    NonzeroReserved,
    ZeroIndex,
};

pub const Hello = struct {
    suite: Suite,
    sender_index: u32,
    e_x25519: [32]u8,
    kem_ct_to_responder_static: [1088]u8,
    encrypted_static: [48]u8,
    encrypted_counter: [24]u8,
    mac1: [16]u8,
    mac2: [16]u8,

    pub fn decode(bytes: []const u8) WireError!Hello {
        if (bytes.len != hello_len) return error.InvalidLength;
        const wire = bytes[0..hello_len];
        if (wire[0] != @intFromEnum(Kind.hello)) return error.InvalidKind;
        const suite = try Suite.decode(wire[1]);
        try validateReserved(wire[2..4]);
        const sender_index = std.mem.readInt(u32, wire[4..8], .little);
        try validateIndex(sender_index);

        return .{
            .suite = suite,
            .sender_index = sender_index,
            .e_x25519 = wire[8..40].*,
            .kem_ct_to_responder_static = wire[40..1128].*,
            .encrypted_static = wire[1128..1176].*,
            .encrypted_counter = wire[1176..1200].*,
            .mac1 = wire[1200..1216].*,
            .mac2 = wire[1216..1232].*,
        };
    }

    pub fn encode(self: Hello) WireError![hello_len]u8 {
        try validateIndex(self.sender_index);
        var wire: [hello_len]u8 = undefined;
        wire[0..4].* = .{ @intFromEnum(Kind.hello), @intFromEnum(self.suite), 0, 0 };
        std.mem.writeInt(u32, wire[4..8], self.sender_index, .little);
        wire[8..40].* = self.e_x25519;
        wire[40..1128].* = self.kem_ct_to_responder_static;
        wire[1128..1176].* = self.encrypted_static;
        wire[1176..1200].* = self.encrypted_counter;
        wire[1200..1216].* = self.mac1;
        wire[1216..1232].* = self.mac2;
        return wire;
    }
};

pub const Welcome = struct {
    suite: Suite,
    sender_index: u32,
    receiver_index: u32,
    e_x25519: [32]u8,
    kem_ct_to_initiator_static: [1088]u8,
    encrypted_empty: [16]u8,
    mac1: [16]u8,

    pub fn decode(bytes: []const u8) WireError!Welcome {
        if (bytes.len != welcome_len) return error.InvalidLength;
        const wire = bytes[0..welcome_len];
        if (wire[0] != @intFromEnum(Kind.welcome)) return error.InvalidKind;
        const suite = try Suite.decode(wire[1]);
        try validateReserved(wire[2..4]);
        const sender_index = std.mem.readInt(u32, wire[4..8], .little);
        const receiver_index = std.mem.readInt(u32, wire[8..12], .little);
        try validateIndex(sender_index);
        try validateIndex(receiver_index);

        return .{
            .suite = suite,
            .sender_index = sender_index,
            .receiver_index = receiver_index,
            .e_x25519 = wire[12..44].*,
            .kem_ct_to_initiator_static = wire[44..1132].*,
            .encrypted_empty = wire[1132..1148].*,
            .mac1 = wire[1148..1164].*,
        };
    }

    pub fn encode(self: Welcome) WireError![welcome_len]u8 {
        try validateIndex(self.sender_index);
        try validateIndex(self.receiver_index);
        var wire: [welcome_len]u8 = undefined;
        wire[0..4].* = .{ @intFromEnum(Kind.welcome), @intFromEnum(self.suite), 0, 0 };
        std.mem.writeInt(u32, wire[4..8], self.sender_index, .little);
        std.mem.writeInt(u32, wire[8..12], self.receiver_index, .little);
        wire[12..44].* = self.e_x25519;
        wire[44..1132].* = self.kem_ct_to_initiator_static;
        wire[1132..1148].* = self.encrypted_empty;
        wire[1148..1164].* = self.mac1;
        return wire;
    }
};

pub const Cookie = struct {
    receiver_index: u32,
    nonce: [24]u8,
    encrypted_cookie: [32]u8,

    pub fn decode(bytes: []const u8) WireError!Cookie {
        if (bytes.len != cookie_len) return error.InvalidLength;
        const wire = bytes[0..cookie_len];
        if (wire[0] != @intFromEnum(Kind.cookie)) return error.InvalidKind;
        try validateReserved(wire[1..4]);
        const receiver_index = std.mem.readInt(u32, wire[4..8], .little);
        try validateIndex(receiver_index);

        return .{
            .receiver_index = receiver_index,
            .nonce = wire[8..32].*,
            .encrypted_cookie = wire[32..64].*,
        };
    }

    pub fn encode(self: Cookie) WireError![cookie_len]u8 {
        try validateIndex(self.receiver_index);
        var wire: [cookie_len]u8 = undefined;
        wire[0..4].* = .{ @intFromEnum(Kind.cookie), 0, 0, 0 };
        std.mem.writeInt(u32, wire[4..8], self.receiver_index, .little);
        wire[8..32].* = self.nonce;
        wire[32..64].* = self.encrypted_cookie;
        return wire;
    }
};

fn validateReserved(bytes: []const u8) WireError!void {
    for (bytes) |byte| {
        if (byte != 0) return error.NonzeroReserved;
    }
}

fn validateIndex(index: u32) WireError!void {
    if (index == 0) return error.ZeroIndex;
}
