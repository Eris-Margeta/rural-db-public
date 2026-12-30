//! Bounded local provider adapter, not a protocol or production security claim.
//! Exact Zig0.16 standard providers; no negotiation, fallback or persisted keys.
const std = @import("std");
pub const Kem = std.crypto.kem.ml_kem.MLKem768;
pub const Signature = std.crypto.sign.mldsa.MLDSA65;
pub fn publicKey(bytes: []const u8) !Kem.PublicKey {
    if (bytes.len != Kem.PublicKey.encoded_length) return error.InvalidKey;
    return Kem.PublicKey.fromBytes(bytes[0..Kem.PublicKey.encoded_length]) catch return error.InvalidKey;
}
pub fn secretKey(bytes: []const u8) !Kem.SecretKey {
    if (bytes.len != Kem.SecretKey.encoded_length) return error.InvalidKey;
    // FIPS203 section7.3: validate the embedded encapsulation key and its hash.
    // Raw provider decoding alone does not establish this caller-side contract.
    const public_start = Kem.SecretKey.encoded_length - Kem.PublicKey.encoded_length - 64;
    const public_end = public_start + Kem.PublicKey.encoded_length;
    _ = try publicKey(bytes[public_start..public_end]);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha3.Sha3_256.hash(bytes[public_start..public_end], &digest, .{});
    if (!std.crypto.timing_safe.eql([32]u8, digest, bytes[public_end..][0..32].*)) return error.InvalidKey;
    return Kem.SecretKey.fromBytes(bytes[0..Kem.SecretKey.encoded_length]) catch return error.InvalidKey;
}
pub fn decapsulate(key: []const u8, ciphertext: []const u8) ![Kem.shared_length]u8 {
    if (ciphertext.len != Kem.ciphertext_length) return error.InvalidCiphertext;
    const decoded = try secretKey(key);
    return decoded.decaps(ciphertext[0..Kem.ciphertext_length]);
}
