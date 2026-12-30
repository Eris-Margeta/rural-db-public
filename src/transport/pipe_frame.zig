//! RURAL transport frames for an established pipe with directional session keys.
//! Each initialized value has a single owner and must not be copied or reset.
//! Reinitialize only with fresh transport keys from a new session.
const std = @import("std");

pub const Mode = enum { udp, tcp };
pub const Direction = enum(u1) { initiator_to_responder = 0, responder_to_initiator = 1 };
pub const Suite = enum(u8) { chacha = 1, aes = 2 };

const Chacha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Aes = std.crypto.aead.aes_gcm.Aes256Gcm;

const frame_type = [4]u8{ 4, 0, 0, 0 };
const header_len = 16;
const tag_len = 16;
const inner_len_size = 2;
const tcp_prefix_len = 4;
const frame_limit = 1 << 20;
const byte_limit = 1 << 30;
const udp_buckets = [_]usize{ 64, 256, 1024, 1232 };
const tcp_buckets = [_]usize{ 4096, 16384 };
const max_inner_len = tcp_buckets[tcp_buckets.len - 1] - header_len - tag_len;
const frame_overhead = header_len + inner_len_size + tag_len;

pub const Sender = struct {
    mode: Mode,
    suite: Suite,
    direction: Direction,
    receiver_index: u32,
    key: [32]u8,
    next_counter: u64 = 0,
    bucket_bytes: u64 = 0,
    closed: bool = false,

    pub fn init(mode: Mode, suite: Suite, direction: Direction, receiver_index: u32, key: [32]u8) !Sender {
        return .{ .mode = mode, .suite = suite, .direction = direction, .receiver_index = receiver_index, .key = key };
    }

    pub fn deinit(self: *Sender) void {
        std.crypto.secureZero(u8, &self.key);
        self.closed = true;
    }

    /// Writes a complete wire frame to out. On success it consumes a sequence
    /// number and the chosen bucket size, even if the frame is never sent.
    pub fn seal(self: *Sender, payload: []const u8, out: []u8) ![]const u8 {
        if (self.closed) return error.Closed;
        const bucket = for (buckets(self.mode)) |candidate| {
            if (payload.len <= candidate - frame_overhead) break candidate;
        } else return error.PayloadTooLarge;
        if (self.next_counter >= frame_limit or bucket > byte_limit - self.bucket_bytes) {
            return error.RekeyRequired;
        }
        const prefix = prefixLen(self.mode);
        if (out.len < prefix + bucket) return error.OutputTooSmall;

        var scratch: [max_inner_len]u8 = undefined;
        const inner = scratch[0 .. bucket - header_len - tag_len];
        defer std.crypto.secureZero(u8, inner);
        std.mem.writeInt(u16, inner[0..inner_len_size], @intCast(payload.len), .little);
        @memcpy(inner[inner_len_size..][0..payload.len], payload);
        @memset(inner[inner_len_size + payload.len ..], 0);

        if (self.mode == .tcp) std.mem.writeInt(u32, out[0..tcp_prefix_len], @intCast(bucket), .little);
        const frame = out[prefix..][0..bucket];
        const header = frame[0..header_len];
        header[0..4].* = frame_type;
        std.mem.writeInt(u32, header[4..8], self.receiver_index, .little);
        std.mem.writeInt(u64, header[8..16], self.next_counter, .little);
        const nonce = frameNonce(self.next_counter, self.direction);
        const ciphertext = frame[header_len..][0..inner.len];
        const tag = frame[bucket - tag_len ..][0..tag_len];
        switch (self.suite) {
            .chacha => Chacha.encrypt(ciphertext, tag, inner, header, nonce, self.key),
            .aes => Aes.encrypt(ciphertext, tag, inner, header, nonce, self.key),
        }
        self.next_counter += 1;
        self.bucket_bytes += bucket;
        return out[0 .. prefix + bucket];
    }
};

pub const Receiver = struct {
    mode: Mode,
    suite: Suite,
    direction: Direction,
    receiver_index: u32,
    key: [32]u8,
    replay: ReplayWindow = .{},
    bucket_bytes: u64 = 0,
    closed: bool = false,

    pub fn init(mode: Mode, suite: Suite, direction: Direction, receiver_index: u32, key: [32]u8) !Receiver {
        return .{ .mode = mode, .suite = suite, .direction = direction, .receiver_index = receiver_index, .key = key };
    }

    pub fn deinit(self: *Receiver) void {
        std.crypto.secureZero(u8, &self.key);
        self.closed = true;
    }

    /// Reads exactly one complete wire frame. Errors leave out and the replay
    /// window untouched. Callers must drop invalid frames without replying.
    pub fn open(self: *Receiver, wire: []const u8, out: []u8) ![]const u8 {
        if (self.closed) return error.Closed;
        const prefix = prefixLen(self.mode);
        if (wire.len < prefix) return error.InvalidFrame;
        const frame = wire[prefix..];
        if (std.mem.indexOfScalar(usize, buckets(self.mode), frame.len) == null) return error.InvalidFrame;
        if (self.mode == .tcp and std.mem.readInt(u32, wire[0..tcp_prefix_len], .little) != frame.len) {
            return error.InvalidFrame;
        }
        const header = frame[0..header_len];
        if (!std.mem.eql(u8, header[0..4], &frame_type)) return error.InvalidFrame;
        if (std.mem.readInt(u32, header[4..8], .little) != self.receiver_index) return error.InvalidFrame;
        const counter = std.mem.readInt(u64, header[8..16], .little);
        if (counter >= frame_limit or frame.len > byte_limit - self.bucket_bytes) {
            return error.RekeyRequired;
        }
        if (self.replay.containsOrTooOld(counter)) return error.Replay;

        const ciphertext = frame[header_len .. frame.len - tag_len];
        const tag = frame[frame.len - tag_len ..][0..tag_len].*;
        var scratch: [max_inner_len]u8 = undefined;
        const inner = scratch[0..ciphertext.len];
        defer std.crypto.secureZero(u8, inner);
        const nonce = frameNonce(counter, self.direction);
        switch (self.suite) {
            .chacha => try Chacha.decrypt(inner, ciphertext, tag, header, nonce, self.key),
            .aes => try Aes.decrypt(inner, ciphertext, tag, header, nonce, self.key),
        }
        const payload_len = std.mem.readInt(u16, inner[0..inner_len_size], .little);
        if (payload_len > inner.len - inner_len_size) return error.InvalidFrame;
        const payload_end = inner_len_size + @as(usize, payload_len);
        if (!std.mem.allEqual(u8, inner[payload_end..], 0)) return error.InvalidFrame;
        if (out.len < payload_len) return error.OutputTooSmall;
        @memcpy(out[0..payload_len], inner[inner_len_size..payload_end]);
        self.replay.accept(counter);
        self.bucket_bytes += frame.len;
        return out[0..payload_len];
    }
};

fn buckets(mode: Mode) []const usize {
    return switch (mode) {
        .udp => &udp_buckets,
        .tcp => &tcp_buckets,
    };
}

fn prefixLen(mode: Mode) usize {
    return if (mode == .tcp) tcp_prefix_len else 0;
}

fn frameNonce(counter: u64, direction: Direction) [12]u8 {
    var nonce = [_]u8{0} ** 12;
    std.mem.writeInt(u64, nonce[0..8], counter, .little);
    nonce[11] = @as(u8, @intFromEnum(direction)) << 7;
    return nonce;
}

const ReplayWindow = struct {
    const width = 2048;
    bits: std.StaticBitSet(width) = .initEmpty(),
    highest: ?u64 = null,

    fn slot(counter: u64) usize {
        return @intCast(counter % width);
    }

    fn containsOrTooOld(self: *const ReplayWindow, counter: u64) bool {
        const highest = self.highest orelse return false;
        if (counter > highest) return false;
        return highest - counter >= width or self.bits.isSet(slot(counter));
    }

    fn accept(self: *ReplayWindow, counter: u64) void {
        if (self.highest) |highest| {
            if (counter > highest) {
                if (counter - highest >= width) {
                    self.bits = .initEmpty();
                } else {
                    // A reused slot is exactly one window behind its new counter.
                    for (highest + 1..counter + 1) |expired_slot| {
                        self.bits.unset(slot(expired_slot));
                    }
                }
                self.highest = counter;
            }
        } else {
            self.highest = counter;
        }
        self.bits.set(slot(counter));
    }
};
