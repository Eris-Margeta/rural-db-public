const std = @import("std");
const testing = std.testing;
const hs = @import("transport/pipe_handshake.zig");
const cookies = @import("transport/pipe_cookie.zig");
const frame = @import("transport/pipe_frame.zig");
const wire = @import("transport/pipe_flights.zig");
const identity = @import("pipe_handshake_test.zig").identity;

const source: cookies.Source = .{
    .address = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 17 },
    .port = 0x3456,
};
const queued_bytes = (1 << 20) + 1;
const frame_len = 64;
const vector_len = 2 * wire.hello_len + wire.cookie_len + wire.welcome_len + 32 + 2 * frame_len;

const FixtureEntropy = struct {
    const begin = ([_]u8{41} ** 32) ++ ([_]u8{42} ** 32);
    const challenge = [_]u8{43} ** 24;
    const welcome = ([_]u8{44} ** 32) ++ ([_]u8{45} ** 32);
    const draws = [_][]const u8{ &begin, &challenge, &welcome };

    next: usize = 0,
    vtable: std.Io.VTable = std.Io.failing.vtable.*,

    fn io(self: *FixtureEntropy) std.Io {
        self.vtable.randomSecure = randomSecure;
        return .{ .userdata = self, .vtable = &self.vtable };
    }

    fn randomSecure(userdata: ?*anyopaque, out: []u8) std.Io.RandomSecureError!void {
        const self: *FixtureEntropy = @ptrCast(@alignCast(userdata.?));
        if (self.next == draws.len or out.len != draws[self.next].len) return error.EntropyUnavailable;
        @memcpy(out, draws[self.next]);
        self.next += 1;
    }
};

fn buildVector(suite: hs.Suite) ![vector_len]u8 {
    var initiator = try identity(11);
    defer initiator.deinit();
    var responder = try identity(29);
    defer responder.deinit();
    const pair: hs.Contract = .{
        .initiator = initiator.public(),
        .responder = responder.public(),
        .suite = suite,
        .witness_epoch = 301,
        .context = @splat(21),
    };
    var entropy: FixtureEntropy = .{};
    const io = entropy.io();

    var pending = try hs.begin(io, &pair, &initiator, 7, 400);
    defer pending.deinit();
    const hello = pending.bytes;
    const challenge = switch (try hs.admit(io, &pair, &responder, source, &hello, queued_bytes)) {
        .challenge => |reply| reply,
        .authenticated => |authenticated| {
            var unexpected = authenticated;
            unexpected.deinit();
            return error.ExpectedCookieChallenge;
        },
    };
    const retried = try cookies.retry(pair.responder.x25519, pair.witness_epoch, &hello, &challenge);
    pending.bytes = retried;
    var request = switch (try hs.admit(io, &pair, &responder, source, &retried, queued_bytes)) {
        .authenticated => |authenticated| authenticated,
        .challenge => return error.ExpectedAuthenticatedRetry,
    };
    defer request.deinit();
    try testing.expectEqual(@as(u64, 400), request.counter);

    var answer = try request.welcome(io, &pair, 8);
    defer answer.keys.deinit();
    var keys = try pending.receive(&pair, &initiator, &answer.bytes);
    defer keys.deinit();
    try testing.expectEqualDeep(answer.keys, keys);
    try testing.expectEqual(FixtureEntropy.draws.len, entropy.next);

    const data_suite: frame.Suite = switch (suite) {
        .chacha20_poly1305 => .chacha,
        .aes_256_gcm => .aes,
    };
    var to_responder = try frame.Sender.init(.udp, data_suite, .initiator_to_responder, keys.responder_index, keys.i2r);
    defer to_responder.deinit();
    var to_initiator = try frame.Sender.init(.udp, data_suite, .responder_to_initiator, answer.keys.initiator_index, answer.keys.r2i);
    defer to_initiator.deinit();

    var request_frame: [frame_len]u8 = undefined;
    var response_frame: [frame_len]u8 = undefined;
    try testing.expectEqual(frame_len, (try to_responder.seal("rural-pipe-request", &request_frame)).len);
    try testing.expectEqual(frame_len, (try to_initiator.seal("rural-pipe-response", &response_frame)).len);

    return hello ++ challenge ++ retried ++ answer.bytes ++ keys.binding ++ request_frame ++ response_frame;
}

test "peer pipe vector suite 1 matches the independent Go wire sequence" {
    var expected: [3852]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, @embedFile("pipe_vectors/suite1.hex"));
    const actual = try buildVector(.chacha20_poly1305);
    try testing.expectEqualSlices(u8, &expected, &actual);
}

test "peer pipe vector suite 2 matches the independent Go wire sequence" {
    var expected: [3852]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, @embedFile("pipe_vectors/suite2.hex"));
    const actual = try buildVector(.aes_256_gcm);
    try testing.expectEqualSlices(u8, &expected, &actual);
}
