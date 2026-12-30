const std = @import("std");
const hs = @import("transport/pipe_handshake.zig");
const pq = @import("security/pq_provider.zig");
const e = std.testing;
const io = e.io;

pub fn identity(n: u8) !hs.Identity {
    return .{
        .dh = try std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(n)),
        .kem = try pq.Kem.KeyPair.generateDeterministic(@splat(n + 3)),
    };
}
fn contract(i: *const hs.Identity, r: *const hs.Identity, suite: hs.Suite) hs.Contract {
    return .{ .initiator = i.public(), .responder = r.public(), .suite = suite, .context = @splat(21), .witness_epoch = 301 };
}

test "peer pipe handshake connects both declared hybrid suites and consumes each exchange once" {
    var i = try identity(11);
    defer i.deinit();
    var r = try identity(29);
    defer r.deinit();
    for (std.enums.values(hs.Suite)) |suite| {
        const pair = contract(&i, &r, suite);
        var pending = try hs.begin(io, &pair, &i, 7, 400);
        defer pending.deinit();
        var request = try hs.authenticate(&pair, &r, &pending.bytes, 1 << 20);
        defer request.deinit();
        try e.expectEqual(400, request.counter);
        var answer = try request.welcome(io, &pair, 8);
        defer answer.keys.deinit();
        var keys = try pending.receive(&pair, &i, &answer.bytes);
        defer keys.deinit();
        try e.expectEqualDeep(answer.keys, keys);
        try e.expectEqual(7, keys.initiator_index);
        try e.expectEqual(8, keys.responder_index);
        try e.expect(!std.mem.eql(u8, &keys.i2r, &keys.r2i));
        try e.expectError(error.InvalidPipe, request.welcome(io, &pair, 9));
        try e.expectError(error.InvalidPipe, pending.receive(&pair, &i, &answer.bytes));
    }
}

test "peer pipe handshake rejects changed contracts and does not answer an invalid or overloaded hello" {
    var i = try identity(11);
    defer i.deinit();
    var r = try identity(29);
    defer r.deinit();
    const pair = contract(&i, &r, .chacha20_poly1305);
    try e.expectError(error.InvalidPipe, hs.begin(io, &pair, &r, 7, 1));
    try e.expectError(error.InvalidPipe, hs.begin(io, &pair, &i, 7, 0));
    var pending = try hs.begin(io, &pair, &i, 7, 1);
    defer pending.deinit();
    try e.expectError(error.Overloaded, hs.authenticate(&pair, &r, &pending.bytes, (1 << 20) + 1));
    var changed = pair;
    changed.context[0] ^= 1;
    try e.expectError(error.AuthenticationFailed, hs.authenticate(&changed, &r, &pending.bytes, 0));
    changed = pair;
    changed.witness_epoch += 1;
    try e.expectError(error.InvalidPipe, hs.authenticate(&changed, &r, &pending.bytes, 0));
    changed = pair;
    changed.suite = .aes_256_gcm;
    try e.expectError(error.InvalidPipe, hs.authenticate(&changed, &r, &pending.bytes, 0));
    changed = pair;
    changed.initiator.kem[0] ^= 1;
    try e.expectError(error.AuthenticationFailed, hs.authenticate(&changed, &r, &pending.bytes, 0));
    for ([_]usize{ 4, 8, 40, 1128, 1176, 1200, 1216 }) |index| {
        var bytes = pending.bytes;
        bytes[index] ^= 1;
        try e.expectError(error.InvalidPipe, hs.authenticate(&pair, &r, &bytes, 0));
    }
    var request = try hs.authenticate(&pair, &r, &pending.bytes, 0);
    defer request.deinit();
    var answer = try request.welcome(io, &pair, 6);
    defer answer.keys.deinit();
    var foreign = try hs.begin(io, &pair, &i, 7, 2);
    defer foreign.deinit();
    try e.expectError(error.AuthenticationFailed, foreign.receive(&pair, &i, &answer.bytes));
    answer.bytes[1132] ^= 1;
    try e.expectError(error.InvalidPipe, pending.receive(&pair, &i, &answer.bytes));
}
