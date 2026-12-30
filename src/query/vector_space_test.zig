//! V-SPACE-DESC tests.
//! Every expected value below was computed by a separate Python model,
//! not by the Zig code.
//! Expected values are named *_PROVISIONAL and every test that
//! embeds one says (PROVISIONAL). PD-1: preimage = E with alg_id after the domain.
const std = @import("std");
const vs = @import("vector_space.zig");

const W_AB: vs.WeightsDigest = [_]u8{1} ++ [_]u8{0xab} ** 32;
const base: vs.Descriptor = .{ .model_id = "example-embed", .model_version = "2026-01", .weights = .unavailable, .preprocessing_version = "tok-v1", .dims = 1536, .metric = .cosine, .normalization = .unit_l2 };

const Fixture = struct { name: []const u8, d: vs.Descriptor, len: usize, encoding_sha256: []const u8, space_id: []const u8, alg2: []const u8 };
fn with(comptime f: anytype) vs.Descriptor {
    var d = base;
    f(&d);
    return d;
}
const a255 = "a" ** 255;
const b255 = "b" ** 255;
const c255 = "c" ** 255;
const FIXTURES_PROVISIONAL = [_]Fixture{
    .{ .name = "S1_base", .d = base, .len = 65, .encoding_sha256 = "fc4bc6e2802fba427e93c4ff7494ea603b8dded3eb9fcba256734aac847d7144", .space_id = "0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7", .alg2 = "021ae636044ebc5caea54afc97a4991e40421fad77e17ab58c21ff542897791f74" },
    .{ .name = "S2_weights_present", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.weights = .{ .present = W_AB };
        }
    }.f), .len = 98, .encoding_sha256 = "e6d4025d6b84a1fb539f67ff53e7388ee3164302491b281f2ed4e277b11593be", .space_id = "015a503cdc2dcf024acf57ebde022c0ff91137ab27d3bf18d49ea7e76605cbad3d", .alg2 = "0214f260acc634c1892b86b4876a5c408c974fcb21f7c73967e911648145f8ef56" },
    .{ .name = "S3_model_id", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.model_id = "example-embed2";
        }
    }.f), .len = 66, .encoding_sha256 = "e01e669f1bf3d9ab9e35fa0cb73272a721b097a4aeb9bdcc8bccd25b5676b94f", .space_id = "01fb0c3ca094ab47ee66a3a844df79fb2470a11c516b3845544a3bf83af066ec62", .alg2 = "025177f70666888d59a98b5f3bd95cacb733a9f09f73b961de8dd298b3b9769ae5" },
    .{ .name = "S4_model_version", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.model_version = "2026-02";
        }
    }.f), .len = 65, .encoding_sha256 = "57a9da69f4e8ab2bce042a42e40e23478cbcb4f7e32aa5efa530f10d76cdf4cd", .space_id = "01df58a9e06bca3b52d5b4f2e00da727a898e5307d491a470f0d62e5ce262e31be", .alg2 = "02a503ec95675c02a2834a0da1e44e41ad7121267fd970a2974a259989d96f9f95" },
    .{ .name = "S5_preprocessing", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.preprocessing_version = "tok-v2";
        }
    }.f), .len = 65, .encoding_sha256 = "010d80f638cb5ed8c478eea444bee6981ab9c82bd010283dd1303d05be4dba7d", .space_id = "019b64ca8bec8d156b71720ea7351f543b720efe05ec4659ef8846baf1e76db7ae", .alg2 = "029c30ed13d67d08c4f99b292b332a691c6bc8c696e48564afb77d5c43d2e86f1e" },
    .{ .name = "S6_dims", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.dims = 768;
        }
    }.f), .len = 65, .encoding_sha256 = "99ad45401af5e2a9bd93ad6e1477ede3717e56e7273ab1d73fd85bee38ce2273", .space_id = "01ac0f2a661cbbb40b4f5b5ae12a77a562024afc309c254f14a78958846ddb24af", .alg2 = "0273e39c5241afba309c28b1b1291ec0b412734ad10d254bc171fa7990e697b06c" },
    .{ .name = "S7_metric_dot", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.metric = .dot;
        }
    }.f), .len = 65, .encoding_sha256 = "42e5d41f09adba3301fccfcaa1557e7a013f45bfc50995ca0374ac985ad07255", .space_id = "014cadd7b7f07abcaaf003273a556af5f8d7e09e07a066a693a9894a78ab79c116", .alg2 = "020fee9e97285141ebee44db04ac8d9805d477b23821a2080233f4afefed4bf617" },
    .{ .name = "S8_normalization_none", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.normalization = .none;
        }
    }.f), .len = 65, .encoding_sha256 = "e0e98f06e521f83c6422966775067b2cf99c0286c34fea9e3098d17e6875db26", .space_id = "01618ba441c465bc1ae4d0049dfaa92f4787d73e115d641c9947c4403e8adeba84", .alg2 = "02c9e4164b3dca42bc1f7befa72d9a9353959dd96b7a8059c1a924f76298206969" },
    .{ .name = "S9_utf8", .d = with(struct {
        fn f(d: *vs.Descriptor) void {
            d.model_id = "mod\u{e8}le-\u{fc}";
        }
    }.f), .len = 62, .encoding_sha256 = "96bd7a310fb0d4563b5e951a62fd9017e8d93b5191be158a3e6201f5860e1e03", .space_id = "0154825378123a6aa7b991a82715065d4eb54359c93aea6f990ea1abf2fad187c9", .alg2 = "0247ca33e4675a29c43ff249e80977fbcb1ae45b1a6a919899aeded2add4ff922f" },
    .{ .name = "S10_min", .d = .{ .model_id = "m", .model_version = "v", .weights = .unavailable, .preprocessing_version = "p", .dims = 1, .metric = .squared_l2, .normalization = .none }, .len = 42, .encoding_sha256 = "a9182342f1b9886e4e8e1f02b769e3dab7a5807cd82b4803adc88c98af058e26", .space_id = "01cfb65b635acc9726add651385a25ffce98334d42b6e7774c3530732b84328ddc", .alg2 = "02a6ba76b7919d87b9c21197cee25774c8ed092cd1da92ff71eb2515b71fd45685" },
    .{ .name = "S11_max", .d = .{ .model_id = a255, .model_version = b255, .weights = .{ .present = W_AB }, .preprocessing_version = c255, .dims = 65536, .metric = .squared_l2, .normalization = .unit_l2 }, .len = 837, .encoding_sha256 = "2edf2487d0b718d8a27929744e3dd70d5356bc56df61a90343869bfb09b997df", .space_id = "01002f67530991eb36c997b0a26bcf51cc5ab92a97647c779f4d894d4e3e04e828", .alg2 = "02e143f92e63f71ed92c8d3b078f9b3671c780e1ee11d31fc20131d3fa97c902e0" },
};
const S1_ENCODING_HEX_PROVISIONAL = "14727572616c2e766563746f722d73706163652f310d006578616d706c652d656d6265640700323032362d3031000600746f6b2d76310100060000010101000000";

fn sha(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}
fn expectHexEq(comptime hex: []const u8, got: []const u8) !void {
    var want: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, hex);
    try std.testing.expectEqualSlices(u8, &want, got);
}

test "constants: domain 20 bytes, alg 1, max encoding 837, 66-char text" {
    try std.testing.expectEqualStrings("rural.vector-space/1", vs.domain);
    try std.testing.expectEqual(@as(usize, 20), vs.domain.len);
    try std.testing.expectEqual(@as(u8, 1), vs.alg_sha256);
    try std.testing.expectEqual(@as(usize, 837), vs.max_encoding_bytes);
    try std.testing.expectEqual(@as(usize, 66), vs.text_len);
    try std.testing.expectEqual(@as(usize, 33), @sizeOf(vs.SpaceId));
}

test "S1 canonical encoding bytes (PROVISIONAL)" {
    var buffer: [vs.max_encoding_bytes]u8 = undefined;
    const e = try vs.encode(base, &buffer);
    try std.testing.expectEqual(@as(usize, 65), e.len);
    try expectHexEq(S1_ENCODING_HEX_PROVISIONAL, e);
}

test "fixtures S1..S11: encoding length and hash, space_id, text round trip (PROVISIONAL)" {
    var buffer: [vs.max_encoding_bytes]u8 = undefined;
    for (FIXTURES_PROVISIONAL) |f| {
        errdefer std.debug.print("fixture {s}\n", .{f.name});
        try std.testing.expectEqual(f.len, try vs.encodedLen(f.d));
        const e = try vs.encode(f.d, &buffer);
        try std.testing.expectEqual(f.len, e.len);
        var want_sha: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want_sha, f.encoding_sha256);
        try std.testing.expectEqualSlices(u8, &want_sha, &sha(e));
        const id = try vs.spaceId(f.d);
        const text = vs.toText(id);
        try std.testing.expectEqualStrings(f.space_id, &text);
        try std.testing.expect(vs.eql(id, try vs.parseText(&text)));
        // PD-1: the preimage is E with alg_id inserted after the 21-byte domain prefix.
        var pre: [vs.max_encoding_bytes + 1]u8 = undefined;
        @memcpy(pre[0..21], e[0..21]);
        pre[21] = vs.alg_sha256;
        @memcpy(pre[22..][0 .. e.len - 21], e[21..]);
        try std.testing.expectEqualSlices(u8, id[1..], &sha(pre[0 .. e.len + 1]));
    }
}

test "maximum descriptor encodes to exactly 837 bytes (PROVISIONAL)" {
    const f = FIXTURES_PROVISIONAL[FIXTURES_PROVISIONAL.len - 1];
    try std.testing.expectEqualStrings("S11_max", f.name);
    try std.testing.expectEqual(vs.max_encoding_bytes, try vs.encodedLen(f.d));
}

test "every field changes the space_id; all fixtures distinct (PROVISIONAL)" {
    for (FIXTURES_PROVISIONAL, 0..) |a, i| {
        for (FIXTURES_PROVISIONAL[i + 1 ..]) |b| {
            try std.testing.expect(!vs.eql(try vs.spaceId(a.d), try vs.spaceId(b.d)));
        }
    }
}

test "invalid descriptors are refused" {
    var d = base;
    d.model_id = "";
    try std.testing.expectError(error.InvalidDescriptor, vs.spaceId(d));
    d = base;
    d.model_version = "x" ** 256;
    try std.testing.expectError(error.InvalidDescriptor, vs.validate(d));
    d = base;
    d.preprocessing_version = "\xff";
    try std.testing.expectError(error.InvalidDescriptor, vs.validate(d));
    d = base;
    d.model_id = "a\x00b";
    try std.testing.expectError(error.InvalidDescriptor, vs.validate(d));
    d = base;
    d.dims = 0;
    try std.testing.expectError(error.InvalidDescriptor, vs.validate(d));
    d.dims = 65537;
    try std.testing.expectError(error.InvalidDescriptor, vs.validate(d));
    d = base;
    d.score_rule = 2;
    try std.testing.expectError(error.InvalidDescriptor, vs.validate(d));
    d = base;
    d.weights = .{ .present = [_]u8{2} ++ [_]u8{0xab} ** 32 };
    try std.testing.expectError(error.InvalidDescriptor, vs.validate(d));
    // Too-small output buffer: refused, buffer untouched.
    var small: [64]u8 = .{0x5a} ** 64;
    try std.testing.expectError(error.InvalidDescriptor, vs.encode(base, &small));
    for (small) |byte| try std.testing.expectEqual(@as(u8, 0x5a), byte);
}

test "text form: malformed and other alg_ids refused; equality includes alg_id (PROVISIONAL)" {
    const f = FIXTURES_PROVISIONAL[0];
    try std.testing.expectError(error.InvalidDescriptor, vs.parseText(f.space_id[2..]));
    var upper: vs.Text = undefined;
    @memcpy(&upper, f.space_id);
    for (&upper) |*ch| ch.* = std.ascii.toUpper(ch.*);
    try std.testing.expectError(error.InvalidDescriptor, vs.parseText(&upper));
    try std.testing.expectError(error.InvalidDescriptor, vs.parseText(f.alg2));
    const id = try vs.parseText(f.space_id);
    var other = id;
    other[0] = 2;
    try std.testing.expect(!vs.eql(id, other));
}
