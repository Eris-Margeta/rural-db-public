//! V-MERKLE-LEAF r1 tests. Expected values are PROVISIONAL: computed by a separate Python
//! hashlib model.
//! They were not taken from the Zig code.
const std = @import("std");
const vm = @import("vector_merkle.zig");
const vs = @import("vector_space.zig");

const space: vs.SpaceId = [_]u8{1} ++ [_]u8{0x5a} ** 32;
const ids = [_][]const u8{ "id00", "id01", "id02", "id03", "id04", "id05", "id06", "id07", "id08", "id09", "id10", "id11", "id12", "id13", "id14", "id15", "id16" };
const vecs = blk: {
    var v: [17][3]f32 = undefined;
    for (&v, 0..) |*row, i| row.* = .{ @floatFromInt(i), -0.5 * @as(f32, @floatFromInt(i)), 0.25 };
    break :blk v;
};

fn entries(comptime n: usize) [n]vm.Entry {
    var out: [n]vm.Entry = undefined;
    for (&out, 0..) |*e, i| e.* = .{ .id = ids[i], .revision = @intCast(i + 1), .vector = &vecs[i] };
    return out;
}

fn hex(comptime n: usize, s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

const LEAVES_PROVISIONAL = [_][]const u8{
    "485d9925b276faeed58d3f3c3a9ae74828e4b40915f2f22a8faceb7abd7915a5",
    "7399ed3d3b93bef4d710a4f620c3c867c386b191de260d8cb97543e000c1a37b",
    "d170c138934c53514bfd650068d8d332de5e68c47f9c454889fc8214958cbdb7",
    "3e525f5c56c5939f2cebf4405d934f66484ecb50e999a52ac660d87802560a24",
    "c7856b044f73bfe42cf0ec747b6dac68e9d17c9f5639a79eba5ab06196f5c2c8",
    "1678df3b943f7a6a69ec047d3fd64301965fd4028e34e76abebe0e355536f868",
    "76726428c19b26c34d31da7bc49b630e9cca593efbb64855804bfec4183f6f37",
    "bc37ca12e0e9a68c21015398c1b4e9bc026c9bafc11d23ffd075f7121b4ed0cc",
    "fde204c9568f5f7aad253255566c2cd2cc0946b1db37174c8d29066feb7218aa",
    "f1a3e2dd08107aca7aa407da30df0c1159b533f69dab288241c5c34ac98b15bb",
    "db6a1c524e0e1c51c185f27efc145360f835b8367a637d973d2df6ec2f6d4f6c",
    "596e5a5ffc1db67e0bd93155a418d94823fe3221acca98b4e8944b70dfc4d9e3",
    "3aca81adc4002e5f824ed484af3767a0f6d41d94d8a5d9ca44abf50deefea4b2",
    "647135269245d1b8dce9f4964a01b5e802e1aa294cd3e77186373f6ee4037cd0",
    "0ab08b71308eece7ff581194b29aaf9848b16c065b0e3403f2d4f70b7c6ab4ff",
    "053d3a39c29445fcd7107f81e569a4015c5e0618b010ac98492ca0b45ae366f4",
    "34670b577b24993d43fd706fe2288beb38fbb69d0d61c894ef97a3c9cd587da2",
};
const RootCase = struct { n: usize, root: []const u8 };
const ROOTS_PROVISIONAL = [_]RootCase{
    .{ .n = 0, .root = "012785b592796aef6cca78e9efd3bec7dac6e79042ec163407c99dfee2eb79b453" },
    .{ .n = 1, .root = "01485d9925b276faeed58d3f3c3a9ae74828e4b40915f2f22a8faceb7abd7915a5" },
    .{ .n = 2, .root = "011945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871" },
    .{ .n = 3, .root = "018ae8281155305227102501d160be1f6f0b1833b2fb50165f9e375d2dc1cc2eaf" },
    .{ .n = 4, .root = "01e27fdf3ebb8b2750e0b6683865b67daefdca8611e78b3c427741413fa169c417" },
    .{ .n = 5, .root = "01eef634318d934d02dc9de74848d5f0170d826d51649e6e805c1a644dbe117912" },
    .{ .n = 7, .root = "01faf3985bb4e1ea0d834dce15a9b75e16bb22b4a774a7c54bd64304a7eb8607cf" },
    .{ .n = 8, .root = "015f0a9faecc4fb9151e4d0cfc69309d621fe3767169ffa0fa2b6c50d651cd8bca" },
    .{ .n = 9, .root = "015f5c4ddddd9d993e9d836f3d913c55f4752e8cafbc5a38c402bc6ee9e8eab697" },
    .{ .n = 15, .root = "01990509ed0296bb5f40b2e27720dde5a39403177e4132f4d717dd344b1b7c8a87" },
    .{ .n = 16, .root = "01f25ab9f00d03ef32d7dbc1d5115f1903e660ad50f4e328aec2b5c54ac6bd3444" },
    .{ .n = 17, .root = "0189d44257b738cd9929109fe502bffff751551c6b79a0839dd1fb6632d727e20b" },
};

test "V-MERKLE-LEAF: constants" {
    try std.testing.expectEqualStrings("rural.vector-merkle-leaf/1", vm.leaf_domain);
    try std.testing.expectEqualStrings("rural.vector-merkle-node/1", vm.node_domain);
    try std.testing.expectEqual(@as(u8, 1), vm.alg_sha256);
    try std.testing.expectEqual(@as(usize, 33), @sizeOf(vm.Root));
    try std.testing.expect(!std.mem.eql(u8, vm.leaf_domain, vm.node_domain));
}

test "V-MERKLE-LEAF: leaf hashes match the oracle (PROVISIONAL)" {
    const es = entries(17);
    for (es, LEAVES_PROVISIONAL) |e, want| {
        try std.testing.expectEqual(hex(32, want), try vm.leafHash(space, e));
    }
}

test "V-MERKLE-LEAF: roots for 0, 1, 2, 3 and 2^k+-1 leaves match the oracle (PROVISIONAL)" {
    const es = entries(17);
    var scratch: [17]vm.Hash = undefined;
    for (ROOTS_PROVISIONAL) |c| {
        const r = try vm.root(space, es[0..c.n], &scratch);
        try std.testing.expectEqual(hex(33, c.root), r);
        try std.testing.expectEqual(@as(u8, 1), r[0]);
    }
}

test "V-MERKLE-LEAF: reduction rule (pairing, odd promotion, single leaf, empty constant)" {
    const es = entries(5);
    var l: [5]vm.Hash = undefined;
    for (es, &l) |e, *h| h.* = try vm.leafHash(space, e);
    var s: [5]vm.Hash = undefined;
    try std.testing.expectEqual(vm.publish(l[0]), try vm.root(space, es[0..1], &s));
    try std.testing.expectEqual(vm.publish(vm.nodeHash(l[0], l[1])), try vm.root(space, es[0..2], &s));
    try std.testing.expectEqual(vm.publish(vm.nodeHash(vm.nodeHash(l[0], l[1]), l[2])), try vm.root(space, es[0..3], &s));
    const left = vm.nodeHash(vm.nodeHash(l[0], l[1]), vm.nodeHash(l[2], l[3]));
    try std.testing.expectEqual(vm.publish(vm.nodeHash(left, l[4])), try vm.root(space, es[0..5], &s));
    try std.testing.expectEqual(hex(32, "2785b592796aef6cca78e9efd3bec7dac6e79042ec163407c99dfee2eb79b453"), vm.emptyHash());
    try std.testing.expectEqual(vm.publish(vm.emptyHash()), try vm.root(space, es[0..0], s[0..0]));
    var none: [0]vm.Hash = .{};
    try std.testing.expectEqual(vm.emptyHash(), vm.rootOfLeaves(&none));
}

test "V-MERKLE-LEAF: ordering, duplicate and unsorted input are rejected" {
    var s: [4]vm.Hash = undefined;
    const ok = [_]f32{1};
    const dup = [_]vm.Entry{ .{ .id = "a", .revision = 1, .vector = &ok }, .{ .id = "a", .revision = 2, .vector = &ok } };
    try std.testing.expectError(error.DuplicateId, vm.root(space, &dup, &s));
    const unsorted = [_]vm.Entry{ .{ .id = "b", .revision = 1, .vector = &ok }, .{ .id = "a", .revision = 1, .vector = &ok } };
    try std.testing.expectError(error.UnsortedInput, vm.root(space, &unsorted, &s));
    // Byte order, not length order: "ab" < "b", and a prefix sorts first ("a" < "ab").
    const bytes_order = [_]vm.Entry{ .{ .id = "a", .revision = 1, .vector = &ok }, .{ .id = "ab", .revision = 1, .vector = &ok }, .{ .id = "b", .revision = 1, .vector = &ok } };
    _ = try vm.root(space, &bytes_order, &s);
    // A swapped pair changes nothing about validity elsewhere: the first offending pair decides.
    const late = [_]vm.Entry{ .{ .id = "a", .revision = 1, .vector = &ok }, .{ .id = "c", .revision = 1, .vector = &ok }, .{ .id = "b", .revision = 1, .vector = &ok } };
    try std.testing.expectError(error.UnsortedInput, vm.root(space, &late, &s));
    // Input order decides between refusals: an invalid id before the duplicate wins.
    const bad_first = [_]vm.Entry{ .{ .id = "a", .revision = 1, .vector = &ok }, .{ .id = "", .revision = 1, .vector = &ok }, .{ .id = "a", .revision = 1, .vector = &ok } };
    try std.testing.expectError(error.InvalidInput, vm.root(space, &bad_first, &s));
}

test "V-MERKLE-LEAF: domain separation (leaf is not node; alg_id and space_id are in the preimage)" {
    // The leaf preimage of entry 0 hashed under the node domain (oracle) differs from the leaf.
    const es = entries(1);
    const l0 = try vm.leafHash(space, es[0]);
    try std.testing.expect(!std.mem.eql(u8, &l0, &hex(32, "85a21fd62f800027c213fa373458cca576662a39a7c0ccf36b7bafc96cd3d26b")));
    try std.testing.expectEqual(hex(32, "8afb9777233bf3f0f73b4790d992a9f0af76e7ac63bdfc8c7c165e90d562feb7"), try vm.leafHash([_]u8{1} ++ [_]u8{0xa5} ** 32, es[0]));
    // A node over two leaves never equals either leaf, and the empty root differs from every leaf.
    try std.testing.expect(!std.mem.eql(u8, &vm.nodeHash(l0, l0), &l0));
    try std.testing.expect(!std.mem.eql(u8, &vm.emptyHash(), &l0));
    // Equality covers the alg_id byte.
    var other = vm.publish(l0);
    other[0] = 2;
    try std.testing.expect(!vm.eql(vm.publish(l0), other));
    try std.testing.expect(vm.eql(vm.publish(l0), vm.publish(l0)));
}

test "V-MERKLE-LEAF: every field is bound (-0 vs +0, revision, UTF-8 id, 160-byte id, max revision) (PROVISIONAL)" {
    const nz = [_]f32{ @bitCast(@as(u32, 0x80000000)), @bitCast(@as(u32, 0x80000000)), 0.25 };
    const pz = [_]f32{ 0, 0, 0.25 };
    const one = [_]f32{1};
    const sub = [_]f32{@bitCast(@as(u32, 1))};
    try std.testing.expectEqual(hex(32, "a8038ad65d705f72d4e092a90013b7dc792a3560f008b20e9c03cda0fce5d6c8"), try vm.leafHash(space, .{ .id = "id00", .revision = 1, .vector = &nz }));
    try std.testing.expectEqual(hex(32, "9819697c4b2a2d5a49d95adb28574a001b663283ef4996ff4da19b2ef734a05e"), try vm.leafHash(space, .{ .id = "id00", .revision = 1, .vector = &pz }));
    try std.testing.expectEqual(hex(32, "2719a16b01ac340adec78c8e7da3ce6598394a0a6a4aba5d04bbe7f3f0b2ac5b"), try vm.leafHash(space, .{ .id = "id00", .revision = 2, .vector = &vecs[0] }));
    try std.testing.expectEqual(hex(32, "5f3c4488dee9c1fd605e229d37b260bf7c04d0c408e879fe6d7583c46106de99"), try vm.leafHash(space, .{ .id = "mod\u{e8}le", .revision = 7, .vector = &one }));
    try std.testing.expectEqual(hex(32, "2ef06071f9bd201b82dd3d4bde5f1a2c00b53c188b4a58769b3378615385cf9c"), try vm.leafHash(space, .{ .id = "a" ** 160, .revision = 0, .vector = &one }));
    try std.testing.expectEqual(hex(32, "dc3ce67c91ba8158d0e37628f761628700265293b51be5b5ec7a51c5bbd79073"), try vm.leafHash(space, .{ .id = "z", .revision = std.math.maxInt(u64), .vector = &sub }));
}

test "V-MERKLE-LEAF: invalid inputs are InvalidInput" {
    const one = [_]f32{1};
    const nan = [_]f32{ 1, std.math.nan(f32) };
    const inf = [_]f32{-std.math.inf(f32)};
    const empty = [_]f32{};
    const too_many = [_]f32{0} ** (vm.max_dims + 1);
    const bad_space: vs.SpaceId = [_]u8{2} ++ [_]u8{0x5a} ** 32;
    const cases = [_]vm.Entry{
        .{ .id = "", .revision = 1, .vector = &one },
        .{ .id = "a" ** 161, .revision = 1, .vector = &one },
        .{ .id = "\xff", .revision = 1, .vector = &one },
        .{ .id = "\xed\xa0\x80", .revision = 1, .vector = &one },
        .{ .id = "a", .revision = 1, .vector = &nan },
        .{ .id = "a", .revision = 1, .vector = &inf },
        .{ .id = "a", .revision = 1, .vector = &empty },
        .{ .id = "a", .revision = 1, .vector = &too_many },
    };
    var s: [1]vm.Hash = undefined;
    for (cases) |c| {
        try std.testing.expectError(error.InvalidInput, vm.leafHash(space, c));
        try std.testing.expectError(error.InvalidInput, vm.root(space, &.{c}, &s));
    }
    const good = [_]vm.Entry{.{ .id = "a", .revision = 1, .vector = &one }};
    try std.testing.expectError(error.InvalidInput, vm.leafHash(bad_space, good[0]));
    try std.testing.expectError(error.InvalidInput, vm.root(bad_space, &good, &s));
    try std.testing.expectError(error.InvalidInput, vm.root(space, &good, s[0..0]));
    // max_dims itself is accepted.
    const at_max = [_]f32{0} ** vm.max_dims;
    _ = try vm.leafHash(space, .{ .id = "a", .revision = 1, .vector = &at_max });
}

// ---------------------------------------------------------------------------------------------
// V-MERKLE-PROOF r1 tests. Expected sibling
// hashes, roots and labels come from a separate Python
// model.
// They were not taken from the Zig code.

const ProofCase = struct { n: usize, indices: []const usize, root: []const u8, siblings: []const []const u8 };
const PROOF_CASES = [_]ProofCase{
    .{ .n = 1, .indices = &.{0}, .root = "01485d9925b276faeed58d3f3c3a9ae74828e4b40915f2f22a8faceb7abd7915a5", .siblings = &.{} },
    .{ .n = 2, .indices = &.{0}, .root = "011945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871", .siblings = &.{"7399ed3d3b93bef4d710a4f620c3c867c386b191de260d8cb97543e000c1a37b"} },
    .{ .n = 2, .indices = &.{1}, .root = "011945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871", .siblings = &.{"485d9925b276faeed58d3f3c3a9ae74828e4b40915f2f22a8faceb7abd7915a5"} },
    .{ .n = 2, .indices = &.{ 0, 1 }, .root = "011945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871", .siblings = &.{} },
    .{ .n = 3, .indices = &.{2}, .root = "018ae8281155305227102501d160be1f6f0b1833b2fb50165f9e375d2dc1cc2eaf", .siblings = &.{"1945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871"} },
    .{ .n = 3, .indices = &.{ 0, 2 }, .root = "018ae8281155305227102501d160be1f6f0b1833b2fb50165f9e375d2dc1cc2eaf", .siblings = &.{"7399ed3d3b93bef4d710a4f620c3c867c386b191de260d8cb97543e000c1a37b"} },
    .{ .n = 5, .indices = &.{4}, .root = "01eef634318d934d02dc9de74848d5f0170d826d51649e6e805c1a644dbe117912", .siblings = &.{"e27fdf3ebb8b2750e0b6683865b67daefdca8611e78b3c427741413fa169c417"} },
    .{ .n = 5, .indices = &.{ 0, 1, 2, 3, 4 }, .root = "01eef634318d934d02dc9de74848d5f0170d826d51649e6e805c1a644dbe117912", .siblings = &.{} },
    .{ .n = 7, .indices = &.{0}, .root = "01faf3985bb4e1ea0d834dce15a9b75e16bb22b4a774a7c54bd64304a7eb8607cf", .siblings = &.{ "7399ed3d3b93bef4d710a4f620c3c867c386b191de260d8cb97543e000c1a37b", "cdad7ffcc4aafcaadb983bcf35dd9b19a58808ddde56a2573b16d606d0820b78", "7301ec2e1a5d277466097e7386f649d11490de3b937b612f8365a9debab4c12d" } },
    .{ .n = 7, .indices = &.{3}, .root = "01faf3985bb4e1ea0d834dce15a9b75e16bb22b4a774a7c54bd64304a7eb8607cf", .siblings = &.{ "d170c138934c53514bfd650068d8d332de5e68c47f9c454889fc8214958cbdb7", "1945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871", "7301ec2e1a5d277466097e7386f649d11490de3b937b612f8365a9debab4c12d" } },
    .{ .n = 7, .indices = &.{6}, .root = "01faf3985bb4e1ea0d834dce15a9b75e16bb22b4a774a7c54bd64304a7eb8607cf", .siblings = &.{ "99e4736ffc8fbb2c75a50d51811254c439d442e3f6aa9ef9b8cd612d5248a599", "e27fdf3ebb8b2750e0b6683865b67daefdca8611e78b3c427741413fa169c417" } },
    .{ .n = 7, .indices = &.{ 2, 5 }, .root = "01faf3985bb4e1ea0d834dce15a9b75e16bb22b4a774a7c54bd64304a7eb8607cf", .siblings = &.{ "3e525f5c56c5939f2cebf4405d934f66484ecb50e999a52ac660d87802560a24", "c7856b044f73bfe42cf0ec747b6dac68e9d17c9f5639a79eba5ab06196f5c2c8", "1945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871", "76726428c19b26c34d31da7bc49b630e9cca593efbb64855804bfec4183f6f37" } },
    .{ .n = 7, .indices = &.{ 3, 4, 5, 6 }, .root = "01faf3985bb4e1ea0d834dce15a9b75e16bb22b4a774a7c54bd64304a7eb8607cf", .siblings = &.{ "d170c138934c53514bfd650068d8d332de5e68c47f9c454889fc8214958cbdb7", "1945053d5b9d22bbde6fbdb006afbdd76e8fa14675fd2b7467b1811f16813871" } },
    .{ .n = 8, .indices = &.{5}, .root = "015f0a9faecc4fb9151e4d0cfc69309d621fe3767169ffa0fa2b6c50d651cd8bca", .siblings = &.{ "c7856b044f73bfe42cf0ec747b6dac68e9d17c9f5639a79eba5ab06196f5c2c8", "e3cc57cc32eaa1ee3915a6fd29a1e4c550f8b4c486919600c931c480f209a4c1", "e27fdf3ebb8b2750e0b6683865b67daefdca8611e78b3c427741413fa169c417" } },
    .{ .n = 8, .indices = &.{ 0, 7 }, .root = "015f0a9faecc4fb9151e4d0cfc69309d621fe3767169ffa0fa2b6c50d651cd8bca", .siblings = &.{ "7399ed3d3b93bef4d710a4f620c3c867c386b191de260d8cb97543e000c1a37b", "76726428c19b26c34d31da7bc49b630e9cca593efbb64855804bfec4183f6f37", "cdad7ffcc4aafcaadb983bcf35dd9b19a58808ddde56a2573b16d606d0820b78", "99e4736ffc8fbb2c75a50d51811254c439d442e3f6aa9ef9b8cd612d5248a599" } },
    .{ .n = 9, .indices = &.{8}, .root = "015f5c4ddddd9d993e9d836f3d913c55f4752e8cafbc5a38c402bc6ee9e8eab697", .siblings = &.{"5f0a9faecc4fb9151e4d0cfc69309d621fe3767169ffa0fa2b6c50d651cd8bca"} },
    .{ .n = 16, .indices = &.{10}, .root = "01f25ab9f00d03ef32d7dbc1d5115f1903e660ad50f4e328aec2b5c54ac6bd3444", .siblings = &.{ "596e5a5ffc1db67e0bd93155a418d94823fe3221acca98b4e8944b70dfc4d9e3", "caeffadfbd158acd73fb29ca8c3b3f21f7f2a9071baaa5bead2ec07535e14d34", "e8d9bfe770d4d23b3a84f4d8ef11cee88f19e0eb72ef90319964ca336953d93d", "5f0a9faecc4fb9151e4d0cfc69309d621fe3767169ffa0fa2b6c50d651cd8bca" } },
    .{ .n = 17, .indices = &.{0}, .root = "0189d44257b738cd9929109fe502bffff751551c6b79a0839dd1fb6632d727e20b", .siblings = &.{ "7399ed3d3b93bef4d710a4f620c3c867c386b191de260d8cb97543e000c1a37b", "cdad7ffcc4aafcaadb983bcf35dd9b19a58808ddde56a2573b16d606d0820b78", "3477abde879ba22a807be29cb8f5d0ad4bd78aa5ad96f7d9021fcc63b95f0cbf", "8940631b7f00cc497d9a539e02a4f2657fb528f053cbf7f1cddb3664418e1911", "34670b577b24993d43fd706fe2288beb38fbb69d0d61c894ef97a3c9cd587da2" } },
    .{ .n = 17, .indices = &.{16}, .root = "0189d44257b738cd9929109fe502bffff751551c6b79a0839dd1fb6632d727e20b", .siblings = &.{"f25ab9f00d03ef32d7dbc1d5115f1903e660ad50f4e328aec2b5c54ac6bd3444"} },
    .{ .n = 17, .indices = &.{ 0, 16 }, .root = "0189d44257b738cd9929109fe502bffff751551c6b79a0839dd1fb6632d727e20b", .siblings = &.{ "7399ed3d3b93bef4d710a4f620c3c867c386b191de260d8cb97543e000c1a37b", "cdad7ffcc4aafcaadb983bcf35dd9b19a58808ddde56a2573b16d606d0820b78", "3477abde879ba22a807be29cb8f5d0ad4bd78aa5ad96f7d9021fcc63b95f0cbf", "8940631b7f00cc497d9a539e02a4f2657fb528f053cbf7f1cddb3664418e1911" } },
    .{ .n = 17, .indices = &.{ 1, 2, 9, 15 }, .root = "0189d44257b738cd9929109fe502bffff751551c6b79a0839dd1fb6632d727e20b", .siblings = &.{ "485d9925b276faeed58d3f3c3a9ae74828e4b40915f2f22a8faceb7abd7915a5", "3e525f5c56c5939f2cebf4405d934f66484ecb50e999a52ac660d87802560a24", "fde204c9568f5f7aad253255566c2cd2cc0946b1db37174c8d29066feb7218aa", "0ab08b71308eece7ff581194b29aaf9848b16c065b0e3403f2d4f70b7c6ab4ff", "b8b0dc45ce3ecb7eba4e93f4b41cf70116243364d9c176e2968026f0cf08111e", "89b9d380d40fa70524edaf3f8722e814fed4ad627ec50678c2beda1183e2d4e4", "3477abde879ba22a807be29cb8f5d0ad4bd78aa5ad96f7d9021fcc63b95f0cbf", "34670b577b24993d43fd706fe2288beb38fbb69d0d61c894ef97a3c9cd587da2" } },
};
const WRONG_REVISION_LEAF = "53587708fa6f029b0b5268d1ea7edb0c0969ada78c243d4e52fbbb8e225dc068";
const LABEL_DOT = [_]u64{ 0x3fe8000000000000, 0x4000cccccd000000, 0x400b99999a000000, 0x4013333333800000, 0x401899999a000000, 0x401e000000800000, 0x4021b33333800000, 0x4024666666c00000, 0x402719999a000000, 0x4029cccccd400000, 0x402c800000800000, 0x402f333333c00000, 0x4030f33333800000, 0x40324ccccd200000, 0x4033a66666c00000, 0x4035000000600000, 0x403659999a000000 };
const LABEL_L2 = [_]u64{ 0x402ba51eb8547ae1, 0x4028beb851d47ae1, 0x402ad851eb547ae1, 0x4030f8f5c26a3d71, 0x403705c28f2a3d71, 0x403f928f5bea3d71, 0x40454fae14551eb8, 0x404c16147ab51eb8, 0x40520e3d708a8f5c, 0x4056b170a3ba8f5c, 0x405bf4a3d6ea8f5c, 0x4060ebeb850d47ae, 0x40642d851ea547ae, 0x4067bf1eb83d47ae, 0x406ba0b851d547ae, 0x406fd251eb6d47ae, 0x407229f5c282a3d7 };

test "V-MERKLE-PROOF: single and multi-leaf proofs match the oracle and verify; every tampered sibling fails" {
    const es = entries(17);
    var level: [17]vm.Hash = undefined;
    var pos: [17]usize = undefined;
    var out = [_]vm.Hash{[_]u8{0} ** 32} ** (17 * 5);
    var scratch: [17]vm.Hash = undefined;
    var mem: [17]vm.Member = undefined;
    var slots: [17]vm.Slot = undefined;
    for (PROOF_CASES) |c| {
        const sib = try vm.prove(space, es[0..c.n], c.indices, &level, &pos, &out);
        try std.testing.expectEqual(c.siblings.len, sib.len);
        for (c.siblings, sib) |want, got| try std.testing.expectEqual(hex(32, want), got);
        try std.testing.expect(sib.len <= try vm.maxProofLen(c.n, c.indices.len));
        const r = try vm.root(space, es[0..c.n], &scratch);
        try std.testing.expectEqual(hex(33, c.root), r);
        for (c.indices, 0..) |p, i| mem[i] = .{ .index = p, .entry = es[p] };
        const ms = mem[0..c.indices.len];
        try std.testing.expect(try vm.verify(space, r, c.n, ms, sib, &slots));
        for (0..sib.len) |t| {
            sib[t][0] ^= 1;
            try std.testing.expect(!try vm.verify(space, r, c.n, ms, sib, &slots));
            sib[t][0] ^= 1;
        }
        try std.testing.expectError(error.InvalidProof, vm.verify(space, r, c.n, ms, out[0 .. sib.len + 1], &slots));
        if (sib.len > 0) try std.testing.expectError(error.InvalidProof, vm.verify(space, r, c.n, ms, sib[0 .. sib.len - 1], &slots));
    }
}

test "V-MERKLE-PROOF: proveLeaves on leaf hashes equals prove on entries" {
    const es = entries(9);
    var leaves: [9]vm.Hash = undefined;
    for (es, &leaves) |e, *h| h.* = try vm.leafHash(space, e);
    var level: [9]vm.Hash = undefined;
    var pos: [9]usize = undefined;
    var a: [36]vm.Hash = undefined;
    var b: [36]vm.Hash = undefined;
    const sa = try vm.prove(space, &es, &.{ 1, 4, 8 }, &level, &pos, &a);
    const sb = try vm.proveLeaves(&leaves, &.{ 1, 4, 8 }, &pos, &b);
    try std.testing.expectEqual(sa.len, sb.len);
    for (sa, sb) |x, y| try std.testing.expectEqual(x, y);
}

test "V-MERKLE-PROOF: wrong alg_id, out-of-range index, bad indices, wrong row, wrong sibling count" {
    const es = entries(7);
    var level: [7]vm.Hash = undefined;
    var pos: [7]usize = undefined;
    var out: [21]vm.Hash = undefined;
    var slots: [7]vm.Slot = undefined;
    var scratch: [7]vm.Hash = undefined;
    const r = try vm.root(space, &es, &scratch);
    const sib = try vm.prove(space, &es, &.{3}, &level, &pos, &out);
    const good = [_]vm.Member{.{ .index = 3, .entry = es[3] }};
    try std.testing.expect(try vm.verify(space, r, 7, &good, sib, &slots));
    // A root under another alg_id is refused, never compared (D10.3).
    var r2 = r;
    r2[0] = 2;
    try std.testing.expectError(error.UnsupportedAlg, vm.verify(space, r2, 7, &good, sib, &slots));
    const bad_space: vs.SpaceId = [_]u8{2} ++ [_]u8{0x5a} ** 32;
    try std.testing.expectError(error.InvalidInput, vm.verify(bad_space, r, 7, &good, sib, &slots));
    try std.testing.expectError(error.InvalidInput, vm.prove(bad_space, &es, &.{3}, &level, &pos, &out));
    // Out-of-range index.
    try std.testing.expectError(error.InvalidInput, vm.prove(space, &es, &.{7}, &level, &pos, &out));
    const oor = [_]vm.Member{.{ .index = 7, .entry = es[3] }};
    try std.testing.expectError(error.InvalidInput, vm.verify(space, r, 7, &oor, sib, &slots));
    // Indices must be strictly ascending and non-empty; leaf_count must be 1..max_leaves.
    try std.testing.expectError(error.InvalidInput, vm.prove(space, &es, &.{ 3, 2 }, &level, &pos, &out));
    try std.testing.expectError(error.InvalidInput, vm.prove(space, &es, &.{ 3, 3 }, &level, &pos, &out));
    try std.testing.expectError(error.InvalidInput, vm.prove(space, &es, &.{}, &level, &pos, &out));
    try std.testing.expectError(error.InvalidInput, vm.verify(space, r, 7, &.{}, sib, &slots));
    try std.testing.expectError(error.InvalidInput, vm.verify(space, r, 0, &good, sib, &slots));
    try std.testing.expectError(error.InvalidInput, vm.prove(space, es[0..0], &.{0}, &level, &pos, &out));
    // Short scratch or output buffers.
    try std.testing.expectError(error.InvalidInput, vm.prove(space, &es, &.{3}, &level, &pos, out[0..2]));
    try std.testing.expectError(error.InvalidInput, vm.verify(space, r, 7, &good, sib, slots[0..0]));
    // The row is bound: another revision, or the right row at another index, verifies false.
    var bad = good;
    bad[0].entry.revision = 99;
    try std.testing.expectEqual(hex(32, WRONG_REVISION_LEAF), try vm.leafHash(space, bad[0].entry));
    try std.testing.expect(!try vm.verify(space, r, 7, &bad, sib, &slots));
    var moved = good;
    moved[0].index = 2;
    try std.testing.expect(!try vm.verify(space, r, 7, &moved, sib, &slots));
    // Members: index order first, then id order against the previous member.
    const swapped_index = [_]vm.Member{ .{ .index = 3, .entry = es[3] }, .{ .index = 2, .entry = es[2] } };
    try std.testing.expectError(error.InvalidInput, vm.verify(space, r, 7, &swapped_index, sib, &slots));
    const swapped_id = [_]vm.Member{ .{ .index = 2, .entry = es[3] }, .{ .index = 3, .entry = es[2] } };
    try std.testing.expectError(error.UnsortedInput, vm.verify(space, r, 7, &swapped_id, sib, &slots));
    const dup_id = [_]vm.Member{ .{ .index = 2, .entry = es[2] }, .{ .index = 3, .entry = es[2] } };
    try std.testing.expectError(error.DuplicateId, vm.verify(space, r, 7, &dup_id, sib, &slots));
    // Unsorted entries are refused by prove as by root.
    const unsorted = [_]vm.Entry{ es[1], es[0] };
    try std.testing.expectError(error.UnsortedInput, vm.prove(space, &unsorted, &.{0}, &level, &pos, &out));
}

test "V-MERKLE-PROOF: maxProofLen" {
    try std.testing.expectEqual(@as(usize, 0), try vm.maxProofLen(1, 1));
    try std.testing.expectEqual(@as(usize, 5), try vm.maxProofLen(17, 1));
    try std.testing.expectEqual(@as(usize, 12), try vm.maxProofLen(7, 4));
    try std.testing.expectEqual(@as(usize, 32), try vm.maxProofLen(vm.max_leaves, 1));
    try std.testing.expectError(error.InvalidInput, vm.maxProofLen(0, 1));
    try std.testing.expectError(error.InvalidInput, vm.maxProofLen(3, 4));
    try std.testing.expectError(error.InvalidInput, vm.maxProofLen(3, 0));
}

test "V-MERKLE-PROOF: proved rows rescore locally to their D1.5 labels (D9.2)" {
    const q = [_]f32{ 0.1, -2.5, 3.0 };
    for (0..17) |i| {
        const d: f64 = @bitCast(LABEL_DOT[i]);
        const l2: f64 = @bitCast(LABEL_L2[i]);
        try std.testing.expectEqual(LABEL_DOT[i], @as(u64, @bitCast((try vm.rescore(.dot, &q, &vecs[i])).value)));
        try std.testing.expectEqual(LABEL_L2[i], @as(u64, @bitCast((try vm.rescore(.squared_l2, &q, &vecs[i])).value)));
        try std.testing.expect(try vm.labelMatches(.dot, &q, &vecs[i], d));
        try std.testing.expect(try vm.labelMatches(.squared_l2, &q, &vecs[i], l2));
        try std.testing.expect(!try vm.labelMatches(.dot, &q, &vecs[i], std.math.nextAfter(f64, d, std.math.inf(f64))));
        try std.testing.expect(!try vm.labelMatches(.dot, &q, &vecs[i], std.math.nan(f64)));
    }
    const qc = [_]f32{ 3, 4 };
    try std.testing.expect(try vm.labelMatches(.cosine, &qc, &[_]f32{ 1, 0 }, 0.6));
    try std.testing.expect(try vm.labelMatches(.cosine, &qc, &[_]f32{ -4, 3 }, 0.0));
    try std.testing.expect(try vm.labelMatches(.cosine, &qc, &[_]f32{ 6, 8 }, 1.0));
    try std.testing.expect(try vm.labelMatches(.cosine, &qc, &[_]f32{ 0, -1 }, -0.8));
    try std.testing.expect(try vm.labelMatches(.cosine, &qc, &[_]f32{ -3, -4 }, -1.0));
    // Refusals pass through from V-EXACT-ACC.
    try std.testing.expectError(error.DimensionMismatch, vm.rescore(.dot, &q, &qc));
    try std.testing.expectError(error.ZeroNorm, vm.rescore(.cosine, &qc, &[_]f32{ 0, 0 }));
    try std.testing.expectError(error.NonFiniteInput, vm.rescore(.dot, &qc, &[_]f32{ std.math.nan(f32), 1 }));
}
