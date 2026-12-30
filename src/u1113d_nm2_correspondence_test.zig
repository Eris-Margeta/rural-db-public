//! Property and hostile suite for src/storage/nm2_main_data_correspondence.zig
//! (namespace-1 request/presence/staged-row correspondence check).
//! Pure buffers, no IO. Root test file at src/ so relative imports stay inside
//! the module path; does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_nm2_correspondence_test.zig
const std = @import("std");
const testing = std.testing;
const state = @import("engine/state.zig");
const disk = @import("storage/paged_store.zig");
const corr = @import("storage/nm2_main_data_correspondence.zig");

const keys = [_][]const u8{ "a", "b", "bb", "c", "k\x00", "zz", "\xff", "m" };
const values = [_][]const u8{ "v1", "", "value-two", "\x00\x01" };

fn request(mutations: []const state.Mutation, branch: u64) state.Request {
    return .{
        .receipt_epoch = 1,
        .context = .{ .authorization_epoch = 1, .catalog_version = 1 },
        .request_id = @splat(7),
        .request_hash = @splat(9),
        .command = .{ .batch = .{ .branch_id = branch, .expected_head = 0, .mutations = mutations } },
    };
}

fn physical(buf: []u8, key: []const u8) []const u8 {
    buf[0] = 1;
    std.mem.writeInt(u64, buf[1..9], 1, .big);
    @memcpy(buf[9..][0..key.len], key);
    return buf[0 .. 9 + key.len];
}

/// A valid case built from an independent model.
const Case = struct {
    muts: [8]state.Mutation = undefined,
    n_muts: usize = 0,
    obs: [8]corr.Presence = undefined,
    staged: [8]disk.Mutation = undefined,
    phys: [8][32]u8 = undefined,
    n_keys: usize = 0,
    before: u64 = 0,
    after: u64 = 0,

    fn build(self: *Case, r: std.Random) void {
        // Distinct key set and initial presence.
        var pool: [keys.len]usize = undefined;
        for (&pool, 0..) |*p, i| p.* = i;
        r.shuffle(usize, &pool);
        const nk = 1 + r.uintLessThan(usize, 5);
        var initial: [8]bool = undefined;
        var present: [8]bool = undefined;
        var last_value: [8]?[]const u8 = @splat(null);
        for (0..nk) |i| {
            initial[i] = r.boolean();
            present[i] = initial[i];
        }
        // Each key appears at least once; total mutations <= 8; every step legal.
        var order: [8]usize = undefined;
        for (0..nk) |i| order[i] = i;
        var total = nk;
        const extra = r.uintAtMost(usize, 8 - nk);
        for (0..extra) |j| order[nk + j] = r.uintLessThan(usize, nk);
        total += extra;
        r.shuffle(usize, order[0..total]);
        self.n_muts = 0;
        for (order[0..total]) |ki| {
            const key = keys[pool[ki]];
            const v = values[r.uintLessThan(usize, values.len)];
            const m: state.Mutation = if (present[ki]) switch (r.uintLessThan(u8, 2)) {
                0 => .{ .put = .{ .key = key, .value = v } },
                else => .{ .delete = key },
            } else switch (r.uintLessThan(u8, 2)) {
                0 => .{ .put = .{ .key = key, .value = v } },
                else => .{ .create = .{ .key = key, .value = v } },
            };
            switch (m) {
                .delete => {
                    present[ki] = false;
                    last_value[ki] = null;
                },
                else => {
                    present[ki] = true;
                    last_value[ki] = v;
                },
            }
            self.muts[self.n_muts] = m;
            self.n_muts += 1;
        }
        self.n_keys = nk;
        var initial_count: u64 = 0;
        var inserted: u64 = 0;
        var deleted: u64 = 0;
        for (0..nk) |i| {
            if (initial[i]) initial_count += 1;
            if (!initial[i] and present[i]) inserted += 1;
            if (initial[i] and !present[i]) deleted += 1;
        }
        self.before = initial_count + r.uintAtMost(u64, 3);
        self.after = self.before + inserted - deleted;
        // Observations in random order.
        var obs_order: [8]usize = undefined;
        for (0..nk) |i| obs_order[i] = i;
        r.shuffle(usize, obs_order[0..nk]);
        for (obs_order[0..nk], 0..) |ki, j| self.obs[j] = .{ .key = keys[pool[ki]], .present = initial[ki] };
        // Staged physical rows sorted by key bytes.
        var sorted: [8]usize = undefined;
        for (0..nk) |i| sorted[i] = i;
        const Ctx = struct {
            pool: []const usize,
            fn less(ctx: @This(), a: usize, b: usize) bool {
                return std.mem.order(u8, keys[ctx.pool[a]], keys[ctx.pool[b]]) == .lt;
            }
        };
        std.mem.sort(usize, sorted[0..nk], Ctx{ .pool = &pool }, Ctx.less);
        for (sorted[0..nk], 0..) |ki, j| {
            self.staged[j] = .{ .key = physical(&self.phys[j], keys[pool[ki]]), .value = last_value[ki] };
        }
    }
    fn run(self: *const Case) !void {
        return corr.validate(request(self.muts[0..self.n_muts], 1), self.obs[0..self.n_keys], self.staged[0..self.n_keys], self.before, self.after);
    }
};

fn expectRefused(c: *const Case) !void {
    if (c.run()) |_| {
        return error.TestExpectedRefusal;
    } else |_| {}
}

test "property: model-built correspondences validate; every single corruption is refused" {
    var seed: u64 = 1;
    var cases: usize = 0;
    while (seed <= 3000) : (seed += 1) {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        var c: Case = .{};
        c.build(r);
        try c.run();
        cases += 1;

        var h = c;
        h.after +%= 1;
        try expectRefused(&h);
        h = c;
        h.after -%= 1;
        try expectRefused(&h);
        // Flip one observed presence.
        h = c;
        const oi = r.uintLessThan(usize, c.n_keys);
        h.obs[oi].present = !h.obs[oi].present;
        try expectRefused(&h);
        // Observation set: drop one / duplicate one / unknown key.
        h = c;
        h.n_keys -= 1;
        try expectRefused(&h);
        if (c.n_keys >= 2) {
            h = c;
            h.obs[0] = h.obs[1];
            try expectRefused(&h);
            // Swap two staged rows (breaks strict order).
            h = c;
            std.mem.swap(disk.Mutation, &h.staged[0], &h.staged[1]);
            try expectRefused(&h);
            h = c;
            h.staged[1] = h.staged[0];
            try expectRefused(&h);
        }
        h = c;
        h.obs[oi].key = "not-in-request";
        try expectRefused(&h);
        // Staged value corruption.
        h = c;
        const si = r.uintLessThan(usize, c.n_keys);
        h.staged[si].value = if (c.staged[si].value) |v| (if (v.len == 0) "x" else v[0 .. v.len - 1]) else "ghost";
        try expectRefused(&h);
        if (c.staged[si].value != null) {
            h = c;
            h.staged[si].value = null;
            try expectRefused(&h);
        }
        // Staged physical prefix corruption: version byte, branch, truncation.
        h = c;
        var bad: [32]u8 = undefined;
        @memcpy(bad[0..c.staged[si].key.len], c.staged[si].key);
        bad[r.uintLessThan(usize, 9)] ^= @as(u8, 1) << r.int(u3);
        h.staged[si].key = bad[0..c.staged[si].key.len];
        try expectRefused(&h);
        h = c;
        h.staged[si].key = c.staged[si].key[0..9];
        try expectRefused(&h);
        // Fewer prior records than observed present ones.
        var present_obs: u64 = 0;
        for (c.obs[0..c.n_keys]) |o| present_obs += @intFromBool(o.present);
        if (present_obs > 0) {
            h = c;
            const shrink = c.before - present_obs + 1;
            h.before -= shrink;
            h.after -%= shrink;
            try expectRefused(&h);
        }
    }
    try testing.expect(cases == 3000);
}

test "illegal mutation sequences refuse with the engine presence errors" {
    var buf: [32]u8 = undefined;
    const staged = [_]disk.Mutation{.{ .key = physical(&buf, "a"), .value = "v" }};
    const create_present = [_]state.Mutation{.{ .create = .{ .key = "a", .value = "v" } }};
    try testing.expectError(error.RecordExists, corr.validate(request(&create_present, 1), &.{.{ .key = "a", .present = true }}, &staged, 1, 1));
    const delete_absent = [_]state.Mutation{.{ .delete = "a" }};
    const staged_del = [_]disk.Mutation{.{ .key = physical(&buf, "a"), .value = null }};
    try testing.expectError(error.MissingRecord, corr.validate(request(&delete_absent, 1), &.{.{ .key = "a", .present = false }}, &staged_del, 0, 0));
    const create_twice = [_]state.Mutation{ .{ .create = .{ .key = "a", .value = "v" } }, .{ .create = .{ .key = "a", .value = "w" } } };
    try testing.expectError(error.RecordExists, corr.validate(request(&create_twice, 1), &.{.{ .key = "a", .present = false }}, &staged, 0, 1));
    // The last write wins for the staged value.
    const put_twice = [_]state.Mutation{ .{ .put = .{ .key = "a", .value = "v" } }, .{ .put = .{ .key = "a", .value = "w" } } };
    try testing.expectError(error.InvalidDataCorrespondence, corr.validate(request(&put_twice, 1), &.{.{ .key = "a", .present = false }}, &staged, 0, 1));
    const staged_w = [_]disk.Mutation{.{ .key = physical(&buf, "a"), .value = "w" }};
    try corr.validate(request(&put_twice, 1), &.{.{ .key = "a", .present = false }}, &staged_w, 0, 1);
}

test "only main-branch batches inside the native bounds are admitted" {
    var buf: [32]u8 = undefined;
    const staged = [_]disk.Mutation{.{ .key = physical(&buf, "a"), .value = "v" }};
    const put = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "v" } }};
    const obs = [_]corr.Presence{.{ .key = "a", .present = false }};
    try corr.validate(request(&put, 1), &obs, &staged, 0, 1);
    for ([_]u64{ 0, 2, 3, std.math.maxInt(u64) }) |branch|
        try testing.expectError(error.UnsupportedNativeOperation, corr.validate(request(&put, branch), &obs, &staged, 0, 1));
    var fork_request = request(&put, 1);
    fork_request.command = .{ .drop = std.mem.zeroes(state.Drop) };
    try testing.expectError(error.UnsupportedNativeOperation, corr.validate(fork_request, &obs, &staged, 0, 1));
    // Empty logical key, oversized value, more than eight mutations.
    const empty = [_]state.Mutation{.{ .put = .{ .key = "", .value = "v" } }};
    if (corr.validate(request(&empty, 1), &.{.{ .key = "", .present = false }}, &.{.{ .key = physical(&buf, ""), .value = "v" }}, 0, 1)) |_| return error.TestExpectedRefusal else |_| {}
    const big_value: [8193]u8 = @splat('x');
    const big = [_]state.Mutation{.{ .put = .{ .key = "a", .value = &big_value } }};
    if (corr.validate(request(&big, 1), &obs, &.{.{ .key = physical(&buf, "a"), .value = &big_value }}, 0, 1)) |_| return error.TestExpectedRefusal else |_| {}
    var nine: [9]state.Mutation = undefined;
    for (&nine) |*m| m.* = .{ .put = .{ .key = "a", .value = "v" } };
    if (corr.validate(request(&nine, 1), &obs, &staged, 0, 1)) |_| return error.TestExpectedRefusal else |_| {}
    const long_key: [248]u8 = @splat('k');
    const long = [_]state.Mutation{.{ .put = .{ .key = &long_key, .value = "v" } }};
    if (corr.validate(request(&long, 1), &.{.{ .key = &long_key, .present = false }}, &.{}, 0, 1)) |_| return error.TestExpectedRefusal else |_| {}
}

test "record counters refuse u64 overflow instead of wrapping" {
    var buf: [32]u8 = undefined;
    const put = [_]state.Mutation{.{ .put = .{ .key = "a", .value = "v" } }};
    const staged = [_]disk.Mutation{.{ .key = physical(&buf, "a"), .value = "v" }};
    try testing.expectError(error.Overflow, corr.validate(request(&put, 1), &.{.{ .key = "a", .present = false }}, &staged, std.math.maxInt(u64), 0));
    try corr.validate(request(&put, 1), &.{.{ .key = "a", .present = true }}, &staged, std.math.maxInt(u64), std.math.maxInt(u64));
}
