//! Online writer recovery only. The independent durable authority selects
//! a cut. Never infer permission to write from local bytes or connectivity.
const std = @import("std");
const Io = std.Io;
const t = @import("transaction_types.zig");
const dirs = @import("transaction_directory.zig");
const slots = @import("transaction_slots.zig");
const recovery = @import("transaction_recovery.zig");
const state = @import("transaction_state.zig");
const loose = @import("transaction_loose.zig");
const objects = @import("restore_object.zig");
const fence = @import("writer_fence.zig");

pub fn identity(dir: *const dirs.Directory, config: dirs.Config) fence.Identity {
    return .{ .scope = config.scope, .epoch = config.epoch, .authority = config.authority, .max_replies = config.max_replies, .genesis = dir.genesis };
}

/// A preauthorized channel for exactly one application identity and cut.
/// The channel supplies bytes, never authority. Its host must bind each
/// request to the authenticated session and live retention policy, bound
/// transport work and time, and avoid reentering the opening store.
pub const RemoteDonor = struct {
    identity: fence.Identity,
    target: slots.Slot,
    source: objects.Stream,
};

/// Optional trusted sources of missing immutable dependencies. The host
/// excludes policy and source changes and permits each address independently.
/// Each attempt, even a bad donor or missing object, costs one object credit.
pub const CatchUp = struct {
    donors: []const Io.Dir = &.{},
    remote: ?RemoteDonor = null,
    budget: *objects.Budget,
    context: *anyopaque,
    allow: *const fn (*anyopaque, fence.Identity, t.Hash) bool,
    max_replay_bytes: u64 = 64 << 30,
    max_replay_visits: u64 = 4 << 20,
};

/// A retry can see a canonical name left by an interrupted install, even
/// if this attempt uses a different donor or has no donor at all. Track
/// the dependency directories during the existing verified replay.
pub const Coverage = struct {
    shards: [256]bool = @splat(false),
    meter: loose.Meter = .{ .visits = std.math.maxInt(u64), .bytes = std.math.maxInt(u64) },

    fn observed(ctx: *anyopaque, hash: t.Hash, _: u64) !void {
        const self: *Coverage = @ptrCast(@alignCast(ctx));
        self.shards[hash[2]] = true;
    }

    pub fn track(self: *Coverage, dir: *dirs.Directory) void {
        self.meter.observe = .{ .context = self, .visit = observed };
        dir.data.options.transaction.?.meter = &self.meter;
    }

    pub fn sync(self: *const Coverage, dir: *const dirs.Directory) !void {
        try objects.coverShards(dir.data.io, dir.data.dir, &self.shards);
    }
};

const Source = struct {
    io: Io,
    dest: Io.Dir,
    origin: fence.Identity,
    spec: CatchUp,
    meter: *const loose.Meter,
    limit: u64 = 0,
    failure: ?anyerror = null,

    fn check(ctx: *anyopaque, hash: t.Hash) !void {
        const self: *Source = @ptrCast(@alignCast(ctx));
        if (!self.spec.allow(self.spec.context, self.origin, hash)) {
            self.failure = error.AccessDenied;
            return error.AccessDenied;
        }
    }

    fn remoteSize(ctx: *anyopaque, hash: t.Hash) !u64 {
        const self: *Source = @ptrCast(@alignCast(ctx));
        const channel = self.spec.remote.?.source;
        const n = try channel.size(channel.context, hash);
        if (n > self.limit) return error.UnverifiedDonor;
        if (n > self.meter.bytes) return error.OverBudget;
        return n;
    }

    fn remoteRead(ctx: *anyopaque, hash: t.Hash, size: u64, offset: u64, out: []u8) !usize {
        const self: *Source = @ptrCast(@alignCast(ctx));
        const channel = self.spec.remote.?.source;
        return channel.read(channel.context, hash, size, offset, out);
    }

    fn fetch(ctx: *anyopaque, hash: t.Hash, limit: u64) !void {
        const self: *Source = @ptrCast(@alignCast(ctx));
        if (self.failure) |failure| return failure;
        var corrupt = false;
        for (self.spec.donors) |donor| {
            objects.copyFromDonorBounded(self.io, donor, self.dest, hash, self.spec.budget, limit, self.meter.bytes) catch |err| switch (err) {
                error.NotFound => continue,
                error.UnverifiedDonor => {
                    corrupt = true;
                    continue;
                },
                else => {
                    self.failure = err;
                    return err;
                },
            };
            return;
        }
        if (self.spec.remote != null) {
            self.limit = limit;
            objects.copyFromStream(self.io, self.dest, hash, self.spec.budget, .{
                .context = self,
                .size = remoteSize,
                .read = remoteRead,
            }, .{ .context = self, .fetch = check }) catch |err| {
                self.failure = switch (err) {
                    error.NotFound => if (corrupt) error.UnverifiedDonor else error.MissingDependency,
                    else => err,
                };
                return self.failure.?;
            };
            return;
        }
        self.failure = if (corrupt) error.UnverifiedDonor else error.MissingDependency;
        return self.failure.?;
    }
};

/// May advance the local slot only through the verified history of the exact
/// certified cut. A crash during catch-up leaves an older certified prefix.
/// No new result or writer life is issued here.
pub fn reconcile(a: std.mem.Allocator, io: Io, dir: *dirs.Directory, config: dirs.Config, inputs: ?CatchUp) !void {
    const authority = config.writer orelse return error.WriterRequired;
    const origin = identity(dir, config);
    const latest = try authority.current(authority.context, origin);
    try replay(a, io, dir, config, inputs, latest, authority);
}

/// Stage a proposed cut in a private, inactive replica before accepting
/// its log entry. The enrollment authority pins this proposal and its
/// caller for the entire call. Neither a slot nor a vote is published.
pub fn prepare(a: std.mem.Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, inputs: CatchUp) !void {
    return prepareCut(a, io, parent, leaf, config, inputs, false);
}

/// Learning an already committed decision may encounter its exact selected
/// cut on a closed follower. Verify every dependency under the same budget.
/// A proposal still requires a strictly newer, inactive candidate.
pub fn prepareLearned(a: std.mem.Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, inputs: CatchUp) !void {
    return prepareCut(a, io, parent, leaf, config, inputs, true);
}

fn prepareCut(a: std.mem.Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, inputs: CatchUp, allow_selected: bool) !void {
    const remote = inputs.remote orelse return error.InvalidDonors;
    var before = config;
    before.minimum_generation = 0;
    var dir = try dirs.forPreparation(a, io, parent, leaf, before);
    defer dir.close(io);
    if (remote.target.generation < dir.slot.generation or
        (!allow_selected and remote.target.generation == dir.slot.generation)) return error.StaleGeneration;
    try replay(a, io, &dir, config, inputs, remote.target, null);
    try slots.confirm(io, dir.dir, dir.slot);
    try cover(&dir, remote.target.descriptor);
    if (!inputs.allow(inputs.context, remote.identity, remote.target.descriptor)) return error.AccessDenied;
}

pub fn confirmBase(history: state.State, base: slots.Slot) !void {
    if (!std.meta.eql(try history.history(base.generation), base.descriptor)) return error.DivergentHistory;
    if (base.previous) |prior| {
        if (!std.meta.eql(try history.history(base.generation - 1), prior)) return error.DivergentHistory;
    }
}

fn replay(a: std.mem.Allocator, io: Io, dir: *dirs.Directory, config: dirs.Config, inputs: ?CatchUp, latest: slots.Slot, publish: ?fence.Authority) !void {
    const origin = identity(dir, config);
    const base = dir.slot;
    if (!latest.scope.eql(origin.scope) or latest.epoch != origin.epoch) return error.WrongAuthority;
    if (latest.generation < config.minimum_generation) return error.StaleGeneration;
    if (latest.generation < base.generation) return error.AuthorityBehind;
    if (latest.generation == base.generation) {
        if (!std.meta.eql(base, latest)) return error.DivergentHistory;
        if (inputs == null) return;
    } else if (latest.generation - base.generation == 1 and !std.meta.eql(latest.previous, @as(?t.Hash, base.descriptor))) return error.DivergentHistory;

    var proposed = dir.*;
    proposed.slot = latest;
    var source: Source = undefined;
    var coverage: Coverage = .{};
    if (inputs) |spec| {
        if (spec.donors.len > 128 or (spec.donors.len == 0 and spec.remote == null)) return error.InvalidDonors;
        if (spec.remote) |remote| {
            if (spec.donors.len == 128) return error.InvalidDonors;
            if (!std.meta.eql(remote.identity, origin) or !std.meta.eql(remote.target, latest)) return error.WrongAuthority;
        }
        source = .{ .io = io, .dest = dir.data.dir, .spec = spec, .origin = origin, .meter = &coverage.meter };
        coverage.meter = .{ .bytes = spec.max_replay_bytes, .visits = spec.max_replay_visits };
        proposed.data.options.transaction = .{ .pull = .{ .context = &source, .fetch = Source.fetch }, .authorize = .{ .context = &source, .fetch = Source.check } };
    }
    coverage.track(&proposed);
    const cut = recovery.recover(a, &proposed, config) catch |err| {
        if (inputs != null) {
            if (source.failure) |failure| return failure;
            if (coverage.meter.exhausted) return error.OverBudget;
        }
        return err;
    };
    defer a.free(cut.rows);
    // No implicit fetch after replay. Every confirmed page is now local.
    proposed.data.options.transaction = .{};
    const history: state.State = .{ .a = a, .data = &proposed.data, .head = cut.head, .hash = latest.descriptor, .rows = cut.rows, .max_replies = config.max_replies, .verify_only = true, .import_history = config.import_history, .intent_debt = cut.intent_debt, .finish_debt = cut.finish_debt };
    try confirmBase(history, base);
    try coverage.sync(dir);
    if (inputs != null) try Source.check(&source, latest.descriptor);
    const authority = publish orelse return;
    if (!std.meta.eql(try authority.current(authority.context, origin), latest)) return error.AuthorityChanged;
    while (dir.slot.generation < latest.generation) {
        const n = dir.slot.generation + 1;
        const next: slots.Slot = .{ .scope = origin.scope, .epoch = origin.epoch, .generation = n, .descriptor = try history.history(n), .previous = dir.slot.descriptor };
        try slots.publish(io, dir.dir, dir.slot, next, null);
        dir.slot = next;
    }
}

/// All application data files and their directories have already been
/// synced. Establish the device barrier before transferring decision power.
pub fn cover(dir: *dirs.Directory, address: t.Hash) !void {
    const io = dir.data.io;
    const file = try loose.open(io, dir.data.dir, address, dir.data.options.max_blob_bytes, .{});
    defer file.close(io);
    try slots.barrier(io, file);
}
