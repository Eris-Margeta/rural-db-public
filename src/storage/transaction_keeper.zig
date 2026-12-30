//! RU-04 opt-in local checkpoint custody. Certification and cold restoration
//! perform whole-prefix work. Live opens borrow the immutable verified set.
//! An RCP1 message alone cannot be converted to an active keeper.
const std = @import("std");
const Io = std.Io;
const A = std.mem.Allocator;
const arena = @import("arena.zig");
const t = @import("transaction_types.zig");
const manifest = @import("transaction_checkpoint.zig");
const slots = @import("transaction_slots.zig");
const dirs = @import("transaction_directory.zig");
const retained = @import("transaction_retention.zig");
const archive = @import("transaction_checkpoint_archive.zig");
const recovery = @import("transaction_recovery.zig");
const state = @import("transaction_state.zig");
const loose = @import("transaction_loose.zig");

pub const Limits = retained.Limits;
pub const Pin = archive.Pin;
pub const max_tail = 4096;

/// Smaller windows may be raised on a fresh open. At the hard horizon
/// reserve the final decision for publishing a replacement checkpoint.
pub fn permitNext(tail: u64, window: u64, is_checkpoint: bool) !void {
    if (window > max_tail or tail >= window or (!is_checkpoint and tail >= max_tail - 1))
        return error.CheckpointTailExceeded;
}

const Owner = struct {
    a: A,
    io: Io,
    pin: Pin,
    image: manifest.Image,
    snapshot: *retained.Snapshot,
    backing: archive.Backing,
    refs: std.atomic.Value(usize) = .init(1),
};

pub const Keeper = opaque {
    fn owner(self: *const Keeper) *const Owner {
        return @ptrCast(@alignCast(self));
    }

    pub fn checkpoint(self: *const Keeper) Pin {
        return self.owner().pin;
    }

    pub fn archiveName(self: *const Keeper) archive.Name {
        return self.owner().backing.path;
    }

    pub fn stats(self: *const Keeper) Limits {
        return self.owner().snapshot.stats();
    }

    pub fn base(self: *const Keeper) manifest.Image {
        return self.owner().image;
    }

    pub fn snapshot(self: *const Keeper) *const retained.Snapshot {
        return self.owner().snapshot;
    }

    pub fn check(self: *const Keeper, dir: Io.Dir) !void {
        const bound = self.owner();
        try bound.backing.check(bound.io, dir);
    }

    pub fn retain(self: *Keeper) !void {
        const bound: *Owner = @ptrCast(@alignCast(self));
        var n = bound.refs.load(.monotonic);
        while (true) {
            std.debug.assert(n != 0);
            if (n == std.math.maxInt(usize)) return error.ReferenceOverflow;
            n = bound.refs.cmpxchgWeak(n, n + 1, .monotonic, .monotonic) orelse return;
        }
    }

    pub fn release(self: *Keeper) void {
        const bound: *Owner = @ptrCast(@alignCast(self));
        const count = bound.refs.fetchSub(1, .acq_rel);
        std.debug.assert(count != 0);
        if (count != 1) return;
        bound.backing.close(bound.io);
        bound.snapshot.release();
        const a = bound.a;
        std.crypto.secureZero(u8, std.mem.asBytes(bound));
        a.destroy(bound);
    }
};

const Handoff = @import("transaction_checkpoint_handoff.zig").Handoff;

// Both custody forms pass through the same admission, successor checks,
// debt accounting, publication barriers and ambiguity fence.
pub const Binding = union(enum) {
    resident: *Keeper,
    indexed: *Handoff,

    pub fn base(self: Binding) manifest.Image {
        return switch (self) {
            inline else => |k| k.base(),
        };
    }

    pub fn check(self: Binding, dir: Io.Dir) !void {
        return switch (self) {
            inline else => |k| k.check(dir),
        };
    }

    pub fn retain(self: Binding) !void {
        return switch (self) {
            inline else => |k| k.retain(),
        };
    }

    pub fn release(self: Binding) void {
        switch (self) {
            inline else => |k| k.release(),
        }
    }

    pub fn install(self: Binding, profile: *loose.Profile) void {
        std.debug.assert(profile.retained == null and profile.indexed == null);
        switch (self) {
            .resident => |k| profile.retained = k.snapshot(),
            .indexed => |k| profile.indexed = k.reader(),
        }
    }

    pub fn matches(self: Binding, profile: loose.Profile) bool {
        return switch (self) {
            .resident => |k| profile.retained == k.snapshot() and profile.indexed == null,
            .indexed => |k| profile.indexed == k.reader() and profile.retained == null,
        };
    }
};

/// Establish that this independently verified prefix is actually on the
/// selected branch. A valid archive of a sibling has no authority here.
pub fn requireAncestor(a: A, dir: *dirs.Directory, config: dirs.Config, image: manifest.Image, profile: loose.Profile) !void {
    const tip = dir.slot;
    if (image.head.generation > tip.generation or !std.meta.eql(dir.genesis, image.genesis)) return error.CheckpointMismatch;
    if (tip.generation == image.head.generation) {
        if (!std.meta.eql(tip.descriptor, image.address()) or !std.meta.eql(tip.previous, image.head.previous))
            return error.CheckpointMismatch;
        return;
    }
    var view = dir.data;
    view.options.transaction = profile;
    const final = try state.descriptor(&view, a, tip.descriptor, config.scope, config.epoch, tip.generation);
    if (!std.meta.eql(final.previous, tip.previous)) return error.Corrupt;
    const index = state.State{
        .a = a,
        .data = &view,
        .head = final,
        .hash = tip.descriptor,
        .rows = &.{},
        .max_replies = config.max_replies,
        .verify_only = true,
    };
    if (!std.meta.eql(try index.history(image.head.generation), image.address())) return error.CheckpointMismatch;
}

pub fn supported(config: dirs.Config) !void {
    if (config.writer != null or config.collection_enabled or config.space != null or config.import_history != null)
        return error.UnsupportedReopenBudget;
}

const Capture = struct {
    builder: retained.Builder,
    source: arena.ReadSource,
    failure: ?anyerror = null,

    fn visit(context: *anyopaque, hash: arena.Hash, size: u64) !void {
        const self: *Capture = @ptrCast(@alignCast(context));
        self.copy(hash, size) catch |err| {
            self.failure = err;
            return err;
        };
    }

    fn copy(self: *Capture, hash: arena.Hash, size: u64) !void {
        const b = &self.builder;
        if (b.contains(hash)) return;
        if (b.entries.count() >= b.limits.objects or size > b.limits.bytes - b.bytes) return error.RetentionLimit;
        var source = self.source;
        source.options.max_blob_bytes = size;
        const bytes = try source.get(b.a, hash, null);
        defer b.a.free(bytes);
        if (bytes.len != size) return error.Corrupt;
        try b.put(hash, bytes);
    }
};

fn capture(a: A, dir: *dirs.Directory, config: dirs.Config, policy: t.Digest, limits: Limits) !struct { pin: Pin, snapshot: *retained.Snapshot } {
    var walk = Capture{
        .builder = .init(a, limits),
        .source = .{ .io = dir.data.io, .dir = dir.data.dir, .options = dir.data.options },
    };
    defer walk.builder.deinit();
    var meter = loose.Meter{ .visits = std.math.maxInt(u64), .bytes = std.math.maxInt(u64), .observe = .{ .context = &walk, .visit = Capture.visit } };
    dir.data.options.transaction.?.meter = &meter;
    defer dir.data.options.transaction.?.meter = null;
    const cut = recovery.recover(a, dir, config) catch |err| return walk.failure orelse err;
    defer a.free(cut.rows);
    if (cut.head.op != .checkpoint or cut.home_sealed) return error.CheckpointRequired;
    const image: manifest.Image = .{
        .genesis = dir.genesis,
        .authority = config.authority,
        .max_replies = config.max_replies,
        .head = cut.head,
        .finish_debt = cut.finish_debt,
        .intent_debt = cut.intent_debt,
        .policy = policy,
    };
    const pin = try image.encode();
    return .{ .pin = pin, .snapshot = try walk.builder.finish() };
}

const Inventory = struct {
    a: A,
    visited: std.AutoHashMapUnmanaged(arena.Hash, void) = .empty,

    fn visit(ctx: *anyopaque, hash: arena.Hash, _: u64) !void {
        const self: *Inventory = @ptrCast(@alignCast(ctx));
        try self.visited.put(self.a, hash, {});
    }
};

/// Reconstruct the entire base using ONLY the retained bytes, including
/// retired inputs and intermediate nodes. Extra records could introduce
/// unauthorized staged content and therefore invalidate the whole archive.
fn verify(a: A, dir: *dirs.Directory, config: dirs.Config, image: manifest.Image, objects: *const retained.Snapshot) !void {
    var inventory = Inventory{ .a = a };
    defer inventory.visited.deinit(a);
    var meter = loose.Meter{ .visits = std.math.maxInt(u64), .bytes = std.math.maxInt(u64), .observe = .{ .context = &inventory, .visit = Inventory.visit } };
    try verifyOffline(a, dir, config, image, .{ .retained = objects, .meter = &meter });
    if (inventory.visited.count() != objects.stats().objects) return error.CheckpointMismatch;
}

/// The independently verified index assigns one ordinal to each unique
/// address. Keep exactly one bit per record for the duration of the replay,
/// including records that only an intermediate transaction depended on.
pub fn verifyIndexed(a: A, dir: *dirs.Directory, config: dirs.Config, image: manifest.Image, view: *@import("transaction_indexed_read.zig").State) !void {
    if (view.inventory != null) return error.InvalidProfile;
    const count = std.math.cast(usize, view.stats.objects) orelse return error.RetentionLimit;
    var visited = try std.DynamicBitSetUnmanaged.initEmpty(a, count);
    defer visited.deinit(a);
    view.inventory = &visited;
    defer view.inventory = null;
    var meter = loose.Meter{ .visits = std.math.maxInt(u64), .bytes = std.math.maxInt(u64) };
    try verifyOffline(a, dir, config, image, .{ .indexed = view.borrow(), .meter = &meter });
    if (visited.count() != count) return error.CheckpointMismatch;
}

fn verifyOffline(a: A, dir: *dirs.Directory, config: dirs.Config, image: manifest.Image, profile: loose.Profile) !void {
    if (!std.meta.eql(dir.genesis, image.genesis) or !image.head.scope.eql(config.scope) or
        image.head.epoch != config.epoch or !std.meta.eql(config.authority, image.authority) or
        image.max_replies != config.max_replies or image.head.generation > dir.slot.generation)
        return error.CheckpointMismatch;
    var check = dir.*;
    check.slot = .{ .scope = config.scope, .epoch = config.epoch, .generation = image.head.generation, .descriptor = image.address(), .previous = image.head.previous };
    check.data.options.transaction = profile;
    check.data.options.transaction.?.retained_only = true;
    const cut = try recovery.recover(a, &check, config);
    defer a.free(cut.rows);
    if (!std.meta.eql(cut.head, image.head) or cut.home_sealed or cut.intent_debt != image.intent_debt or
        cut.finish_debt != image.finish_debt)
        return error.CheckpointMismatch;
}

fn issue(a: A, io: Io, dir: *dirs.Directory, pin: Pin, objects: *retained.Snapshot, backing: archive.Backing) !*Keeper {
    try slots.confirm(io, dir.dir, dir.slot);
    try backing.check(io, dir.dir);
    const image = try manifest.Image.decode(&pin);
    const bound = try a.create(Owner);
    bound.* = .{ .a = a, .io = io, .pin = pin, .image = image, .snapshot = objects, .backing = backing };
    return @ptrCast(bound);
}

pub fn certify(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, policy: t.Digest, limits: Limits) !*Keeper {
    return prepare(a, io, parent, leaf, config, policy, limits, null);
}

/// Offline renewal can reuse a retained prefix even when its old physical
/// primary files have been lost. The new archive is complete in isolation.
pub fn renew(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, policy: t.Digest, limits: Limits, prior: *Keeper) !*Keeper {
    if (!std.meta.eql(prior.base().policy, policy)) return error.CheckpointPolicyMismatch;
    return prepare(a, io, parent, leaf, config, policy, limits, .{ .resident = prior });
}

pub fn renewHandoff(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, policy: t.Digest, limits: Limits, prior: *Handoff) !*Keeper {
    if (!std.meta.eql(prior.base().policy, policy)) return error.CheckpointPolicyMismatch;
    return prepare(a, io, parent, leaf, config, policy, limits, .{ .indexed = prior });
}

fn prepare(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, policy: t.Digest, limits: Limits, prior: ?Binding) !*Keeper {
    try supported(config);
    var dir = try dirs.open(a, io, parent, leaf, config);
    defer dir.close(io);
    if (prior) |base| {
        try base.check(dir.dir);
        base.install(&dir.data.options.transaction.?);
        try requireAncestor(a, &dir, config, base.base(), dir.data.options.transaction.?);
    }
    const result = try capture(a, &dir, config, policy, limits);
    errdefer result.snapshot.release();
    try verify(a, &dir, config, try manifest.Image.decode(&result.pin), result.snapshot);
    if (prior) |base| try base.check(dir.dir);
    try slots.confirm(io, dir.dir, dir.slot);
    const backing = try archive.save(io, dir.dir, &result.pin, result.snapshot);
    errdefer backing.close(io);
    return issue(a, io, &dir, result.pin, result.snapshot, backing);
}

/// Rebuild a keeper after losing resident state. The supervisor supplies
/// its saved exact image and current policy independently of the archive.
pub fn restore(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, policy: t.Digest, pin: Pin, limits: Limits) !*Keeper {
    try supported(config);
    const image = try manifest.Image.decode(&pin);
    if (!std.meta.eql(image.policy, policy)) return error.CheckpointPolicyMismatch;
    var dir = try dirs.open(a, io, parent, leaf, config);
    defer dir.close(io);
    const loaded = try archive.load(a, io, dir.dir, &pin, limits);
    errdefer loaded.backing.close(io);
    errdefer loaded.snapshot.release();
    try verify(a, &dir, config, image, loaded.snapshot);
    try requireAncestor(a, &dir, config, image, .{ .retained = loaded.snapshot });
    return issue(a, io, &dir, pin, loaded.snapshot, loaded.backing);
}
