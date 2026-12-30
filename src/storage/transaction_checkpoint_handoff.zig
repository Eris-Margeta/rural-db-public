//! A supervisor can keep an independent read-only, unlinked indexed copy
//! across worker process death. Only the trusted supervisor may deliver a
//! ticket AND its live descriptor. The checksum detects mistakes. It does
//! not authenticate an untrusted sender or turn a file path into custody.
const std = @import("std");
const Io = std.Io;
const A = std.mem.Allocator;
const dirs = @import("transaction_directory.zig");
const arena = @import("arena.zig");
const archive = @import("transaction_checkpoint_archive.zig");
const manifest = @import("transaction_checkpoint.zig");
const keeper = @import("transaction_keeper.zig");
const retention = @import("transaction_retention.zig");
const slots = @import("transaction_slots.zig");
const escrow = @import("transaction_escrow_file.zig");
const index = @import("transaction_checkpoint_index.zig");
const Digest = [32]u8;

pub const Ticket = extern struct {
    pin: archive.Pin,
    stamp: escrow.Stamp,
    seal: index.Seal,
    witness: Digest,
};

fn witness(pin: *const archive.Pin, stamp: *const escrow.Stamp, seal: *const index.Seal, backing: *const archive.Backing) Digest {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("RURALTX1/live-checkpoint-handoff/1");
    hash.update(pin);
    hash.update(stamp);
    hash.update(seal);
    var meta: [40]u8 = undefined;
    std.mem.writeInt(u64, meta[0..8], backing.stat.inode, .little);
    std.mem.writeInt(u64, meta[8..16], backing.stat.size, .little);
    std.mem.writeInt(i96, meta[16..28], backing.stat.mtime.nanoseconds, .little);
    std.mem.writeInt(i96, meta[28..40], backing.stat.ctime.nanoseconds, .little);
    hash.update(&meta);
    var result: Digest = undefined;
    hash.final(&result);
    return result;
}

const indexed_read = @import("transaction_indexed_read.zig");

const Owner = struct {
    a: A,
    io: Io,
    ticket: Ticket,
    image: manifest.Image,
    view: indexed_read.State,
    backing: archive.Backing,
    refs: std.atomic.Value(usize) = .init(1),
};

pub const Handoff = opaque {
    fn owner(self: *const Handoff) *const Owner {
        return @ptrCast(@alignCast(self));
    }

    pub fn file(self: *const Handoff) Io.File {
        return self.owner().view.escrow_file.file;
    }

    pub fn ticket(self: *const Handoff) Ticket {
        return self.owner().ticket;
    }

    pub fn base(self: *const Handoff) manifest.Image {
        return self.owner().image;
    }

    pub fn stats(self: *const Handoff) retention.Limits {
        return self.owner().view.stats;
    }

    pub fn check(self: *const Handoff, dir: Io.Dir) !void {
        const h = self.owner();
        try h.view.escrow_file.check(h.io);
        try h.backing.check(h.io, dir);
    }

    pub fn retain(self: *Handoff) !void {
        const h: *Owner = @ptrCast(@alignCast(self));
        var n = h.refs.load(.monotonic);
        while (true) {
            std.debug.assert(n != 0);
            if (n == std.math.maxInt(usize)) return error.ReferenceOverflow;
            n = h.refs.cmpxchgWeak(n, n + 1, .monotonic, .monotonic) orelse return;
        }
    }

    pub fn release(self: *Handoff) void {
        const h: *Owner = @ptrCast(@alignCast(self));
        const count = h.refs.fetchSub(1, .acq_rel);
        std.debug.assert(count != 0);
        if (count != 1) return;
        h.view.escrow_file.close(h.io);
        h.backing.close(h.io);
        const a = h.a;
        h.view.deinit(a);
        std.crypto.secureZero(u8, std.mem.asBytes(h));
        a.destroy(h);
    }

    /// The store retains the handoff while this borrowed view is installed.
    pub fn reader(self: *Handoff) *indexed_read.Reader {
        const h: *Owner = @ptrCast(@alignCast(self));
        return h.view.borrow();
    }

    /// Optional read-ahead for a small verified index and its small objects.
    /// False means the shape exceeds a cache limit and stays on demand.
    /// Every other failure propagates. Call before sharing with other threads
    /// if the owning allocator requires external synchronization.
    pub fn prefetch(self: *Handoff) !bool {
        const h: *Owner = @ptrCast(@alignCast(self));
        return h.view.prefetch(h.a);
    }

    pub fn locate(self: *Handoff, hash: arena.Hash) !?index.Location {
        return self.reader().locate(hash);
    }

    pub fn read(self: *Handoff, hash: arena.Hash, loc: index.Location, start: u64, out: ?[]u8) !void {
        return self.reader().read(hash, loc, start, out);
    }
};

fn issue(a: A, io: Io, dir: *dirs.Directory, image: manifest.Image, ticket: Ticket, stats: retention.Limits, backing: archive.Backing, held: escrow.File) !*Handoff {
    var view = try indexed_read.State.init(a, io, held, ticket.seal, stats);
    errdefer view.deinit(a);
    return grant(a, io, dir, image, ticket, view, backing);
}

// Takes ownership of the view and both files only on success. A cold proof
// can transfer the same verified cache after discarding its private inventory.
fn grant(a: A, io: Io, dir: *dirs.Directory, image: manifest.Image, ticket: Ticket, view: indexed_read.State, backing: archive.Backing) !*Handoff {
    std.debug.assert(view.inventory == null);
    const h = try a.create(Owner);
    errdefer a.destroy(h);
    try slots.confirm(io, dir.dir, dir.slot);
    try view.escrow_file.check(io);
    try backing.check(io, dir.dir);
    h.* = .{ .a = a, .io = io, .ticket = ticket, .image = image, .view = view, .backing = backing };
    return @ptrCast(h);
}

fn validate(dir: *const dirs.Directory, config: dirs.Config, image: manifest.Image) !void {
    if (!std.meta.eql(dir.genesis, image.genesis) or !image.head.scope.eql(config.scope) or
        image.head.epoch != config.epoch or !std.meta.eql(image.authority, config.authority) or
        image.max_replies != config.max_replies or image.head.generation > dir.slot.generation or
        image.head.op != .checkpoint) return error.CheckpointMismatch;
}

const Build = struct {
    a: A,
    io: Io,
    snapshot: *const retention.Snapshot,
    seal: index.Seal = undefined,

    fn write(self: *Build, file: Io.File) !void {
        self.seal = try index.build(self.a, self.io, file, self.snapshot);
    }
};

/// Offline supervisor step. Nothing is issued until every byte and index
/// page has been verified again through the final read-only descriptor.
pub fn lend(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, source: *keeper.Keeper, private: Io.Dir) !*Handoff {
    try keeper.supported(config);
    var dir = try dirs.open(a, io, parent, leaf, config);
    defer dir.close(io);
    const image = source.base();
    try validate(&dir, config, image);
    try source.check(dir.dir);
    try keeper.requireAncestor(a, &dir, config, image, .{ .retained = source.snapshot() });
    var build = Build{ .a = a, .io = io, .snapshot = source.snapshot() };
    const held = try escrow.create(io, private, &build, Build.write);
    errdefer held.close(io);
    if (!std.meta.eql(try index.stats(build.seal), source.stats())) return error.CheckpointMismatch;
    try index.verify(a, io, held.file, source.snapshot(), build.seal);
    const pin = source.checkpoint();
    const backing = try archive.reopenBacking(io, dir.dir, &pin, source.stats());
    errdefer backing.close(io);
    try source.check(dir.dir);
    const ticket: Ticket = .{
        .pin = pin,
        .stamp = held.stamp,
        .seal = build.seal,
        .witness = witness(&pin, &held.stamp, &build.seal, &backing),
    };
    return issue(a, io, &dir, image, ticket, source.stats(), backing, held);
}

const StreamBuild = struct {
    a: A,
    io: Io,
    dir: Io.Dir,
    source: *archive.Stream,
    seal: index.Seal = undefined,

    fn write(self: *StreamBuild, file: Io.File) !void {
        self.seal = try index.buildStream(self.a, self.io, file, self.source.stats, self.source);
        try self.source.finish(self.io, self.dir);
    }
};

/// Cold recovery after the last live descriptor was lost. The caller must
/// supply an independently retained pin, limits and a private escrow directory.
/// Every archive byte is checked. This saves resident payload memory, not
/// the cost of a complete replay or the disk space for a second copy.
pub fn restore(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, policy: Digest, pin: archive.Pin, limits: retention.Limits, private: Io.Dir) !*Handoff {
    try keeper.supported(config);
    const image = try manifest.Image.decode(&pin);
    if (!std.meta.eql(image.policy, policy)) return error.CheckpointPolicyMismatch;
    var dir = try dirs.open(a, io, parent, leaf, config);
    defer dir.close(io);
    try validate(&dir, config, image);

    var source = try archive.openStream(io, dir.dir, &pin, limits);
    errdefer source.backing.close(io);
    defer source.wipe();
    var build = StreamBuild{ .a = a, .io = io, .dir = dir.dir, .source = &source };
    const held = try escrow.create(io, private, &build, StreamBuild.write);
    errdefer held.close(io);
    if (!std.meta.eql(try index.stats(build.seal), source.stats)) return error.CheckpointMismatch;
    try index.verifyStream(a, io, held.file, build.seal);
    try held.check(io);
    try source.backing.check(io, dir.dir);

    // Authenticate the archive in isolation before looking at any loose
    // successor. Otherwise a matching loose file could mask a missing row.
    var view = try indexed_read.State.init(a, io, held, build.seal, source.stats);
    errdefer view.deinit(a);
    _ = try view.prefetch(a);
    try keeper.verifyIndexed(a, &dir, config, image, &view);
    try keeper.requireAncestor(a, &dir, config, image, .{ .indexed = view.borrow() });
    const ticket: Ticket = .{
        .pin = pin,
        .stamp = held.stamp,
        .seal = build.seal,
        .witness = witness(&pin, &held.stamp, &build.seal, &source.backing),
    };
    return grant(a, io, &dir, image, ticket, view, source.backing);
}

/// ONLY a live grant from the trusted owner is admissible. Never recover a
/// ticket by scanning storage. Attaching the evidence does not authorize a
/// history. The writer selects its branch under lock in openHandoff.
pub fn adopt(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, policy: Digest, ticket: Ticket, inherited: Io.File, limits: retention.Limits) !*Handoff {
    try keeper.supported(config);
    const image = try manifest.Image.decode(&ticket.pin);
    if (!std.meta.eql(image.policy, policy)) return error.CheckpointPolicyMismatch;
    const stats = try index.stats(ticket.seal);
    if (stats.objects == 0) return error.Corrupt;
    if (stats.objects > limits.objects or stats.bytes > limits.bytes) return error.RetentionLimit;
    const held = try escrow.adopt(io, inherited, ticket.stamp);
    errdefer held.close(io);
    var dir = try dirs.open(a, io, parent, leaf, config);
    defer dir.close(io);
    try validate(&dir, config, image);
    const backing = try archive.reopenBacking(io, dir.dir, &ticket.pin, stats);
    errdefer backing.close(io);
    if (!std.meta.eql(witness(&ticket.pin, &ticket.stamp, &ticket.seal, &backing), ticket.witness))
        return error.CheckpointMismatch;
    return issue(a, io, &dir, image, ticket, stats, backing, held);
}
