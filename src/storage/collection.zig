//! Offline collection of ONE loose object outside the entire replay closure.
//! The caller owns a trusted maintenance guard across each call. The guard
//! freezes external registrations, staging, topology and survival evidence
//! through the unlink. Ordinary store opens invalidate outstanding offers.
const std = @import("std");
const Io = std.Io;
const A = std.mem.Allocator;
const directory = @import("transaction_directory.zig");
const slots = @import("transaction_slots.zig");
const recovery = @import("transaction_recovery.zig");
const loose = @import("transaction_loose.zig");
const t = @import("transaction_types.zig");
const placement = @import("custody_record.zig");
const journal = @import("collection_record.zig");
const physical = @import("collection_file.zig");
pub const Proof = @import("collection_survivors.zig").Proof;

pub const Request = struct {
    slot: slots.Slot,
    candidate: physical.Candidate,
    leaving: t.Id,
    copy_revision: u64,
    tombstone_floor: u64,
    /// Independently retained digest of the external pin vector, including
    /// bare staging, snapshots, transfers, pending repairs and prior owners.
    /// The selected descriptor itself binds the transaction pin tree.
    external_pins: t.Digest,
};

/// Keep the request and this ticket in the host's durable work record before
/// applying. An unrelated ticket cannot complete an interrupted decision.
pub const Ticket = struct {
    nonce: t.Id,
    identity: physical.Identity,
    digest: t.Digest,

    pub fn encode(self: Ticket) [88]u8 {
        var out: [88]u8 = undefined;
        out[0..16].* = self.nonce;
        std.mem.writeInt(u64, out[16..24], self.identity.inode, .little);
        std.mem.writeInt(i128, out[24..40], self.identity.mtime, .little);
        std.mem.writeInt(i128, out[40..56], self.identity.ctime, .little);
        out[56..].* = self.digest;
        return out;
    }

    /// Parsing gives no authority. Apply checks the entire preimage against
    /// the exact durable journal record and revalidates current evidence.
    pub fn decode(bytes: *const [88]u8) Ticket {
        return .{
            .nonce = bytes[0..16].*,
            .identity = .{
                .inode = std.mem.readInt(u64, bytes[16..24], .little),
                .mtime = std.mem.readInt(i128, bytes[24..40], .little),
                .ctime = std.mem.readInt(i128, bytes[40..56], .little),
            },
            .digest = bytes[56..].*,
        };
    }
};

pub const Step = enum {
    decision_file,
    decision_rename,
    decision_sync,
    before_unlink,
    unlinked,
    directory_sync,
    completion_file,
    completion_rename,
    completion_sync,
};
pub const Policy = struct {
    context: *anyopaque,
    /// Confirms current assignment of this physical store, candidate class,
    /// copy revision, deletion floor, no external holds and live authority
    /// for the exact policy and placement. A peer may never supply this.
    allow: *const fn (*anyopaque, Request, *const Proof) bool,
};
pub const Options = struct {
    max_replay_visits: u64 = 4 << 20,
    max_replay_bytes: u64 = 64 << 30,
    max_candidate: u64 = 256 << 20,
    hook: ?struct {
        context: *anyopaque,
        visit: *const fn (*anyopaque, Step) anyerror!void,
    } = null,

    fn mark(self: Options, step: Step) !void {
        if (self.hook) |h| try h.visit(h.context, step);
    }
};
pub const Result = struct {
    /// Count this result by ticket digest. Replays and already absent
    /// names return zero. Physical free blocks depend on the filesystem.
    removed_bytes: u64,
    replayed: bool,
};

const Gate = struct {
    q: Request,
    proof: *const Proof,
    policy: Policy,
    options: Options,
    completion: bool = false,
    unlinked: bool = false,

    fn check(self: *const Gate) !void {
        const q = self.q;
        if (!self.policy.allow(self.policy.context, q, self.proof)) return error.Unauthorized;
        const ref = self.proof.request.reference;
        if (!ref.scope.eql(q.slot.scope) or !std.meta.eql(ref.root, q.candidate.address) or
            ref.length != q.candidate.length) return error.WrongReference;
        try self.proof.check(q.leaving);
        if (!self.policy.allow(self.policy.context, q, self.proof)) return error.Unauthorized;
    }

    fn fileStep(context: *anyopaque, step: physical.Step) !void {
        const self: *Gate = @ptrCast(@alignCast(context));
        switch (step) {
            .before_unlink => {
                try self.options.mark(.before_unlink);
                try self.check();
            },
            .unlinked => {
                self.unlinked = true;
                try self.options.mark(.unlinked);
            },
            .directory_sync => try self.options.mark(.directory_sync),
        }
    }

    fn journalStep(context: *anyopaque, step: journal.Step) !void {
        const self: *Gate = @ptrCast(@alignCast(context));
        try self.options.mark(switch (step) {
            .file_sync => if (self.completion) .completion_file else .decision_file,
            .rename => if (self.completion) .completion_rename else .decision_rename,
            .directory_sync => if (self.completion) .completion_sync else .decision_sync,
        });
    }
};

fn validate(q: Request, config: directory.Config, dir: *directory.Directory, options: Options) !void {
    if (!std.meta.eql(dir.slot, q.slot) or !config.scope.eql(q.slot.scope) or config.epoch != q.slot.epoch) return error.StalePlan;
    if (q.copy_revision == 0 or std.mem.allEqual(u8, &q.external_pins, 0) or
        std.mem.allEqual(u8, &q.leaving, 0)) return error.InvalidPlan;
    if (q.candidate.length > options.max_candidate) return error.OverBudget;
}

/// No reference counts or liveness hints. Reconstruct the entire history
/// using the same read path as open, stopping on any use of this address.
fn requireUnreachable(a: A, dir: *directory.Directory, config: directory.Config, q: Request, options: Options) !void {
    var meter: loose.Meter = .{
        .visits = options.max_replay_visits,
        .bytes = options.max_replay_bytes,
        .stop_at = q.candidate.address,
    };
    dir.data.options.transaction = .{ .meter = &meter };
    defer dir.data.options.transaction = .{};
    const cut = recovery.recover(a, dir, config) catch |err| {
        if (meter.reached) return error.Referenced;
        if (meter.exhausted) return error.OverBudget;
        return err;
    };
    defer a.free(cut.rows);
    if (meter.reached or meter.exhausted) return error.Unverified;
    try slots.confirm(dir.data.io, dir.dir, dir.slot);
}

fn digest(config: directory.Config, q: Request, ticket: Ticket, proof: *const Proof) !t.Digest {
    var input = proof.request;
    // The policy, reference, topology and version remain fixed. A later
    // recovery must be able to supply fresh signatures and observation time.
    input.now = 0;
    var buffer: [placement.max_bytes]u8 = undefined;
    const canonical = try placement.encode(proof.inventory, proof.policy, input, &buffer);
    var h = std.crypto.hash.Blake3.init(.{});
    h.update("RUTXGC01/collect-one/v1");
    h.update(&config.authority);
    const slot = q.slot;
    h.update(&slot.scope.store_id);
    h.update(&slot.scope.tenant_id);
    h.update(&slot.scope.domain_id);
    h.update(&slot.descriptor);
    h.update(&(slot.previous orelse @as(t.Hash, @splat(0))));
    h.update(&q.candidate.address);
    h.update(&q.leaving);
    h.update(&q.external_pins);
    if (proof.devices.len > @import("custody_placement.zig").max_inventory) return error.LimitExceeded;
    h.update(&proof.stamp.digest);
    h.update(&.{ @as(u8, proof.class_bit), @as(u8, @intCast(proof.devices.len)) });
    for (proof.devices) |device| {
        h.update(&device.holder);
        h.update(&device.node.raw);
        h.update(&device.key);
        h.update(&device.machine);
    }
    for ([_]u64{ config.max_replies, slot.epoch, slot.generation, q.candidate.length, q.copy_revision, q.tombstone_floor }) |n| {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, n, .little);
        h.update(&b);
    }
    const bytes = ticket.encode();
    h.update(bytes[0..56]);
    h.update(canonical);
    var out: t.Digest = undefined;
    h.final(&out);
    return out;
}

pub fn offer(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: directory.Config, q: Request, proof: *const Proof, policy: Policy, options: Options) !Ticket {
    var dir = try directory.forCollection(a, io, parent, leaf, config);
    defer dir.close(io);
    const prior = try journal.load(io, dir.dir) orelse return error.Corrupt;
    if (prior.phase == .decided) return error.CollectionPending;
    try validate(q, config, &dir, options);
    const gate: Gate = .{ .q = q, .proof = proof, .policy = policy, .options = options };
    try gate.check();
    try requireUnreachable(a, &dir, config, q, options);
    var ticket: Ticket = .{
        .nonce = undefined,
        .identity = try physical.inspect(io, dir.data.dir, q.candidate) orelse return error.NotFound,
        .digest = @splat(0),
    };
    try io.randomSecure(&ticket.nonce);
    ticket.digest = try digest(config, q, ticket, proof);
    try gate.check();
    try journal.save(io, dir.dir, .{ .phase = .offered, .digest = ticket.digest }, null);
    return ticket;
}

/// Always retain the ticket on failure. A decided store only admits recovery
/// of that exact decision, with renewed host authorization and live proofs.
pub fn apply(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: directory.Config, q: Request, ticket: Ticket, proof: *const Proof, policy: Policy, options: Options) !Result {
    var dir = try directory.forCollection(a, io, parent, leaf, config);
    defer dir.close(io);
    const prior = try journal.load(io, dir.dir) orelse return error.Corrupt;
    try validate(q, config, &dir, options);
    if (prior.phase == .voided or prior.phase == .preserved or !std.meta.eql(prior.digest, ticket.digest) or
        !std.meta.eql(try digest(config, q, ticket, proof), ticket.digest)) return error.StalePlan;
    var gate: Gate = .{ .q = q, .proof = proof, .policy = policy, .options = options };
    try gate.check();
    try journal.confirm(io, dir.dir, prior);
    if (prior.phase == .completed or prior.phase == .reconciled) return .{ .removed_bytes = 0, .replayed = true };
    try requireUnreachable(a, &dir, config, q, options);
    if (prior.phase != .offered and prior.phase != .decided) return error.StalePlan;
    if (prior.phase == .offered) {
        const identity = try physical.inspect(io, dir.data.dir, q.candidate) orelse return error.NotFound;
        if (!std.meta.eql(identity, ticket.identity)) return error.StalePlan;
        try gate.check();
        try journal.save(io, dir.dir, .{ .phase = .decided, .digest = ticket.digest }, .{ .context = &gate, .visit = Gate.journalStep });
    }
    try gate.check();
    try physical.remove(io, dir.data.dir, q.candidate, ticket.identity, .{ .context = &gate, .visit = Gate.fileStep });
    gate.completion = true;
    try journal.save(io, dir.dir, .{ .phase = .completed, .digest = ticket.digest }, .{ .context = &gate, .visit = Gate.journalStep });
    return .{ .removed_bytes = if (gate.unlinked) q.candidate.length else 0, .replayed = false };
}

pub const Disposition = enum { preserved, already_absent };

/// Resolve a pending decision after authorization or topology has changed.
/// This separate maintenance right can never cause an unlink or earn credit.
/// An old placement preimage identifies the ticket, but confers no authority.
/// Only this host can bind the original holder to today's physical location.
pub const Settlement = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, Request, Disposition, ?*const Proof) bool,
    /// Mandatory for a loss. The reference stays fixed even if policy,
    /// signatures, membership or other physical placements changed.
    survivors: ?*const Proof = null,
};

pub fn settle(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: directory.Config, q: Request, ticket: Ticket, original: *const Proof, authority: Settlement, options: Options) !Disposition {
    var dir = try directory.forCollection(a, io, parent, leaf, config);
    defer dir.close(io);
    const prior = try journal.load(io, dir.dir) orelse return error.Corrupt;
    try validate(q, config, &dir, options);
    if (!std.meta.eql(prior.digest, ticket.digest) or !std.meta.eql(try digest(config, q, ticket, original), ticket.digest)) return error.StalePlan;
    try journal.confirm(io, dir.dir, prior);
    // An ordinary open voiding an offer must never masquerade as an
    // authorized preservation. Disclose only the historical disposition.
    if (prior.phase == .preserved or prior.phase == .reconciled) {
        const previous: Disposition = if (prior.phase == .preserved) .preserved else .already_absent;
        if (!authority.allow(authority.context, q, previous, authority.survivors)) return error.Unauthorized;
        return previous;
    }
    if (prior.phase != .decided) return error.NoPendingDecision;
    try requireUnreachable(a, &dir, config, q, options);
    const dir_data = dir.data.dir;
    const disposition: Disposition = if (try physical.inspect(io, dir_data, q.candidate)) |identity| blk: {
        if (!std.meta.eql(identity, ticket.identity)) return error.PathChanged;
        break :blk .preserved;
    } else .already_absent;
    if (!authority.allow(authority.context, q, disposition, authority.survivors)) return error.Unauthorized;
    if (disposition == .already_absent) {
        const proof = authority.survivors orelse return error.MissingProof;
        if (!std.meta.eql(original.request.reference, proof.request.reference)) return error.WrongReference;
        try proof.checkSettlement(q.leaving, original);
        try physical.confirmAbsent(io, dir_data, q.candidate);
    }
    if (!authority.allow(authority.context, q, disposition, authority.survivors)) return error.Unauthorized;
    try journal.save(io, dir.dir, .{ .phase = if (disposition == .preserved) .preserved else .reconciled, .digest = ticket.digest }, null);
    return disposition;
}
