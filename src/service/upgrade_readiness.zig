//! Rolling removal checks and durable format-readiness gate.
const journal = @import("../storage/upgrade_journal.zig");
pub const Journal = journal.Journal;
pub const Policy = journal.Policy;
pub const Floor = journal.Floor;
pub const requirements = journal.requirements;
pub const removal = @import("upgrade_removal.zig");
pub const evidence = @import("upgrade_statement.zig");

const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const slots = @import("../storage/transaction_slots.zig");
const Identity = tx.writer.Identity;
const Authority = tx.writer.Authority;
const Id = tx.types.Id;
const LocalCut = @import("../storage/transaction_directory.zig").LocalCut;

/// Live, independently verified installation facts supplied by the host.
/// A version string or an unsigned claim from the downgrading node cannot
/// qualify a build. The callback binds all ranges to the actual build.
pub const Candidate = struct {
    build: tx.types.Digest,
    readable: removal.Versions,
    writable: removal.Versions,
    context: *anyopaque,
    approved: *const fn (*anyopaque, tx.types.Digest, removal.Versions, removal.Versions) bool,

    fn validate(self: Candidate, first: u16, floor: u16) !void {
        if (std.mem.allEqual(u8, &self.build, 0) or
            !self.approved(self.context, self.build, self.readable, self.writable)) return error.AccessDenied;
        if (self.readable.min == 0 or self.readable.min > first or self.readable.max < floor or
            self.writable.min == 0 or self.writable.min > floor or self.writable.max < floor)
            return error.IncompatibleFloor;
    }
};

/// The one authority owner for a data domain. Keep the unwrapped witness and
/// the journal private. Data writers, reconfiguration and negotiations must
/// all pass through this owner. Hold no dependent lock in the journal's
/// callbacks. Lock order is data, controller, then the independent stores.
pub const Controller = struct {
    journal: Journal,
    identity: Identity,
    owner: Authority,
    mutex: std.Io.Mutex = .init,

    fn bound(self: *Controller, identity: Identity) !void {
        if (!std.meta.eql(identity, self.identity) or !identity.scope.eql(self.journal.plan.scope)) return error.WrongIdentity;
    }

    pub fn negotiate(self: *Controller, format: u16) !void {
        const io = self.journal.store.io;
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        try self.bound(self.identity);
        try self.journal.checkWriter(format);
    }

    /// Admit a compatible older program against the current data. Never
    /// install a snapshot or reduce the floor. The regular protected open
    /// still has to recheck the complete prefix and acquire a fresh life.
    pub fn rollback(self: *Controller, local: LocalCut, candidate: Candidate) !Writer {
        const io = self.journal.store.io;
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        try self.bound(local.identity);
        const installed = try self.journal.floor() orelse return error.WrongFloor;
        try self.journal.checkWriter(installed.format);
        const first = try self.journal.firstFormat();
        try candidate.validate(first, installed.format);
        const current = try self.owner.current(self.owner.context, self.identity);
        if (!std.meta.eql(local.slot, current)) return error.WrongDataCut;
        return .{ .controller = self, .format = installed.format, .candidate = candidate, .first = first };
    }

    pub fn advance(self: *Controller, serial: u64) !tx.Result {
        const io = self.journal.store.io;
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        try self.bound(self.identity);
        const installed = try self.journal.floor();
        // If another decision followed a lost acknowledgment, only the saved
        // reply for the exact original serial can be returned. Never roll the
        // data or the control history back to the cut named in that reply.
        if (installed == null or installed.?.revision != self.journal.plan.revision) {
            const cut = try self.owner.current(self.owner.context, self.identity);
            if (!cut.scope.eql(self.identity.scope) or cut.epoch != self.identity.epoch or
                !std.meta.eql(cut.descriptor, self.journal.plan.cut)) return error.WrongDataCut;
        }
        return self.journal.advance(serial);
    }
};

/// One immutable negotiated build format per writer. A stale connection
/// loses its life check even when its original handshake was successful.
pub const Writer = struct {
    controller: *Controller,
    format: u16,
    candidate: ?Candidate = null,
    first: u16 = 0,

    pub fn authority(self: *Writer) Authority {
        return .{ .context = self, .current = current, .acquire = acquire, .check = check, .decide = decide, .release = release, .read_only = self.controller.owner.read_only };
    }

    fn enter(ctx: *anyopaque, identity: Identity) !*Controller {
        const self: *const Writer = @ptrCast(@alignCast(ctx));
        const c = self.controller;
        const io = c.journal.store.io;
        try c.mutex.lock(io);
        errdefer c.mutex.unlock(io);
        try c.bound(identity);
        try c.journal.checkWriter(self.format);
        if (self.candidate) |candidate| try candidate.validate(self.first, self.format);
        return c;
    }

    fn current(ctx: *anyopaque, identity: Identity) !slots.Slot {
        const c = try enter(ctx, identity);
        defer c.mutex.unlock(c.journal.store.io);
        return c.owner.current(c.owner.context, identity);
    }

    fn acquire(ctx: *anyopaque, identity: Identity, base: slots.Slot, life: Id) !void {
        const c = try enter(ctx, identity);
        defer c.mutex.unlock(c.journal.store.io);
        try c.owner.acquire(c.owner.context, identity, base, life);
    }

    fn check(ctx: *anyopaque, identity: Identity, base: slots.Slot, life: Id) !bool {
        const c = try enter(ctx, identity);
        defer c.mutex.unlock(c.journal.store.io);
        return c.owner.check(c.owner.context, identity, base, life);
    }

    fn decide(ctx: *anyopaque, identity: Identity, base: slots.Slot, life: Id, next: slots.Slot) !void {
        const c = try enter(ctx, identity);
        defer c.mutex.unlock(c.journal.store.io);
        try c.owner.decide(c.owner.context, identity, base, life, next);
    }

    fn release(ctx: *anyopaque, identity: Identity, life: Id) void {
        const self: *const Writer = @ptrCast(@alignCast(ctx));
        const c = self.controller;
        const io = c.journal.store.io;
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        // A superseded build must still be able to surrender its own life.
        // The witness compares that exact life and cannot release a successor.
        c.bound(identity) catch return;
        c.owner.release(c.owner.context, identity, life);
    }
};
