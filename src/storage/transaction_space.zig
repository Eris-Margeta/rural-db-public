//! Write admission for a fresh single-home transaction domain. The host
//! supplies an independent, local capacity authority over a private volume.
//! A count of bytes on a shared filesystem is not a physical reservation.
const std = @import("std");
const t = @import("transaction_types.zig");
const slots = @import("transaction_slots.zig");

/// Maximum growth if every proposed address is new. Count files separately
/// from their individually rounded data allocations, including empty files.
/// The host must also budget its own inode, journal and directory overhead.
pub const Cost = struct {
    allocation_bytes: u64 = 0,
    files: u64 = 0,
    directories: u64 = 0,

    pub fn add(a: Cost, b: Cost) !Cost {
        return .{
            .allocation_bytes = try std.math.add(u64, a.allocation_bytes, b.allocation_bytes),
            .files = try std.math.add(u64, a.files, b.files),
            .directories = try std.math.add(u64, a.directories, b.directories),
        };
    }

    pub fn multiply(self: Cost, count: u128) !Cost {
        const n = std.math.cast(u64, count) orelse return error.Overflow;
        return .{
            .allocation_bytes = try std.math.mul(u64, self.allocation_bytes, n),
            .files = try std.math.mul(u64, self.files, n),
            .directories = try std.math.mul(u64, self.directories, n),
        };
    }

    pub fn fits(self: Cost, available: Cost) bool {
        return self.allocation_bytes <= available.allocation_bytes and self.files <= available.files and self.directories <= available.directories;
    }
};

pub const Debt = struct {
    grants: u64,
    intents: u64,
    unbound_parts: u128,
    reader_pins: u128,
};

/// Worst-case completion budgets per outstanding obligation. A host must
/// price each class for the supported terminal operations and substrate.
/// The baseline also covers recovery, restart, and operator intervention.
pub const Floors = struct {
    recovery: Cost,
    grant: Cost,
    intent: Cost,
    part: Cost,
    pin: Cost,

    pub fn reserve(self: Floors, debt: Debt) !Cost {
        var floor = self.recovery;
        floor = try floor.add(try self.grant.multiply(debt.grants));
        floor = try floor.add(try self.intent.multiply(debt.intents));
        floor = try floor.add(try self.part.multiply(debt.unbound_parts));
        return floor.add(try self.pin.multiply(debt.reader_pins));
    }
};

pub const Proposal = struct {
    pub const Kind = enum { reopen, stage, commit, retire, checkpoint };
    kind: Kind,
    scope: t.Scope,
    epoch: u64,
    /// The last verified predecessor. Reopen is anchored to the selected cut.
    generation: u64,
    descriptor: t.Hash,
    /// For stage this names the blob. For a publication this names the
    /// entire candidate descriptor. Reopen repeats the selected descriptor.
    target: t.Hash,
    allocation_unit: u64,
    writes: Cost,
    /// Present only for direct staging and inline reply bytes. A restricted
    /// host can charge the principal and the domain atomically at admission.
    staging: ?struct { client: t.Id, bytes: u64 } = null,
    before: Debt,
    after: Debt,

    /// Keep the larger obligation in each dimension through the barrier.
    /// Pre-publication failure can leave both orphans and the old obligation.
    /// A host with an isolated, reusable terminal path may instead establish
    /// a tighter bound using a separate durable authority.
    pub fn required(self: Proposal, floors: Floors) !Cost {
        const old = try floors.reserve(self.before);
        const new = try floors.reserve(self.after);
        return self.writes.add(.{
            .allocation_bytes = @max(old.allocation_bytes, new.allocation_bytes),
            .files = @max(old.files, new.files),
            .directories = @max(old.directories, new.directories),
        });
    }
};

pub const Provider = struct {
    context: *anyopaque,
    allocation_unit: u64 = 4096,
    /// Called under the single writer lock. Local, bounded and non-reentrant.
    /// True commits the authority to covering these writes and obligations.
    /// On loss the host must re-evaluate actual usage, including orphan files.
    admit: *const fn (*anyopaque, Proposal) bool,

    pub fn validate(self: Provider) !void {
        if (self.allocation_unit < 512 or self.allocation_unit > 1 << 20 or !std.math.isPowerOfTwo(self.allocation_unit))
            return error.InvalidConfig;
    }

    pub fn require(self: Provider, proposal: Proposal) !void {
        if (!self.admit(self.context, proposal)) return error.NoSpaceLeft;
    }
};

pub const Estimate = struct {
    cost: Cost = .{},
    shards: std.StaticBitSet(256) = .empty,

    fn file(self: *Estimate, unit: u64, length: u64) !void {
        if (unit < 512 or unit > 1 << 20 or !std.math.isPowerOfTwo(unit)) return error.InvalidConfig;
        const n = try std.math.add(u64, length, unit - 1);
        self.cost = try self.cost.add(.{ .allocation_bytes = n & ~(unit - 1), .files = 1 });
    }

    pub fn object(self: *Estimate, unit: u64, hash: t.Hash, length: u64) !void {
        try self.file(unit, length);
        if (!self.shards.isSet(hash[2])) {
            self.shards.set(hash[2]);
            self.cost.directories = try std.math.add(u64, self.cost.directories, 1);
        }
    }

    pub fn publication(self: *Estimate, unit: u64) !void {
        try self.file(unit, slots.slot_len);
    }
};

/// A single, pre-provisioned grant from an independent host. Keep it at
/// one address until Store.close(), use it for one domain and one open,
/// and serialize all access with the owner. Its counters are deliberately
/// volatile. Reopen needs a fresh grant from a new physical accounting pass.
pub const Allowance = struct {
    scope: t.Scope,
    epoch: u64,
    allocation_unit: u64,
    floors: Floors,
    remaining: Cost,
    attached: bool = false,

    pub fn provider(self: *Allowance) !Provider {
        const p: Provider = .{ .context = self, .allocation_unit = self.allocation_unit, .admit = admit };
        try p.validate();
        if (self.epoch == 0 or self.attached) return error.InvalidConfig;
        inline for (std.meta.fields(Floors)) |field| {
            const price = @field(self.floors, field.name);
            if (price.allocation_bytes == 0 or price.allocation_bytes % self.allocation_unit != 0 or
                price.files == 0 or price.directories == 0) return error.InvalidConfig;
        }
        return p;
    }

    fn admit(ptr: *anyopaque, p: Proposal) bool {
        const self: *Allowance = @ptrCast(@alignCast(ptr));
        if (!p.scope.eql(self.scope) or p.epoch != self.epoch or p.allocation_unit != self.allocation_unit) return false;
        if ((p.kind == .reopen) == self.attached) return false;
        const needs = p.required(self.floors) catch return false;
        if (!needs.fits(self.remaining)) return false;
        // Never credit back an interrupted write, duplicate address, retired
        // reply, or unused temporary slot. Only a new inventory can do so.
        self.attached = true;
        self.remaining.allocation_bytes -= p.writes.allocation_bytes;
        self.remaining.files -= p.writes.files;
        self.remaining.directories -= p.writes.directories;
        return true;
    }
};
