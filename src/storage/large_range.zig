//! Generation-bound RLO1 serving for a trusted maintenance registrar.
//! The registrar receives an explicitly typed root and its committed binding.
//! It issues reader-specific durable pins, not a general arena-read capability.
//! The transaction profile still retains complete history.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const arena = @import("arena.zig");
const rlo = @import("large_object.zig");
const t = tx.types;

pub const max_readers = 64;
pub const max_parallel_ranges = 16;

pub const Binding = struct {
    key: []const u8,
    /// The key's generation, not the domain's publication generation.
    generation: u64,
    root: t.Hash,
};

pub const Range = struct { start: u64, end: u64 };

pub const Authorization = struct {
    scope: t.Scope,
    owner: t.Id,
    binding: Binding,
    /// Null authorizes pin acquisition. A non-null range authorizes
    /// preparation or the exact verified slice about to be delivered.
    range: ?Range,
};

/// The host owns the policy and context for the entire handle lifetime. The
/// callback runs outside writer and registrar locks.
pub const Policy = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, Authorization) bool,
};

/// Charge each requested manifest/part, including repeated reads and cache
/// hits. A partial fetch charges its reserved byte capacity. To run parallel
/// ranges, give each operation its own budget.
pub const Budget = struct {
    bytes: u64,
    operations: u64,
};

pub const Acquire = struct {
    binding: Binding,
    pin_id: t.Id,
    serial: u64,
};

/// The trusted host keeps this record and the original release serial when
/// resolving an uncertain release. No mutable key lookup is needed.
pub const Release = struct {
    scope: t.Scope,
    epoch: u64,
    owner: t.Id,
    pin_id: t.Id,
    root: t.Hash,

    pub fn fromAcquire(access: tx.Access, q: Acquire) Release {
        return .{ .scope = access.scope, .epoch = access.epoch, .owner = access.client, .pin_id = q.pin_id, .root = q.binding.root };
    }

    fn pin(self: Release, op: t.PinOp) t.Pin {
        return .{ .id = self.pin_id, .kind = .rlo1, .root = self.root, .owner = self.owner, .op = op };
    }

    fn commit(self: Release, serial: u64, pins: []const t.Pin) t.Commit {
        return .{ .scope = self.scope, .epoch = self.epoch, .client = self.owner, .serial = serial, .pins = pins, .reply = self.root };
    }
};

pub const Acquired = struct {
    handle: Handle,
    release: Release,
    /// The caller frees the receipt with the Store allocator.
    receipt: tx.Result,
};

/// A copied ticket refers to the same reader. Once it is detached or
/// released, every copy is stale, including after reuse of its slot.
pub const Handle = struct {
    registrar: *Registrar,
    index: u8,
    nonce: u64,

    /// Visit the authorized half-open interval, clamping the end to EOF.
    /// Returns logical length. An error after a delivery leaves a verified
    /// prefix only. The caller controls cancellation through Visitor.
    pub fn visit(self: Handle, requested: Range, budget: *Budget, visitor: rlo.Visitor) !u64 {
        if (requested.start > requested.end) return error.InvalidRange;
        const live = try self.registrar.beginRead(self);
        defer self.registrar.endRead(self);
        const a = self.registrar.store.a;
        var walk: Walk = .{
            .registrar = self.registrar,
            .live = live,
            .requested = requested,
            .budget = budget,
            .visitor = visitor,
            .native = rlo.ArenaSource.init(a, live.source),
        };
        return rlo.visitRange(a, .{ .context = &walk, .readFn = Walk.fetch }, live.release.root, requested.start, requested.end, .{ .context = &walk, .visitFn = Walk.deliver });
    }

    /// Retire the durable pin with one Commit. An uncertain result drops the
    /// local arena lease so the host can reopen and retry the original serial.
    pub fn release(self: Handle, serial: u64) !tx.Result {
        const owner = self.registrar;
        const closing = try owner.beginClose(self);
        var terminal = false;
        defer owner.finishClose(self, terminal);
        const result = owner.releaseCommit(closing.access, closing.release, serial) catch |err| {
            terminal = err == error.OutcomeUnknown or err == error.Closed;
            return err;
        };
        terminal = true;
        return result;
    }

    /// Drop only the local lease and retain the durable pin for host recovery.
    /// An active callback must return before either close operation succeeds.
    pub fn detach(self: Handle) !Release {
        const closing = try self.registrar.beginClose(self);
        self.registrar.finishClose(self, true);
        return closing.release;
    }
};

const Entry = struct {
    access: tx.Access,
    binding: Binding,
    policy: Policy,
    release: Release,
    reader: arena.RetainedReader,
};

const Slot = struct {
    status: enum { vacant, reserved, active, closing } = .vacant,
    id: t.Id = undefined,
    nonce: u64 = 0,
    ranges: u8 = 0,
    entry: Entry = undefined,
};

const Live = struct {
    access: tx.Access,
    binding: Binding,
    policy: Policy,
    release: Release,
    source: arena.ReadSource,
    owner: *const arena.Arena,
};

/// Keep one registrar at a stable address for the trusted host of a Store.
/// Join callers, release or detach every handle, and deinit the registrar
/// before closing the Store. Close waits for every arena reader lease.
pub const Registrar = struct {
    store: *tx.Store,
    mutex: std.Io.Mutex = .init,
    slots: [max_readers]Slot = @splat(.{}),
    nonce: u64 = 0,

    pub fn init(store: *tx.Store) Registrar {
        return .{ .store = store };
    }

    pub fn deinit(self: *Registrar) !void {
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        for (&self.slots) |*slot| {
            if (slot.status != .vacant) return error.OutstandingReaders;
        }
    }

    /// Compare the committed binding and acquire its typed pin in one Commit.
    /// Retain the original Acquire fields and serial on every retry. A saved
    /// acquire reopens only a pin that is still active and owned by this plan.
    pub fn acquire(self: *Registrar, access: tx.Access, q: Acquire, policy: Policy) !Acquired {
        try self.requireMaintenance(access);
        if (q.binding.generation == 0 or q.binding.key.len == 0 or q.binding.key.len > t.max_key)
            return error.InvalidBinding;
        const plan = Release.fromAcquire(access, q);
        const handle = try self.reserve(plan.pin_id);
        errdefer self.clearReservation(handle);
        const key = try self.store.a.dupe(u8, q.binding.key);
        errdefer self.store.a.free(key);
        const binding: Binding = .{ .key = key, .generation = q.binding.generation, .root = q.binding.root };
        if (!policy.allow(policy.context, .{ .scope = plan.scope, .owner = plan.owner, .binding = binding, .range = null }))
            return error.AccessDenied;

        var reader = try self.store.retainRangeReader(access);
        errdefer reader.release();
        const pin = [_]t.Pin{plan.pin(.acquire)};
        const expected = [_]t.Expected{.{ .key = key, .generation = binding.generation, .address = binding.root }};
        var request = plan.commit(q.serial, &pin);
        request.expected = &expected;
        const receipt = try self.store.commit(access, request);
        errdefer receipt.deinit(self.store.a);
        if (receipt.replayed) try self.verifyPin(access, plan);

        self.activate(handle, .{ .access = access, .binding = binding, .policy = policy, .release = plan, .reader = reader });
        return .{ .handle = handle, .release = plan, .receipt = receipt };
    }

    /// Retry a recorded release or clean up a detached reader. A live local
    /// handle for the pin keeps exclusive authority over its own release.
    pub fn releaseRecorded(self: *Registrar, access: tx.Access, plan: Release, serial: u64) !tx.Result {
        try self.requireMaintenance(access);
        if (!plan.scope.eql(access.scope) or !std.meta.eql(plan.owner, access.client)) return error.AccessDenied;
        if (plan.epoch != access.epoch) return error.StaleEpoch;
        const reserved = try self.reserve(plan.pin_id);
        defer self.clearReservation(reserved);
        return self.releaseCommit(access, plan, serial);
    }

    fn requireMaintenance(self: *const Registrar, access: tx.Access) !void {
        if (!access.scope.eql(self.store.config.scope) or !access.read or !access.write or !access.maintain)
            return error.AccessDenied;
    }

    fn releaseCommit(self: *Registrar, access: tx.Access, plan: Release, serial: u64) !tx.Result {
        const pin = [_]t.Pin{plan.pin(.release)};
        return self.store.commit(access, plan.commit(serial, &pin));
    }

    fn verifyPin(self: *Registrar, access: tx.Access, plan: Release) !void {
        const current = (try self.store.pin(access, plan.pin_id)) orelse return error.PinUnavailable;
        if (!std.meta.eql(current, plan.pin(.acquire))) return error.PinUnavailable;
    }

    fn reserve(self: *Registrar, id: t.Id) !Handle {
        if (std.mem.allEqual(u8, &id, 0)) return error.InvalidPinId;
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        var available: ?u8 = null;
        for (&self.slots, 0..) |*slot, i| {
            if (slot.status == .vacant) {
                if (available == null) available = @intCast(i);
            } else if (std.meta.eql(slot.id, id)) {
                return error.ReaderAlreadyOpen;
            }
        }
        const index = available orelse return error.ReaderLimit;
        self.nonce = std.math.add(u64, self.nonce, 1) catch return error.ReaderLimit;
        self.slots[index] = .{ .status = .reserved, .id = id, .nonce = self.nonce };
        return .{ .registrar = self, .index = index, .nonce = self.nonce };
    }

    fn slotFor(self: *Registrar, handle: Handle) !*Slot {
        if (handle.registrar != self or handle.index >= self.slots.len) return error.StaleReader;
        const slot = &self.slots[handle.index];
        if (slot.status == .vacant or slot.nonce != handle.nonce) return error.StaleReader;
        return slot;
    }

    fn clearReservation(self: *Registrar, handle: Handle) void {
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const slot = self.slotFor(handle) catch unreachable;
        std.debug.assert(slot.status == .reserved);
        slot.* = .{};
    }

    fn activate(self: *Registrar, handle: Handle, entry: Entry) void {
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const slot = self.slotFor(handle) catch unreachable;
        std.debug.assert(slot.status == .reserved);
        slot.entry = entry;
        slot.status = .active;
    }

    fn beginRead(self: *Registrar, handle: Handle) !Live {
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const slot = try self.slotFor(handle);
        if (slot.status != .active) return error.StaleReader;
        if (slot.ranges == max_parallel_ranges) return error.RangeBusy;
        slot.ranges += 1;
        const entry = &slot.entry;
        return .{
            .access = entry.access,
            .binding = entry.binding,
            .policy = entry.policy,
            .release = entry.release,
            .source = entry.reader.source,
            .owner = entry.reader.owner,
        };
    }

    fn endRead(self: *Registrar, handle: Handle) void {
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const slot = self.slotFor(handle) catch unreachable;
        std.debug.assert(slot.status == .active);
        slot.ranges -= 1;
    }

    const Closing = struct { release: Release, access: tx.Access };

    fn beginClose(self: *Registrar, handle: Handle) !Closing {
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const slot = try self.slotFor(handle);
        if (slot.status != .active) return error.StaleReader;
        if (slot.ranges != 0) return error.RangeBusy;
        slot.status = .closing;
        return .{ .release = slot.entry.release, .access = slot.entry.access };
    }

    fn finishClose(self: *Registrar, handle: Handle, terminal: bool) void {
        var entry = block: {
            self.mutex.lockUncancelable(self.store.io);
            defer self.mutex.unlock(self.store.io);
            const slot = self.slotFor(handle) catch unreachable;
            std.debug.assert(slot.status == .closing);
            if (!terminal) {
                slot.status = .active;
                return;
            }
            const entry = slot.entry;
            slot.* = .{};
            break :block entry;
        };
        self.store.a.free(entry.binding.key);
        entry.reader.release();
    }
};

const Walk = struct {
    registrar: *Registrar,
    live: Live,
    requested: Range,
    budget: *Budget,
    visitor: rlo.Visitor,
    native: rlo.ArenaSource,

    fn check(self: *const Walk, interval: Range) !void {
        if (!self.live.policy.allow(self.live.policy.context, .{
            .scope = self.live.release.scope,
            .owner = self.live.release.owner,
            .binding = self.live.binding,
            .range = interval,
        })) return error.AccessDenied;
        try self.registrar.verifyPin(self.live.access, self.live.release);
    }

    fn fetch(context: *anyopaque, address: t.Hash, buffer: []u8) !usize {
        const self: *Walk = @ptrCast(@alignCast(context));
        if (self.budget.operations == 0) return error.OperationBudgetExceeded;
        if (self.budget.bytes == 0) return error.ByteBudgetExceeded;
        try self.check(self.requested);
        self.budget.operations -= 1;
        // Transaction domains store loose objects. Use their size only to
        // admit a bounded read. The retained source authenticates the bytes.
        const size = try self.live.owner.looseBlobSize(address);
        if (size > buffer.len) return error.InvalidObjectLength;
        if (size > self.budget.bytes) return error.ByteBudgetExceeded;
        const capacity: usize = @intCast(size);
        self.budget.bytes -= capacity;
        const source = self.native.source();
        const count = try source.readFn(source.context, address, buffer[0..capacity]);
        if (count != capacity) return error.InvalidObjectLength;
        return count;
    }

    fn deliver(context: *anyopaque, offset: u64, bytes: []const u8) !void {
        const self: *Walk = @ptrCast(@alignCast(context));
        try self.check(.{ .start = offset, .end = offset + bytes.len });
        try self.visitor.visitFn(self.visitor.context, offset, bytes);
    }
};
