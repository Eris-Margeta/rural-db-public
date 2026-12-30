//! Application-owned process-local admission custody. Never serialized.
const std = @import("std");
const state = @import("../engine/state.zig");
const secondary = @import("../model/secondary_index.zig");
const documents = @import("../commands/documents.zig");
const catalog = @import("../model/catalog.zig");
const native = @import("../storage/paged_store.zig");
const read = @import("../engine/read_view.zig");
pub const Scope = struct {
    store_id: [16]u8,
    open_id: u64,
    authority: state.Hash,
};
const Proof = union(enum) {
    ram: secondary.VerifiedGeneration,
    disk: secondary.NativeVerifiedGeneration,
    fn deinit(self: *Proof) void {
        switch (self.*) {
            .ram => |*proof| proof.deinit(),
            .disk => |*proof| proof.deinit(),
        }
    }
    fn definitionBytes(self: *const Proof) usize {
        return switch (self.*) {
            .ram => |*proof| proof.definitionBytes(),
            .disk => |*proof| proof.definitionBytes(),
        };
    }
    fn generation(self: *const Proof) u64 {
        return switch (self.*) {
            .ram => |proof| proof.generation,
            .disk => |proof| proof.generation,
        };
    }
    fn equalityFields(self: *const Proof) []const []const u8 {
        return switch (self.*) {
            .ram => |proof| proof.equality_fields,
            .disk => |proof| proof.equality_fields,
        };
    }
    fn compoundFields(self: *const Proof) []const []const u8 {
        return switch (self.*) {
            .ram => |proof| proof.compound_fields,
            .disk => |proof| proof.compound_fields,
        };
    }
    fn collection(self: *const Proof) []const u8 {
        return switch (self.*) {
            .ram => |proof| proof.collection,
            .disk => |proof| proof.collection,
        };
    }
};
const Entry = struct {
    proof: Proof,
    scope: Scope,
    nonce: u64,
    limits: secondary.Limits,
    borrows: usize = 0,
    phase: enum { admitted, pending } = .admitted,
    candidate_nonce: u64 = 0,
    native_before: ?native.RootId = null,
};
/// Trusted canonical lowerer observation, held only by the Application command
/// owner. It is not accepted from a request, disk record or arbitrary raw batch.
pub const Lowered = struct { command_hash: state.Hash, before_nonce: u64, branch: u64 };
pub const NativeLowered = struct { command_hash: state.Hash, before_root: native.RootId, branch: u64 };
pub const Candidate = struct { context: *anyopaque, nonce: u64 };
pub const Store = struct {
    gate: std.Io.Mutex = .init,
    entries: [4]?Entry = @splat(null),
    active: usize = 0,
    /// Canonical bytes only. Decoded schema/arena backing must additionally be
    /// charged by the allocator owner in any native working-memory proof.
    definition_bytes: usize = 0,

    pub const Borrow = struct {
        owner: *Store,
        io: std.Io,
        slot: usize,
        proof: *const secondary.VerifiedGeneration,
        pub fn deinit(self: *Borrow) void {
            const owner = self.owner;
            const io = self.io;
            owner.gate.lockUncancelable(io);
            defer owner.gate.unlock(io);
            std.debug.assert(owner.entries[self.slot].?.borrows != 0);
            owner.entries[self.slot].?.borrows -= 1;
            owner.active -= 1;
            self.* = undefined;
        }
    };

    pub const NativeBorrow = struct {
        owner: *Store,
        io: std.Io,
        slot: usize,
        proof: *const secondary.NativeVerifiedGeneration,
        pub fn deinit(self: *NativeBorrow) void {
            const owner = self.owner;
            const io = self.io;
            owner.gate.lockUncancelable(io);
            defer owner.gate.unlock(io);
            std.debug.assert(owner.entries[self.slot].?.borrows != 0);
            owner.entries[self.slot].?.borrows -= 1;
            owner.active -= 1;
            self.* = undefined;
        }
    };

    /// Caller has stopped admission and drained handlers.
    pub fn deinit(self: *Store) void {
        std.debug.assert(self.active == 0);
        for (&self.entries) |*slot| if (slot.*) |*entry| entry.proof.deinit();
        self.* = .{};
    }

    /// Prepare optional trust before append. All returned owners are charged
    /// against the same slots/definition budget as committed proofs. Pending
    /// entries can advance a writer-private group chain but cannot be read.
    pub fn prepareSuccessor(self: *Store, a: std.mem.Allocator, io: std.Io, before: *const state.Snapshot, after: *const state.Snapshot, selected: documents.MaintainedIndex, scope: Scope, lowered: Lowered, request: *const state.Request, work: ?*secondary.AuditWork) !?Candidate {
        try secondary.validateEqualityShape(selected.equality_fields);
        try secondary.validateCompoundShape(selected.compound_fields);
        if (lowered.before_nonce == 0 or lowered.before_nonce != before.root_nonce or
            lowered.branch != before.branch_id or after.branch_id != before.branch_id or
            after.root_nonce == 0 or after.root_nonce == before.root_nonce or
            !std.mem.eql(u8, &lowered.command_hash, &request.request_hash)) return error.StaleSnapshot;
        switch (request.command) {
            .batch => |batch| if (batch.branch_id != before.branch_id or batch.expected_head != before.head) return error.StaleSnapshot,
            else => return error.InvalidRequest,
        }
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        var old: ?*const secondary.VerifiedGeneration = null;
        var vacant: ?usize = null;
        for (&self.entries, 0..) |*slot, i| {
            if (slot.*) |*entry| {
                if (entry.proof != .ram) continue;
                if (entry.nonce == before.root_nonce and equalScope(entry.scope, scope) and
                    entry.proof.generation() == selected.generation and
                    std.mem.eql(u8, entry.proof.collection(), selected.collection) and
                    secondary.equalEqualityFields(entry.proof.equalityFields(), selected.equality_fields) and secondary.equalEqualityFields(entry.proof.compoundFields(), selected.compound_fields) and equalLimits(entry.limits, selected.audit_limits))
                {
                    try entry.proof.ram.validateSnapshot(before);
                    old = &entry.proof.ram;
                }
            } else vacant = i;
        }
        const previous = old orelse return null;
        const index = vacant orelse return error.Capacity;
        const key = try catalog.key(a, selected.collection);
        defer a.free(key);
        const encoded = after.get(key) orelse return error.SchemaNotFound;
        if (work) |w| {
            w.input_key_bytes +|= key.len;
            w.input_value_bytes +|= encoded.len;
        }
        const needed = encoded.len +| selected.collection.len +| @sizeOf(u64) +| (2 * @sizeOf(state.Hash)) +| secondary.equalityFieldBytes(selected.equality_fields) +| secondary.equalityFieldBytes(selected.compound_fields);
        if (needed > 65536 - self.definition_bytes) return error.Capacity;
        const token_nonce = try nextCandidateNonce();
        var proof = try secondary.advanceVerifiedObserved(a, previous, before, after, work);
        errdefer proof.deinit();
        if (proof.definitionBytes() != needed) return error.InvalidGeneration;
        self.entries[index] = .{ .proof = .{ .ram = proof }, .scope = scope, .nonce = after.root_nonce, .limits = selected.audit_limits, .phase = .pending, .candidate_nonce = token_nonce };
        self.definition_bytes += needed;
        return .{ .context = @ptrCast(&self.entries[index].?), .nonce = token_nonce };
    }

    /// Trusted native document lowering was bound to the captured physical
    /// before-root before submission. Clone only existing owned custody; raw
    /// commands cannot manufacture this observation or publish the candidate.
    /// Retained allocation uses the stable Database allocator, never request arena.
    pub fn prepareNativeSuccessor(self: *Store, a: std.mem.Allocator, io: std.Io, before: *const native.NativeReadView, selected: documents.MaintainedIndex, scope: Scope, lowered: NativeLowered, request: *const state.Request) !?Candidate {
        try secondary.validateEqualityShape(selected.equality_fields);
        try secondary.validateCompoundShape(selected.compound_fields);
        if (!std.meta.eql(lowered.before_root, before.physicalIdentity()) or lowered.branch != before.identity().branch_id or
            !std.mem.eql(u8, &lowered.command_hash, &request.request_hash) or
            !std.mem.eql(u8, &scope.store_id, &before.identity().incarnation)) return error.StaleSnapshot;
        switch (request.command) {
            .batch => |batch| if (batch.branch_id != lowered.branch or batch.expected_head != before.identity().head) return error.StaleSnapshot,
            else => return error.InvalidRequest,
        }
        if (!equalLimits(selected.audit_limits, secondary.native_admission_limits)) return error.IndexProfileMismatch;
        try self.gate.lock(io);
        var retired: ?Entry = null;
        defer {
            self.gate.unlock(io);
            if (retired) |*entry| {
                const cost = entry.proof.definitionBytes();
                entry.proof.deinit();
                self.gate.lockUncancelable(io);
                self.definition_bytes -= cost;
                self.gate.unlock(io);
            }
        }
        var old: ?*const secondary.NativeVerifiedGeneration = null;
        var vacant: ?usize = null;
        for (&self.entries, 0..) |*slot, i| {
            if (slot.*) |*entry| {
                if (entry.proof != .disk or entry.phase != .admitted or !equalScope(entry.scope, scope) or
                    entry.proof.generation() != selected.generation or !std.mem.eql(u8, entry.proof.collection(), selected.collection) or (!secondary.equalEqualityFields(entry.proof.equalityFields(), selected.equality_fields) or !secondary.equalEqualityFields(entry.proof.compoundFields(), selected.compound_fields))) continue;
                if (entry.nonce != before.custodyNonce() or !std.meta.eql(entry.proof.disk.pin.identity(), before.identity())) continue;
                try entry.proof.disk.validateRoot(before);
                old = &entry.proof.disk;
            } else vacant = i;
        }
        const previous = old orelse return null;
        if (vacant == null) {
            // Reclaim only a different immutable native view. Warm reuse may
            // leave later slots holding older generations; those unborrowed
            // cache owners are not a reason to decline a valid successor.
            // The exact before-proof, pending candidates and live borrows stay.
            for (&self.entries, 0..) |*slot, i| if (slot.*) |*entry| {
                if (entry.proof != .disk or entry.phase != .admitted or entry.borrows != 0 or
                    (entry.nonce == before.custodyNonce() and
                        std.meta.eql(entry.proof.disk.pin.identity(), before.identity()) and
                        std.meta.eql(entry.proof.disk.pin.physicalIdentity(), before.physicalIdentity()))) continue;
                // Detached definitions remain owned and charged until their
                // arena and pin have actually drained outside this mutex.
                retired = entry.*;
                slot.* = null;
                vacant = i;
                break;
            };
        }
        const index = vacant orelse return error.Capacity;
        const needed = previous.definitionBytes();
        if (needed > 65536 - self.definition_bytes) return error.Capacity;
        const token_nonce = try nextCandidateNonce();
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const owned = arena.allocator();
        const canonical = try owned.dupe(u8, previous.canonical_definition);
        const collection = try owned.dupe(u8, previous.collection);
        const definition = try catalog.decode(owned, canonical);
        const equality_fields = try secondary.copyEqualityFields(owned, previous.equality_fields);
        const compound_fields = try secondary.copyEqualityFields(owned, previous.compound_fields);
        const pin = try previous.pin.clone();
        self.entries[index] = .{ .proof = .{ .disk = .{ .arena = arena, .pin = pin, .definition = definition, .collection = collection, .generation = previous.generation, .schema_fingerprint = previous.schema_fingerprint, .canonical_definition = canonical, .equality_fields = equality_fields, .compound_fields = compound_fields, .definition_binding = previous.definition_binding } }, .scope = scope, .nonce = before.custodyNonce(), .limits = selected.audit_limits, .phase = .pending, .candidate_nonce = token_nonce, .native_before = before.identity() };
        self.definition_bytes += needed;
        return .{ .context = @ptrCast(&self.entries[index].?), .nonce = token_nonce };
    }

    /// Backend owns and validates this sealed pin before CURRENT. Success
    /// consumes it without allocation; durable publication remains separate.
    /// The old pin drains after releasing vault mutex, never through Backend.
    pub fn bindNative(self: *Store, io: std.Io, token: Candidate, sealed: *?native.NativeReadView) !bool {
        try self.gate.lock(io);
        var retired: ?native.NativeReadView = null;
        defer {
            self.gate.unlock(io);
            if (retired) |*pin| pin.deinit();
        }
        for (&self.entries) |*slot| if (slot.*) |*entry| {
            if (@as(*anyopaque, @ptrCast(entry)) != token.context or entry.candidate_nonce != token.nonce or
                entry.phase != .pending or entry.proof != .disk) continue;
            const before = entry.native_before orelse return error.StaleSnapshot;
            const after = if (sealed.*) |*pin| pin else return error.StaleSnapshot;
            const root = after.identity();
            const next_generation = std.math.add(u64, before.generation, 1) catch return error.StaleSnapshot;
            const next_sequence = std.math.add(u64, before.sequence, 1) catch return error.StaleSnapshot;
            if (!std.mem.eql(u8, &root.store_id, &before.store_id) or !std.mem.eql(u8, &root.incarnation, &before.incarnation) or
                root.generation != next_generation or root.sequence != next_sequence or root.head != next_sequence or
                root.branch_id != before.branch_id or root.receipt_epoch != before.receipt_epoch or root.receipt_floor != before.receipt_floor or
                root.receipt_sequence_floor != before.receipt_sequence_floor or after.custodyNonce() == entry.nonce) return error.StaleSnapshot;
            retired = entry.proof.disk.pin;
            entry.proof.disk.pin = sealed.*.?;
            sealed.* = null;
            entry.nonce = entry.proof.disk.pin.custodyNonce();
            entry.native_before = null;
            return true;
        };
        return false;
    }

    /// Nonfallible owner callback, only after the matching durable root swap.
    pub fn publish(self: *Store, io: std.Io, candidate: ?Candidate) bool {
        const token = candidate orelse return false;
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        for (&self.entries) |*slot| if (slot.*) |*entry| {
            if (@as(*anyopaque, @ptrCast(entry)) != token.context or entry.candidate_nonce != token.nonce or entry.phase != .pending) continue;
            std.debug.assert(entry.phase == .pending and entry.borrows == 0);
            if (entry.native_before != null) return false;
            entry.phase = .admitted;
            return true;
        };
        return false;
    }

    /// Rollback/unknown outcome removes only the unpublished owner.
    pub fn cancel(self: *Store, io: std.Io, candidate: ?Candidate) bool {
        const token = candidate orelse return false;
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        for (&self.entries) |*slot| if (slot.*) |*entry| {
            if (@as(*anyopaque, @ptrCast(entry)) != token.context or entry.candidate_nonce != token.nonce or entry.phase != .pending) continue;
            std.debug.assert(entry.phase == .pending and entry.borrows == 0);
            self.definition_bytes -= entry.proof.definitionBytes();
            entry.proof.deinit();
            slot.* = null;
            return true;
        };
        return false;
    }

    pub fn acquire(self: *Store, a: std.mem.Allocator, io: std.Io, snapshot: *const state.Snapshot, selected: documents.MaintainedIndex, scope: Scope, work: ?*secondary.AuditWork) !Borrow {
        try secondary.validateEqualityShape(selected.equality_fields);
        try secondary.validateCompoundShape(selected.compound_fields);
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        if (self.active == 4) return error.Busy;
        if (snapshot.root_nonce == 0 or scope.open_id == 0) return error.InvalidGeneration;
        var vacant: ?usize = null;
        for (&self.entries, 0..) |*slot, i| {
            if (slot.*) |*entry| {
                if (entry.phase == .pending) continue;
                const same_scope = equalScope(entry.scope, scope);
                if (entry.proof == .ram and same_scope and entry.nonce == snapshot.root_nonce and entry.proof.generation() == selected.generation and std.mem.eql(u8, entry.proof.collection(), selected.collection) and secondary.equalEqualityFields(entry.proof.equalityFields(), selected.equality_fields) and secondary.equalEqualityFields(entry.proof.compoundFields(), selected.compound_fields) and equalLimits(entry.limits, selected.audit_limits)) {
                    try entry.proof.ram.validateSnapshot(snapshot);
                    entry.borrows += 1;
                    self.active += 1;
                    return .{ .owner = self, .io = io, .slot = i, .proof = &entry.proof.ram };
                }
                // Retire only unborrowed obsolete owners. Historical users retain
                // their exact proof until release; later reads can explicitly readmit.
                if (entry.borrows == 0) {
                    self.definition_bytes -= entry.proof.definitionBytes();
                    entry.proof.deinit();
                    slot.* = null;
                    vacant = i;
                }
            } else vacant = i;
        }
        const index = vacant orelse return error.Capacity;
        // Reserve the complete canonical definition cost before qualification.
        // The mutex excludes concurrent pending admissions; no uncounted owner.
        const key = try catalog.key(a, selected.collection);
        defer a.free(key);
        const encoded = snapshot.get(key) orelse return error.SchemaNotFound;
        if (work) |w| {
            w.input_key_bytes +|= key.len;
            w.input_value_bytes +|= encoded.len;
        }
        const needed = encoded.len +| selected.collection.len +| @sizeOf(u64) +| (2 * @sizeOf(state.Hash)) +| secondary.equalityFieldBytes(selected.equality_fields) +| secondary.equalityFieldBytes(selected.compound_fields);
        if (needed > 65536 - self.definition_bytes) return error.Capacity;
        var proof = try documents.qualifyMaintainedObserved(a, snapshot, selected, work);
        errdefer proof.deinit();
        if (proof.definitionBytes() != needed) return error.InvalidGeneration;
        self.entries[index] = .{ .proof = .{ .ram = proof }, .scope = scope, .nonce = snapshot.root_nonce, .limits = selected.audit_limits, .borrows = 1 };
        self.definition_bytes += needed;
        self.active += 1;
        return .{ .owner = self, .io = io, .slot = index, .proof = &self.entries[index].?.proof.ram };
    }
    /// Called after App admission/drain and outside the Database gate. Cached
    /// native pins are real owners; no live borrower can be bypassed to retire.
    pub fn invalidateNative(self: *Store, io: std.Io) !void {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        for (self.entries) |slot| if (slot) |entry| {
            if (entry.proof == .disk and entry.borrows != 0) return error.Busy;
        };
        for (&self.entries) |*slot| if (slot.*) |*entry| {
            if (entry.proof != .disk or entry.phase == .pending) continue;
            self.definition_bytes -= entry.proof.definitionBytes();
            entry.proof.deinit();
            slot.* = null;
        };
    }

    /// The Application supplies a trusted atomic NativeReadHandle view and
    /// freshly authorized scope. Native source tags alone grant no custody.
    /// Raw publications acquire another exact root and require readmission.
    pub fn acquireNative(self: *Store, a: std.mem.Allocator, io: std.Io, view: *const native.NativeReadView, selected: documents.MaintainedIndex, scope: Scope, work: ?*secondary.AuditWork, physical: ?*read.Work, reservation: read.BufferReservation) !NativeBorrow {
        try secondary.validateEqualityShape(selected.equality_fields);
        try secondary.validateCompoundShape(selected.compound_fields);
        if (!equalLimits(selected.audit_limits, secondary.native_admission_limits)) return error.IndexProfileMismatch;
        const root_id = view.identity();
        if (scope.open_id == 0 or view.custodyNonce() == 0 or !std.mem.eql(u8, &scope.store_id, &root_id.incarnation)) return error.InvalidGeneration;
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        if (self.active == 4) return error.Busy;
        var vacant: ?usize = null;
        var matched: ?usize = null;
        for (&self.entries, 0..) |*slot, i| {
            if (slot.*) |*entry| {
                if (entry.phase == .pending) continue;
                if (entry.proof == .disk and equalScope(entry.scope, scope) and entry.nonce == view.custodyNonce() and std.meta.eql(entry.proof.disk.pin.identity(), root_id) and entry.proof.generation() == selected.generation and std.mem.eql(u8, entry.proof.collection(), selected.collection) and secondary.equalEqualityFields(entry.proof.equalityFields(), selected.equality_fields) and secondary.equalEqualityFields(entry.proof.compoundFields(), selected.compound_fields) and equalLimits(entry.limits, selected.audit_limits)) {
                    if (matched == null) matched = i;
                }
            } else vacant = i;
        }
        if (matched) |index| {
            // Identity, epoch, and authority already selected this slot.
            // validateRoot is the remaining fence and must fail before any
            // counter or owner changes.
            try self.entries[index].?.proof.disk.validateRoot(view);
            // Keep unborrowed proofs of this same root when their fields
            // differ. Retire every other unborrowed proof, whatever its index,
            // before the cached proof is returned. Borrowed proofs stay.
            for (&self.entries, 0..) |*slot, i| {
                if (i == index) continue;
                const entry = if (slot.*) |*found| found else continue;
                if (entry.phase == .pending or entry.borrows != 0) continue;
                if (entry.proof == .disk and std.meta.eql(entry.proof.disk.pin.identity(), root_id)) continue;
                self.definition_bytes -= entry.proof.definitionBytes();
                entry.proof.deinit();
                slot.* = null;
            }
            const chosen = &self.entries[index].?;
            chosen.borrows += 1;
            self.active += 1;
            return .{ .owner = self, .io = io, .slot = index, .proof = &chosen.proof.disk };
        }
        for (&self.entries, 0..) |*slot, i| {
            if (slot.*) |*entry| {
                if (entry.phase == .pending) continue;
                if (entry.borrows == 0) {
                    self.definition_bytes -= entry.proof.definitionBytes();
                    entry.proof.deinit();
                    slot.* = null;
                    vacant = i;
                }
            } else vacant = i;
        }
        const index = vacant orelse return error.Capacity;
        const key = try catalog.key(a, selected.collection);
        defer a.free(key);
        const key_bytes = key.len;
        const needed = preflight: {
            try reservation.reserve(reservation.context, read.value_capacity);
            defer reservation.release(reservation.context, read.value_capacity);
            var buffer: [read.value_capacity]u8 = undefined;
            const encoded = try (read.Source{ .disk = view }).getInto(key, &buffer, physical) orelse return error.SchemaNotFound;
            if (work) |w| {
                w.input_key_bytes +|= key.len;
                w.input_value_bytes +|= encoded.value.len;
            }
            break :preflight encoded.value.len +| selected.collection.len +| @sizeOf(u64) +| (2 * @sizeOf(state.Hash)) +| secondary.equalityFieldBytes(selected.equality_fields) +| secondary.equalityFieldBytes(selected.compound_fields);
        };
        if (needed > 65536 - self.definition_bytes) return error.Capacity;
        var proof = try secondary.verifyNativeGenerationConfiguredBudgetedObserved(a, view, selected.collection, selected.generation, key_bytes, work, physical, reservation, selected.configuration());
        errdefer proof.deinit();
        if (proof.definitionBytes() != needed) return error.InvalidGeneration;
        self.entries[index] = .{ .proof = .{ .disk = proof }, .scope = scope, .nonce = view.custodyNonce(), .limits = selected.audit_limits, .borrows = 1 };
        self.definition_bytes += needed;
        self.active += 1;
        return .{ .owner = self, .io = io, .slot = index, .proof = &self.entries[index].?.proof.disk };
    }
};
fn equalLimits(a: secondary.Limits, b: secondary.Limits) bool {
    return a.max_visited == b.max_visited and a.max_documents == b.max_documents and a.max_audited_key_bytes == b.max_audited_key_bytes and a.max_entries == b.max_entries and a.max_key_bytes == b.max_key_bytes;
}

fn equalScope(a: Scope, b: Scope) bool {
    return a.open_id == b.open_id and std.mem.eql(u8, &a.store_id, &b.store_id) and std.mem.eql(u8, &a.authority, &b.authority);
}

// Across all Store incarnations: a drained/reinitialized owner cannot recycle a
// consumed installation token at the same address. Exhaustion refuses trust.
var candidate_counter: std.atomic.Value(u64) = .init(0);
fn nextCandidateNonce() !u64 {
    var old = candidate_counter.load(.monotonic);
    while (true) {
        const next = std.math.add(u64, old, 1) catch return error.CandidateNonceExhausted;
        old = candidate_counter.cmpxchgWeak(old, next, .monotonic, .monotonic) orelse return next;
    }
}
