//! Deterministic reduction of a single transaction. Live and recovery paths
//! share the reducer. Only the live path may stage new immutable objects.
const std = @import("std");
const arena = @import("arena.zig");
const media = @import("large_object.zig");
const t = @import("transaction_types.zig");
const wire = @import("transaction_wire.zig");
const outcome = @import("transaction_outcome.zig");
const r = @import("transaction_records.zig");
const bal = @import("transaction_balances.zig");
const intent = @import("transaction_intent.zig");
const Tree = @import("transaction_tree.zig").Tree;
const g = t.grants;
const A = std.mem.Allocator;

pub fn descriptor(data: *arena.Arena, a: A, hash: t.Hash, scope: t.Scope, epoch: u64, generation: u64) !r.Descriptor {
    const raw = try r.object(data, a, hash, r.desc_size);
    defer a.free(raw);
    const d = try r.Descriptor.decode(raw);
    if (!d.scope.eql(scope) or d.epoch != epoch or d.generation != generation) return error.Corrupt;
    return d;
}

pub const Change = struct {
    home_sealed: bool = false,
    head: r.Descriptor,
    hash: t.Hash,
    rows: ?[]g.Row = null,
    reply: ?[]u8 = null,
    intent_debt: u64 = 0,
    finish_debt: u64,
    pin_debt: u128 = 0,

    pub fn deinit(self: Change, a: A) void {
        if (self.rows) |rows| a.free(rows);
        if (self.reply) |bytes| a.free(bytes);
    }
};

pub const State = struct {
    home_sealed: bool = false,
    a: A,
    data: *arena.Arena,
    head: r.Descriptor,
    hash: t.Hash,
    rows: []const g.Row,
    max_replies: u64,
    verify_only: bool = false,
    import_history: ?@import("replica_evidence.zig").History = null,
    intent_debt: u64 = 0,
    // Store and recovery supply the debt of these exact validated rows.
    finish_debt: ?u64 = null,
    // Only the live writer applies this admission policy. Old committed
    // histories still use their original deterministic format rules.
    window: ?struct {
        capacity: u128,
        unbound_parts: u128,
        active_pins: u128,
    } = null,

    pub fn tree(self: State, table: r.Table) Tree {
        return .{ .arena = self.data, .root = self.head.roots[@intFromEnum(table)], .verify_only = self.verify_only };
    }

    fn set(self: *State, table: r.Table, key: []const u8, value: []const u8) !void {
        var index = self.tree(table);
        try index.put(self.a, key, value);
        self.head.roots[@intFromEnum(table)] = index.root;
    }

    fn save(self: State, bytes: []const u8) !t.Hash {
        if (!self.verify_only) return self.data.put(bytes);
        const address = arena.blake3Multihash(bytes);
        const found = try r.object(self.data, self.a, address, bytes.len);
        defer self.a.free(found);
        if (!std.mem.eql(u8, found, bytes)) return error.Corrupt;
        return address;
    }

    pub fn get(self: State, comptime T: type, comptime table: r.Table, key: []const u8) !?T {
        const raw = try self.tree(table).get(self.a, key) orelse return null;
        defer self.a.free(raw);
        return try T.decode(raw);
    }

    pub fn client(self: State, id: t.Id) !r.Client {
        return try self.get(r.Client, .clients, &id) orelse .{};
    }

    pub fn prior(self: State, id: t.Id, serial: u64, digest: t.Digest, exact: ?[]const u8) !?r.Replay {
        const c = try self.client(id);
        if (serial <= c.floor) return error.Retired;
        if (serial > c.last) return null;
        const replay = try self.get(r.Replay, .replies, &r.opKey(id, serial)) orelse return error.Corrupt;
        if (replay.generation > self.head.generation) return error.Corrupt;
        if (!std.mem.eql(u8, &digest, &replay.digest)) return error.OperationConflict;
        const saved = try r.object(self.data, self.a, replay.request, t.max_request);
        defer self.a.free(saved);
        if (!std.meta.eql(wire.digest(saved), replay.digest)) return error.Corrupt;
        if (exact) |bytes| if (!std.mem.eql(u8, saved, bytes)) return error.OperationConflict;
        return replay;
    }

    pub fn receipt(self: State, replay: r.Replay) ![]u8 {
        return r.object(self.data, self.a, replay.outcome, outcome.max_outcome);
    }

    fn verifyBlob(self: State, hash: t.Hash) !void {
        try self.data.verifyLooseBlob(hash);
    }

    fn discard(_: *anyopaque, _: u64, _: []const u8) anyerror!void {}

    fn verifyPin(self: State, p: t.Pin, owner: t.Id) !void {
        if (!std.meta.eql(p.owner, owner)) return error.AccessDenied;
        const old = try self.tree(.pins).get(self.a, &p.id);
        defer if (old) |bytes| self.a.free(bytes);
        switch (p.op) {
            .acquire => if (old != null) return error.PinConflict,
            .release => {
                var wanted = p;
                wanted.op = .acquire;
                if (old == null or !std.meta.eql(try r.parsePin(p.id, old.?), wanted)) return error.PinConflict;
            },
        }
        switch (p.kind) {
            .blob => try self.verifyBlob(p.root),
            .rlo1 => {
                var src = media.ArenaSource.init(self.a, r.source(self.data, self.data.options.max_blob_bytes));
                _ = try media.visitRange(self.a, src.source(), p.root, 0, null, .{ .context = &src, .visitFn = discard });
            },
        }
    }

    fn check(self: State, q: t.Commit) !void {
        if (q.epoch != self.head.epoch) return error.StaleEpoch;
        const c = try self.client(q.client);
        if (c.last == std.math.maxInt(u64) or q.serial != c.last + 1) return error.SerialGap;
        for (q.expected) |e| {
            const key = try self.get(r.Key, .keys, e.key) orelse r.Key{};
            if (e.generation != key.generation or !std.meta.eql(e.address, key.address)) return error.CompareFailed;
        }
        for (q.writes) |w| if (w.address) |h| try self.verifyBlob(h);
        for (q.facts, 0..) |f, i| {
            if (i == 0 or !std.mem.eql(u8, q.facts[i - 1].stream, f.stream)) {
                const end = try self.get(r.Frontier, .streams, f.stream) orelse r.Frontier{};
                if (f.sequence - 1 != end.sequence) return error.SequenceGap;
            }
            try self.verifyBlob(f.payload);
        }
        for (q.pins) |p| try self.verifyPin(p, q.client);
        try self.verifyBlob(q.reply);
    }

    fn applyFacts(self: *State, facts: []const t.Fact) !void {
        var buf: [1 + t.max_stream + 8]u8 = undefined;
        var end: r.Frontier = .{};
        for (facts, 0..) |f, i| {
            if (i == 0 or !std.mem.eql(u8, facts[i - 1].stream, f.stream))
                end = try self.get(r.Frontier, .streams, f.stream) orelse .{};
            const k = r.factKey(&buf, f.stream, f.sequence);
            const bytes = r.factBytes(f, end.hash);
            try self.set(.facts, k, &bytes);
            end = .{ .sequence = f.sequence, .hash = r.factHash(self.head.scope, self.head.epoch, k, &bytes) };
            if (i + 1 == facts.len or !std.mem.eql(u8, facts[i + 1].stream, f.stream))
                try self.set(.streams, f.stream, &end.encode());
        }
    }

    fn commit(self: *State, q: t.Commit, canonical: []const u8, result: *Change) !void {
        try self.check(q);
        try @import("replica_evidence.zig").validate(self.*, q);
        result.intent_debt = try intent.validate(self.*, q, canonical);
        if (q.allocations.len != 0) result.rows = g.reduce(self.a, q.scope, self.rows, q.allocations) catch |err| switch (err) {
            error.Closed => return error.AllocationClosed,
            else => return err,
        };
        if (result.rows) |rows| result.finish_debt = try bal.finishDebt(rows);
        const debt = try std.math.add(u64, result.finish_debt, result.intent_debt);
        if (debt >= self.max_replies or self.head.live_replies >= self.max_replies - debt) return error.ReplayFull;
        if (self.window) |limit| {
            // Pin ownership, exact release and uniqueness have been checked.
            // Refuse exhaustion before writing *any* successor page or reply.
            var pins = limit.active_pins;
            for (q.pins) |item| {
                if (item.kind != .rlo1) continue;
                switch (item.op) {
                    .acquire => pins += 1,
                    .release => pins = std.math.sub(u128, pins, 1) catch return error.Corrupt,
                }
            }
            const used = limit.unbound_parts + pins + self.head.live_replies + 1 + debt + @as(u128, @intFromBool(result.home_sealed));
            if (used > limit.capacity) return error.ReplayFull;
            result.pin_debt = pins;
        }
        self.head.live_replies += 1;
        self.head.client = q.client;
        self.head.serial = q.serial;
        result.reply = try outcome.encode(self.a, q, self.head.digest, self.head.generation);
        self.head.outcome = try self.save(result.reply.?);
        var i: usize = 0;
        for (q.writes) |w| {
            // The wire codec checked the sorted subset relation.
            while (!std.mem.eql(u8, q.expected[i].key, w.key)) i += 1;
            const key = r.Key{ .generation = try std.math.add(u64, q.expected[i].generation, 1), .address = w.address };
            try self.set(.keys, w.key, &key.encode());
        }
        try self.applyFacts(q.facts);
        for (q.pins) |p| try self.set(.pins, &p.id, &r.pinBytes(p));
        if (result.rows) |rows| {
            var grants = self.tree(.allocations);
            try bal.persist(self.a, &grants, self.rows, rows);
            self.head.roots[@intFromEnum(r.Table.allocations)] = grants.root;
        }
        const replay = r.Replay{ .digest = self.head.digest, .generation = self.head.generation, .request = self.head.request.?, .outcome = self.head.outcome.? };
        try self.set(.replies, &r.opKey(q.client, q.serial), &replay.encode());
        var c = try self.client(q.client);
        c.last = q.serial;
        try self.set(.clients, &q.client, &c.encode());
    }

    fn retire(self: *State, q: t.Retire) !void {
        var c = try self.client(q.client);
        if (q.expected_floor != c.floor or q.through <= c.floor or q.through > c.last) return error.FloorConflict;
        if (self.head.live_replies < q.through - c.floor) return error.Corrupt;
        var n = c.floor;
        while (n < q.through) {
            n += 1;
            const replay = try self.get(r.Replay, .replies, &r.opKey(q.client, n)) orelse return error.Corrupt;
            var region = std.heap.ArenaAllocator.init(self.a);
            defer region.deinit();
            const raw = try r.object(self.data, region.allocator(), replay.request, t.max_request);
            const saved = try wire.decode(region.allocator(), raw);
            if (saved != .commit or !saved.commit.scope.eql(q.scope) or !std.meta.eql(saved.commit.client, q.client) or
                saved.commit.serial != n or !std.meta.eql(wire.digest(raw), replay.digest)) return error.Corrupt;
            const receipt_bytes = try r.object(self.data, region.allocator(), replay.outcome, outcome.max_outcome);
            outcome.verify(receipt_bytes, saved.commit, replay.digest, replay.generation) catch return error.Corrupt;
            if (try bal.pending(self.rows, q.scope, saved.commit.allocations)) return error.Pending;
        }
        self.head.live_replies -= q.through - c.floor;
        c.floor = q.through;
        self.head.client = q.client;
        self.head.serial = c.floor;
        try self.set(.clients, &q.client, &c.encode());
    }

    /// The caller validates the canonical request before reduction, including
    /// on replay. A rejected change owns no active root, even after staging.
    pub fn reduce(self: State, request: t.Request, bytes: []const u8) !Change {
        return self.reduceRequest(request, bytes, null);
    }

    /// The observed descriptor was read and authenticated at `address`.
    /// Read and authenticate its request once, then compare the independently
    /// reduced descriptor and address while verifying every generated page.
    pub fn verifySuccessor(self: State, observed: r.Descriptor, address: t.Hash) !Change {
        if (!self.verify_only or !std.meta.eql(observed.previous, @as(?t.Hash, self.hash))) return error.Corrupt;
        const request_address = observed.request orelse return error.Corrupt;
        var region = std.heap.ArenaAllocator.init(self.a);
        defer region.deinit();
        const bytes = try r.object(self.data, region.allocator(), request_address, t.max_request);
        const request = try wire.decode(region.allocator(), bytes);
        const result = try self.reduceRequest(request, bytes, request_address);
        errdefer result.deinit(self.a);
        if (!std.meta.eql(result.hash, address) or !std.meta.eql(result.head, observed)) return error.Corrupt;
        return result;
    }

    fn reduceRequest(self: State, request: t.Request, bytes: []const u8, authenticated_request: ?t.Hash) !Change {
        if (!request.scope().eql(self.head.scope)) return error.AccessDenied;
        var next = self;
        next.head = .{
            .scope = self.head.scope,
            .epoch = self.head.epoch,
            .generation = try std.math.add(u64, self.head.generation, 1),
            .previous = self.hash,
            .op = std.meta.activeTag(request),
            .digest = wire.digest(bytes),
            .request = authenticated_request orelse arena.blake3Multihash(bytes),
            .live_replies = self.head.live_replies,
            .roots = self.head.roots,
        };
        var result: Change = .{
            .head = undefined,
            .hash = undefined,
            .intent_debt = self.intent_debt,
            .finish_debt = self.finish_debt orelse try bal.finishDebt(self.rows),
        };
        errdefer result.deinit(self.a);
        result.home_sealed = try @import("register_handover.zig").reduce(self, request);
        switch (request) {
            .commit => |q| try next.commit(q, bytes, &result),
            .retire => |q| try next.retire(q),
            .checkpoint => |q| {
                if (q.generation != self.head.generation) return error.StaleGeneration;
                for (q.floors) |floor| {
                    const info = try self.client(floor.client);
                    if (info.last == 0 or info.floor != floor.through) return error.FloorConflict;
                }
            },
            else => return error.Malformed,
        }
        // A cooperative seal cannot consume the last available outcome.
        // Retiring a receipt would change the very cut offered to the peer.
        if (result.home_sealed and next.head.live_replies >= self.max_replies - result.intent_debt - result.finish_debt)
            return error.ReplayFull;
        if (authenticated_request == null and !std.meta.eql(try self.save(bytes), next.head.request.?)) return error.Corrupt;
        try next.set(.history, &r.seqKey(self.head.generation), &self.hash);
        result.head = next.head;
        const descriptor_bytes = next.head.encode();
        result.hash = if (authenticated_request != null) arena.blake3Multihash(&descriptor_bytes) else try next.save(&descriptor_bytes);
        return result;
    }

    pub fn history(self: State, n: u64) !t.Hash {
        if (n == self.head.generation) return self.hash;
        if (n > self.head.generation) return error.GenerationUnavailable;
        const raw = try self.tree(.history).get(self.a, &r.seqKey(n)) orelse return error.Corrupt;
        defer self.a.free(raw);
        if (raw.len != 34) return error.Corrupt;
        return r.valid(raw[0..34].*);
    }
};
