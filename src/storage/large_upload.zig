//! Resumable RLO1 staging for a dedicated, trusted upload host. The host
//! owns this transaction domain and its byte grant. It mediates every raw
//! operation, authenticates the source revision on each call and retains all
//! parts until reachability-based collection is qualified.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const r = @import("transaction_records.zig");
const arena = @import("arena.zig");
const media = @import("large_object.zig");
const Blake3 = std.crypto.hash.Blake3;

const prefix = "\x00rural/upload/1/";
var registrar_token: u8 = 0;

pub fn authorized(q: t.Commit, token: ?*const anyopaque) bool {
    if (token == @as(?*const anyopaque, &registrar_token)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}
const Key = [prefix.len + 17]u8;
const PartKey = [prefix.len + 25]u8;
pub const record_size = 4 + 48 + 8 + 16 + 65 + 16 + 16 + 32 + 8 + 8 + 4 + 32 + 1;
const head_prefix = prefix ++ "h";

fn headKey(id: t.Id) Key {
    return head_prefix.* ++ id;
}

const Staging = struct {
    generation: u64,
    pin: t.Pin,
    grant: [65]u8,
    parent: t.Id,
    result_pin: t.Id,
    quantity: u64,
    parts: u64,
};

fn stagingAt(state: anytype, id: t.Id) !?Staging {
    const head = (try state.get(r.Key, .keys, &headKey(id))) orelse return null;
    const raw_pin = (try state.tree(.pins).get(state.a, &id)) orelse return error.Corrupt;
    defer state.a.free(raw_pin);
    const pin = try r.parsePin(id, raw_pin);
    if (pin.kind != .blob) return error.Corrupt;
    switch (head.generation) {
        1 => if (pin.op != .acquire or !std.meta.eql(head.address, @as(?t.Hash, pin.root))) return error.Corrupt,
        2 => if (pin.op != .release) return error.Corrupt,
        else => return error.Corrupt,
    }
    const descriptor = r.object(state.data, state.a, pin.root, record_size) catch |err| switch (err) {
        error.NotFound => return error.Corrupt,
        else => return err,
    };
    defer state.a.free(descriptor);
    const scope = state.head.scope;
    if (descriptor.len != record_size or
        !std.mem.eql(u8, descriptor[0..52], &("RUP1".* ++ scope.store_id ++ scope.tenant_id ++ scope.domain_id)) or
        r.read(descriptor[52..60]) != state.head.epoch or
        !std.meta.eql(descriptor[60..76].*, pin.owner) or !std.meta.eql(descriptor[125..141].*, id))
        return error.Corrupt;

    return .{
        .generation = head.generation,
        .pin = pin,
        .grant = descriptor[76..141].*,
        .parent = descriptor[141..157].*,
        .result_pin = descriptor[157..173].*,
        .quantity = @max(1, r.read(descriptor[213..221])),
        .parts = try partCount(descriptor),
    };
}

fn partCount(bytes: []const u8) !u64 {
    if (bytes.len != record_size or !std.mem.eql(u8, bytes[0..4], "RUP1")) return error.Corrupt;
    const length = r.read(bytes[213..221]);
    const size = std.mem.readInt(u32, bytes[221..225], .little);
    _ = media.rootLevel(size, length) catch return error.Corrupt;
    return if (length == 0) 0 else (length - 1) / size + 1;
}

// Exact number of unbound parts. Visit only existing keys for this upload,
// even if an old descriptor advertises a very large sparse object.
fn countMissing(state: anytype, staging: Staging) !u64 {
    const Scan = struct {
        stem: Key,
        total: u64,
        left: u64,

        fn visit(self: *@This(), key: []const u8, value: []const u8) anyerror!bool {
            if (!std.mem.startsWith(u8, key, &self.stem)) return false;
            if (key.len != @sizeOf(PartKey) or self.left == 0 or
                std.mem.readInt(u64, key[self.stem.len..][0..8], .big) >= self.total) return error.Corrupt;
            const row = try r.Key.decode(value);
            if (row.generation != 1 or row.address == null) return error.Corrupt;
            self.left -= 1;
            return true;
        }
    };
    var scan: Scan = .{ .stem = prefix.* ++ "p".* ++ staging.pin.id, .total = staging.parts, .left = staging.parts };
    try state.tree(.keys).walk(state.a, &scan.stem, &scan, Scan.visit);
    return scan.left;
}

/// Derive admission from the verified current cut, never from a client hint
/// or a checkpoint counter. A staging hold can only close with its head.
/// The extra width accommodates older stores with many large sparse holds.
pub fn pendingParts(state: anytype) !u128 {
    var total: u128 = 0;
    for (state.rows) |row| {
        if (row.kind != .direct or row.status != .open) continue;
        const staging = (try stagingAt(state, row.reservation_id)) orelse continue;
        if (!std.meta.eql(staging.grant, r.grantKey(row.resource, row.reservation_id))) continue;
        if (staging.generation != 1 or staging.quantity != row.initial) return error.Corrupt;
        total += try countMissing(state, staging);
    }
    return total;
}

/// Called under the writer lock after authorization and exact retry lookup.
/// Only the private registrar can write these keys. A proposed change takes
/// effect only if the ordinary reducer validates it and publication succeeds.
pub fn nextPending(store: *tx.Store, state: anytype, q: t.Commit, payload: ?[]const u8) !u128 {
    const pending = store.part_debt;
    if (q.writes.len != 1) return pending;
    const w = q.writes[0];
    if (!std.mem.startsWith(u8, w.key, prefix)) return pending;
    if (w.key.len == @sizeOf(PartKey) and w.key[prefix.len] == 'p') {
        // The generation-zero precondition rules out a second credit for
        // an already bound index. Let the reducer report a stale attempt.
        return pending -| 1;
    }
    if (w.key.len != @sizeOf(Key) or w.key[prefix.len] != 'h' or q.expected.len != 1)
        return error.AccessDenied;
    if (q.expected[0].generation == 0) {
        const parts = try partCount(payload orelse return error.AccessDenied);
        // A direct hold adds two grant outcomes, plus Begin's own reply.
        // Refuse before consuming any immutable staging quota.
        const required = pending + store.pin_debt + store.head.live_replies + store.finish_debt + store.intent_debt + parts + 3;
        if (required > store.config.max_replies) return error.ReplayFull;
        return pending + parts;
    }
    // A verified Finish has every part. Only Cancel can leave gaps.
    if (w.address != null) return pending;
    const stage = try stagingAt(state, w.key[head_prefix.len..][0..16].*) orelse return pending;
    if (stage.generation != 1) return pending;
    return std.math.sub(u128, pending, try countMissing(state, stage)) catch return error.Corrupt;
}

fn validateTerminal(q: t.Commit, staging: Staging) !void {
    if (staging.generation != 1 or !std.meta.eql(q.client, staging.pin.owner) or
        q.expected.len != 1 or q.writes.len != 1 or q.facts.len != 1 or q.allocations.len != 1)
        return error.AccessDenied;

    const name = headKey(staging.pin.id);
    const expected = q.expected[0];
    const write = q.writes[0];
    const fact = q.facts[0];
    const root = write.address;
    const reply = root orelse staging.pin.root;
    if (!std.mem.eql(u8, expected.key, &name) or expected.generation != 1 or
        !std.meta.eql(expected.address, @as(?t.Hash, staging.pin.root)) or
        !std.mem.eql(u8, write.key, &name) or !std.mem.eql(u8, fact.stream, &name) or
        fact.sequence != 2 or fact.schema != 1 or fact.kind != @as(u16, if (root == null) 3 else 2) or
        !std.meta.eql(fact.payload, reply) or !std.meta.eql(q.reply, reply))
        return error.AccessDenied;

    const op = q.allocations[0];
    if (op.operation != .return_unused or op.previous_generation != 1 or op.quantity != staging.quantity or
        !std.meta.eql(r.grantKey(op.resource, op.reservation_id), staging.grant) or
        !std.meta.eql(op.parent_reservation_id, @as(?t.Id, staging.parent)))
        return error.AccessDenied;

    var release = staging.pin;
    release.op = .release;
    if (root) |address| {
        if (q.pins.len != 2) return error.AccessDenied;
        const result: t.Pin = .{ .id = staging.result_pin, .kind = .rlo1, .root = address, .owner = staging.pin.owner, .op = .acquire };
        const release_first = std.mem.order(u8, &release.id, &result.id) == .lt;
        if (!std.meta.eql(q.pins[0], if (release_first) release else result) or
            !std.meta.eql(q.pins[1], if (release_first) result else release)) return error.AccessDenied;
    } else if (q.pins.len != 1 or !std.meta.eql(q.pins[0], release)) return error.AccessDenied;
}

/// The durable upload head binds the staging pin and the exact grant key.
/// Apply this check on both admission and recovery; only the full terminal
/// transition may update that head or release either staging obligation.
/// Return true only for the complete, non-publishing cancellation.
pub fn validateMutations(state: anytype, q: t.Commit) !bool {
    for (q.writes) |w| {
        if (w.key.len != @sizeOf(Key) or !std.mem.startsWith(u8, w.key, head_prefix)) continue;
        if (try stagingAt(state, w.key[head_prefix.len..][0..16].*)) |staging| {
            try validateTerminal(q, staging);
            return w.address == null;
        }
    }
    for (q.allocations) |op| {
        if (try stagingAt(state, op.reservation_id)) |staging| {
            if (std.meta.eql(r.grantKey(op.resource, op.reservation_id), staging.grant)) return error.AccessDenied;
        }
    }
    for (q.pins) |pin| {
        if (try stagingAt(state, pin.id)) |staging| {
            if (pin.kind == staging.pin.kind and std.meta.eql(pin.owner, staging.pin.owner) and
                std.meta.eql(pin.root, staging.pin.root)) return error.AccessDenied;
        }
    }
    return false;
}

pub const Class = enum(u8) { file = 1, media = 2, model = 3 };
pub const Source = struct { identity: t.Digest, revision: u64 };
pub const Spec = struct {
    id: t.Id,
    result_pin: t.Id,
    source: Source,
    length: u64,
    part_size: u32,
    raw_blake3: t.Digest,
    class: Class,
    resource: g.ResourceKey,
    parent: t.Id,

    pub fn count(self: Spec) u64 {
        return if (self.length == 0) 0 else (self.length - 1) / self.part_size + 1;
    }

    fn partLength(self: Spec, index: u64) !u32 {
        if (index >= self.count()) return error.InvalidPart;
        return @intCast(@min(self.part_size, self.length - index * self.part_size));
    }
};

pub const Interval = struct { first: u64, end: u64 };
pub const Cursor = [48]u8;
pub const Page = struct {
    intervals: []const Interval,
    next: ?Cursor,
    generation: u64,
};
pub const Completion = struct { root: t.Hash, receipt: tx.Result };
pub const Part = struct {
    address: t.Hash,
    /// A duplicate with a fresh unused serial returns the existing binding.
    /// No new serial is consumed in that case.
    receipt: ?tx.Result,
};

pub const Upload = struct {
    store: *tx.Store,
    access: tx.Access,
    spec: Spec,

    fn submit(self: Upload, q: t.Commit, payload_bytes: ?[]const u8) !tx.Result {
        var caller = self.access;
        caller.registrar = &registrar_token;
        if (payload_bytes) |bytes| return self.store.commitWithReply(caller, q, bytes);
        return self.store.commit(caller, q);
    }

    fn check(self: Upload, observed: Source) !void {
        if (!self.access.maintain or !self.access.write or !self.access.read) return error.AccessDenied;
        if (!std.meta.eql(observed, self.spec.source)) return error.SourceChanged;
        if (observed.revision == 0 or std.meta.eql(self.spec.id, self.spec.result_pin) or
            std.meta.eql(self.spec.id, self.spec.parent)) return error.InvalidUpload;
        _ = try media.rootLevel(self.spec.part_size, self.spec.length);
    }

    fn record(self: Upload) [record_size]u8 {
        const s = self.spec;
        const scope = self.access.scope;
        var b: [record_size]u8 = undefined;
        b[0..52].* = "RUP1".* ++ scope.store_id ++ scope.tenant_id ++ scope.domain_id;
        r.number(b[52..], self.access.epoch);
        b[60..76].* = self.access.client;
        b[76..141].* = r.grantKey(s.resource, s.id);
        b[141..173].* = s.parent ++ s.result_pin;
        b[173..205].* = s.source.identity;
        r.number(b[205..], s.source.revision);
        r.number(b[213..], s.length);
        std.mem.writeInt(u32, b[221..225], s.part_size, .little);
        b[225..257].* = s.raw_blake3;
        b[257] = @intFromEnum(s.class);
        return b;
    }

    fn descriptor(self: Upload) t.Hash {
        return arena.blake3Multihash(&self.record());
    }
    fn head(self: Upload) Key {
        return headKey(self.spec.id);
    }
    fn parts(self: Upload) Key {
        return prefix.* ++ "p".* ++ self.spec.id;
    }
    fn key(self: Upload, index: u64) PartKey {
        return self.parts() ++ r.seqKey(index);
    }
    fn staging(self: Upload, op: t.PinOp) t.Pin {
        return .{ .id = self.spec.id, .kind = .blob, .root = self.descriptor(), .owner = self.access.client, .op = op };
    }
    fn quota(self: Upload, op: g.Operation, generation: u64) g.Allocation {
        return .{ .scope = self.access.scope, .resource = self.spec.resource, .parent_reservation_id = self.spec.parent, .reservation_id = self.spec.id, .operation = op, .previous_generation = generation, .quantity = @max(1, self.spec.length) };
    }
    fn request(self: Upload, serial: u64, reply: t.Hash) t.Commit {
        return .{ .scope = self.access.scope, .epoch = self.access.epoch, .client = self.access.client, .serial = serial, .reply = reply };
    }
    fn fact(address: t.Hash, name: []const u8, sequence: u64, kind: u16) t.Fact {
        return .{ .stream = name, .sequence = sequence, .kind = kind, .schema = 1, .payload = address };
    }
    fn position(self: Upload) !u64 {
        return (try self.store.describe(self.access, .{ .scope = self.access.scope })).generation;
    }
    fn read(self: Upload, at: u64, name: []const u8) !r.Key {
        const page = try self.store.readAt(self.access, .{ .scope = self.access.scope, .generation = at, .keys = &.{name}, .credit = 512 });
        defer page.deinit(self.store.a);
        if (page.entries.len != 1) return error.Corrupt;
        return page.entries[0].value;
    }
    fn checkActive(self: Upload, at: u64) !void {
        const row = try self.read(at, &self.head());
        if (row.generation == 0) return error.UploadMissing;
        if (row.generation != 1) return error.UploadClosed;
        if (row.address == null or !std.meta.eql(row.address.?, self.descriptor())) return error.SourceChanged;
    }

    /// Retain the supplied spec and original serial outside the store until
    /// resolved. A fresh upload always uses a fresh ID, even after Cancel.
    pub fn begin(self: Upload, observed: Source, serial: u64, parent_generation: u64) !tx.Result {
        try self.check(observed);
        const name = self.head();
        const descriptor_bytes = self.record();
        const address = arena.blake3Multihash(&descriptor_bytes);
        var q = self.request(serial, address);
        q.expected = &.{.{ .key = &name, .generation = 0 }};
        q.writes = &.{.{ .key = &name, .address = address }};
        q.pins = &.{self.staging(.acquire)};
        q.facts = &.{fact(address, &name, 1, 1)};
        q.allocations = &.{self.quota(.reserve, parent_generation)};
        return self.submit(q, &descriptor_bytes);
    }

    fn payload(self: Upload, index: u64, hash: t.Hash) ![]u8 {
        const len = try self.spec.partLength(index);
        const bytes = try self.store.boundPayload(self.access, &self.key(index), 1, hash, len);
        errdefer self.store.a.free(bytes);
        if (bytes.len != len) return error.Corrupt;
        return bytes;
    }

    /// Expected is supplied independently by the authenticated source.
    pub fn writePart(self: Upload, observed: Source, serial: u64, index: u64, expected: t.Hash, bytes: []const u8) !Part {
        try self.check(observed);
        if (bytes.len != try self.spec.partLength(index)) return error.InvalidLength;
        if (!std.meta.eql(arena.blake3Multihash(bytes), expected)) return error.AddressMismatch;
        const at = try self.position();
        const name = self.head();
        const descriptor_address = self.descriptor();
        const head_row = try self.read(at, &name);
        switch (head_row.generation) {
            0 => return error.UploadMissing,
            1 => if (!std.meta.eql(head_row.address, @as(?t.Hash, descriptor_address))) return error.SourceChanged,
            2 => {
                const prior = (try self.store.pin(self.access, self.spec.id)) orelse return error.Corrupt;
                if (!std.meta.eql(prior, self.staging(.release))) return error.SourceChanged;
            },
            else => return error.Corrupt,
        }
        const part = self.key(index);
        var q = self.request(serial, expected);
        q.expected = &.{ .{ .key = &name, .generation = 1, .address = descriptor_address }, .{ .key = &part, .generation = 0 } };
        q.writes = &.{.{ .key = &part, .address = expected }};
        const existing = try self.read(at, &part);
        if (existing.generation != 0) {
            if (existing.generation != 1 or existing.address == null or !std.meta.eql(existing.address.?, expected)) return error.PartConflict;
            const verified = try self.payload(index, expected);
            defer self.store.a.free(verified);
            const raw = try tx.wire.encode(self.store.a, .{ .commit = q });
            defer self.store.a.free(raw);
            const saved = try self.store.resolve(self.access, .{ .scope = q.scope, .client = q.client, .serial = serial, .digest = tx.wire.digest(raw) });
            if (saved == null) {
                if (head_row.generation == 2) return error.UploadClosed;
                try self.store.checkUnusedSerial(self.access, serial);
            }
            return .{ .address = expected, .receipt = saved };
        }
        if (head_row.generation == 2) return error.UploadClosed;
        return .{ .address = expected, .receipt = try self.submit(q, bytes) };
    }

    fn cursor(self: Upload, at: u64, next: u64) Cursor {
        var c: Cursor = undefined;
        r.number(c[0..], at);
        r.number(c[8..], next);
        var h = Blake3.init(.{});
        h.update("RUP1 missing");
        h.update(&self.descriptor());
        h.update(c[0..16]);
        h.final(c[16..48]);
        return c;
    }

    /// Fixed 64-byte envelope including the optional opaque continuation,
    /// plus 16 bytes per interval. At most max_visits part reads per call.
    /// Cursor integrity is for mix-up detection. It never grants access.
    pub fn missing(self: Upload, observed: Source, after: ?Cursor, storage: []Interval, credit: u32, max_visits: u32) !Page {
        try self.check(observed);
        if (credit < 80 or storage.len == 0 or max_visits == 0) return error.CreditTooSmall;
        const capacity = @min(storage.len, (credit - 64) / 16);
        const now = try self.position();
        try self.checkActive(now);
        const at = if (after) |c| r.read(&c) else now;
        var pos = if (after) |c| r.read(c[8..]) else 0;
        const total = self.spec.count();
        if (after) |c| {
            if (at > now or pos >= total or !std.meta.eql(c, self.cursor(at, pos))) return error.InvalidCursor;
            try self.checkActive(at);
        }
        var used: usize = 0;
        var visits: u32 = 0;
        const stem = self.parts();
        while (pos < total and visits < max_visits and used < capacity) {
            const prior = self.key(pos -| 1);
            const page = try self.store.readAt(self.access, .{
                .scope = self.access.scope,
                .generation = at,
                .prefix = &stem,
                .cursor = if (pos == 0) null else &prior,
                .credit = 4096,
            });
            defer page.deinit(self.store.a);
            for (page.entries) |entry| {
                if (entry.key.len != @sizeOf(PartKey) or !std.mem.startsWith(u8, entry.key, &stem) or
                    entry.value.generation != 1 or entry.value.address == null) return error.Corrupt;
                const index = std.mem.readInt(u64, entry.key[stem.len..][0..8], .big);
                if (index >= total or index < pos) return error.Corrupt;
                const bytes = try self.payload(index, entry.value.address.?);
                self.store.a.free(bytes);
                visits += 1;
                if (index > pos) {
                    storage[used] = .{ .first = pos, .end = index };
                    used += 1;
                }
                pos = index + 1;
                if (used == capacity or visits == max_visits) break;
            }
            if (page.next == null and pos < total and used < capacity and visits < max_visits) {
                storage[used] = .{ .first = pos, .end = total };
                used += 1;
                pos = total;
            }
            if (page.entries.len == 0 and page.next != null) return error.Corrupt;
        }
        return .{ .intervals = storage[0..used], .next = if (pos < total) self.cursor(at, pos) else null, .generation = at };
    }

    const Builder = struct {
        upload: Upload,
        at: u64,
        next: u64 = 0,
        digest: Blake3 = Blake3.init(.{}),

        // Depth decreases from the canonical root level. The stack holds
        // only one path of descriptors. Never buffer the whole object.
        fn build(self: *Builder, level: u8, len: u64, place: media.Position) anyerror!t.Hash {
            const u = self.upload;
            const size = u.spec.part_size;
            var span: u64 = size;
            for (0..level) |_| span = try std.math.mul(u64, span, media.fanout);
            var remaining = len;
            var children: [media.fanout]t.Hash = undefined;
            var used: usize = 0;
            while (remaining > 0) {
                const child_len = @min(span, remaining);
                if (used == children.len) return error.InvalidPage;
                if (level != 0) {
                    children[used] = try self.build(level - 1, child_len, .nonroot);
                } else {
                    const row = try u.read(self.at, &u.key(self.next));
                    const address = row.address orelse return error.IncompleteUpload;
                    if (row.generation != 1) return error.Corrupt;
                    const bytes = try u.payload(self.next, address);
                    defer u.store.a.free(bytes);
                    if (bytes.len != child_len) return error.InvalidLength;
                    self.digest.update(bytes);
                    self.next += 1;
                    children[used] = address;
                }
                used += 1;
                remaining -= child_len;
            }
            var buf: [media.max_page_bytes]u8 = undefined;
            const raw = try media.encode(&buf, .{ .level = level, .part_size = size, .length = len }, children[0..used], place);
            return u.store.stage(u.access, raw);
        }
    };

    fn terminal(self: Upload, serial: u64, root: ?t.Hash) !tx.Result {
        const name = self.head();
        const reply = root orelse self.descriptor();
        var q = self.request(serial, reply);
        q.expected = &.{.{ .key = &name, .generation = 1, .address = self.descriptor() }};
        q.writes = &.{.{ .key = &name, .address = root }};
        var pins = [_]t.Pin{ self.staging(.release), undefined };
        if (root) |address| {
            pins[1] = .{ .id = self.spec.result_pin, .kind = .rlo1, .root = address, .owner = self.access.client, .op = .acquire };
            if (std.mem.order(u8, &pins[0].id, &pins[1].id) == .gt) std.mem.swap(t.Pin, &pins[0], &pins[1]);
        }
        q.pins = pins[0..if (root == null) @as(usize, 1) else 2];
        q.facts = &.{fact(reply, &name, 2, if (root == null) 3 else 2)};
        q.allocations = &.{self.quota(.return_unused, 1)};
        return self.submit(q, null);
    }

    /// Finishing never updates a mutable public name. That is a subsequent
    /// independent CAS of the verified version, subject to publication policy.
    pub fn finish(self: Upload, observed: Source, serial: u64) !Completion {
        return self.complete(observed, serial, null);
    }

    /// A peer copy must be the exact authorized representation, even if a
    /// different tree could have the same digest of its logical bytes.
    pub fn finishExpected(self: Upload, observed: Source, serial: u64, expected: t.Hash) !Completion {
        return self.complete(observed, serial, expected);
    }

    fn complete(self: Upload, observed: Source, serial: u64, expected: ?t.Hash) !Completion {
        try self.check(observed);
        const at = try self.position();
        const head_row = try self.read(at, &self.head());
        if (head_row.generation == 2) {
            const root = head_row.address orelse return error.UploadClosed;
            if (expected) |want| if (!std.meta.eql(root, want)) return error.RootMismatch;
            return .{ .root = root, .receipt = try self.terminal(serial, root) };
        }
        try self.checkActive(at);
        var builder = Builder{ .upload = self, .at = at };
        const level = try media.rootLevel(self.spec.part_size, self.spec.length);
        const root = try builder.build(level, self.spec.length, .root);
        var hash: t.Digest = undefined;
        builder.digest.final(&hash);
        if (!std.meta.eql(hash, self.spec.raw_blake3) or builder.next != self.spec.count()) return error.ContentMismatch;
        if (expected) |want| if (!std.meta.eql(root, want)) return error.RootMismatch;
        return .{ .root = root, .receipt = try self.terminal(serial, root) };
    }

    /// Read-only proof of a completed upload under this exact descriptor.
    /// Never finish on behalf of a status probe. A terminal head by itself
    /// cannot bind the source generation, digest and result pin to Begin.
    pub fn requirePublished(self: Upload, observed: Source, root: t.Hash) !void {
        try self.check(observed);
        const name = self.head();
        const row = try self.read(try self.position(), &name);
        if (row.generation != 2) return error.IncompleteUpload;
        if (!std.meta.eql(row.address orelse return error.UploadClosed, root)) return error.RootMismatch;
        const first = try self.store.fact(self.access, &name, 1) orelse return error.Corrupt;
        const last = try self.store.fact(self.access, &name, 2) orelse return error.Corrupt;
        if (first.kind != 1 or first.schema != 1 or last.kind != 2 or last.schema != 1 or
            !std.meta.eql(last.payload, root)) return error.Corrupt;
        if (!std.meta.eql(first.payload, self.descriptor())) return error.SourceChanged;
        const record_bytes = try self.store.factPayload(self.access, &name, 1, record_size);
        defer self.store.a.free(record_bytes);
        if (!std.mem.eql(u8, record_bytes, &self.record())) return error.SourceChanged;
    }

    pub fn cancel(self: Upload, observed: Source, serial: u64) !tx.Result {
        try self.check(observed);
        return self.terminal(serial, null);
    }
};
