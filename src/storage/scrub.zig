//! Incremental local RLO1 scrubbing. A completed pass describes observations
//! over one immutable copy revision. It conveys no authority for repair,
//! deletion, remote custody or a later copy revision.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const rlo = @import("large_object.zig");
const arena = @import("arena.zig");

/// A separate scrub allowance. Charge every physical path visit before its
/// size probe and reserve its content bytes before reading. Repeated pages,
/// failed reads and retries consume fresh allowance. Metadata checks are
/// bounded per step and do not consume RLO1 path credit.
pub const Budget = @import("large_range.zig").Budget;

pub const Target = struct {
    key: []const u8,
    generation: u64,
    pin_id: t.Id,
    root: t.Hash,
    length: u64,
    /// Trusted local revision of this physical copy. The host must advance
    /// it before replacing, repairing or restoring any bytes in the region,
    /// even if the logical key and content address are unchanged. Hold the
    /// host's shared region guard over each step and persist its revision
    /// independently of the cursor.
    copy_revision: u64,
};

const Identity = struct {
    scope: t.Scope,
    epoch: u64,
    owner: t.Id,
    pin_id: t.Id,
    key_digest: t.Digest,
    root: t.Hash,
    generation: u64,
    copy_revision: u64,
    length: u64,

    fn fromTarget(access: tx.Access, target: Target) !Identity {
        if (target.key.len == 0 or target.key.len > t.max_key) return error.InvalidTarget;
        var digest: t.Digest = undefined;
        std.crypto.hash.Blake3.hash(target.key, &digest, .{});
        const id: Identity = .{
            .scope = access.scope,
            .epoch = access.epoch,
            .owner = access.client,
            .pin_id = target.pin_id,
            .key_digest = digest,
            .root = target.root,
            .generation = target.generation,
            .copy_revision = target.copy_revision,
            .length = target.length,
        };
        if (!id.valid()) return error.InvalidTarget;
        return id;
    }

    fn valid(id: Identity) bool {
        return id.epoch != 0 and id.generation != 0 and id.copy_revision != 0 and
            id.root[0] == 0x1e and id.root[1] == 0x20 and
            !std.mem.allEqual(u8, &id.pin_id, 0);
    }
};

/// Portable trusted-host checkpoint. RSC1, class byte (RLO1), three reserved
/// zeros, scope, epoch, owner, pin, raw BLAKE3 key digest, tagged root address,
/// key generation, copy revision, expected length, next logical byte, and a
/// BLAKE3 checksum of the preceding bytes (detects damage, proves no origin).
/// All integers are little-endian. Offsets count fully verified units only.
pub const Cursor = struct {
    const body_size = 194;
    pub const size = body_size + 32;
    const header = "RSC1\x02\x00\x00\x00";

    identity: Identity,
    offset: u64 = 0,

    pub fn encode(self: Cursor) ![size]u8 {
        const id = self.identity;
        if (!id.valid() or self.offset > id.length) return error.InvalidCursor;
        var bytes: [size]u8 = undefined;
        bytes[0..8].* = header.*;
        bytes[8..24].* = id.scope.store_id;
        bytes[24..40].* = id.scope.tenant_id;
        bytes[40..56].* = id.scope.domain_id;
        std.mem.writeInt(u64, bytes[56..64], id.epoch, .little);
        bytes[64..80].* = id.owner;
        bytes[80..96].* = id.pin_id;
        bytes[96..128].* = id.key_digest;
        bytes[128..162].* = id.root;
        std.mem.writeInt(u64, bytes[162..170], id.generation, .little);
        std.mem.writeInt(u64, bytes[170..178], id.copy_revision, .little);
        std.mem.writeInt(u64, bytes[178..186], id.length, .little);
        std.mem.writeInt(u64, bytes[186..194], self.offset, .little);
        std.crypto.hash.Blake3.hash(bytes[0..body_size], bytes[body_size..size], .{});
        return bytes;
    }

    /// Only call on a checkpoint whose provenance, integrity and current
    /// copy revision the host can establish. This format is deliberately not
    /// a receipt or authenticity proof. With untrusted or uncertain bytes,
    /// start with a null cursor instead.
    pub fn restoreTrusted(bytes: []const u8) !Cursor {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..8], header)) return error.InvalidCursor;
        var digest: [32]u8 = undefined;
        std.crypto.hash.Blake3.hash(bytes[0..body_size], &digest, .{});
        if (!std.mem.eql(u8, &digest, bytes[body_size..size])) return error.InvalidCursor;
        const result: Cursor = .{
            .identity = .{
                .scope = .{ .store_id = bytes[8..24].*, .tenant_id = bytes[24..40].*, .domain_id = bytes[40..56].* },
                .epoch = std.mem.readInt(u64, bytes[56..64], .little),
                .owner = bytes[64..80].*,
                .pin_id = bytes[80..96].*,
                .key_digest = bytes[96..128].*,
                .root = bytes[128..162].*,
                .generation = std.mem.readInt(u64, bytes[162..170], .little),
                .copy_revision = std.mem.readInt(u64, bytes[170..178], .little),
                .length = std.mem.readInt(u64, bytes[178..186], .little),
            },
            .offset = std.mem.readInt(u64, bytes[186..194], .little),
        };
        if (!result.identity.valid() or result.offset > result.identity.length) return error.InvalidCursor;
        return result;
    }
};

pub const Outcome = union(enum) {
    paused,
    verified,
    unavailable: anyerror,
    corrupt: anyerror,
};

/// Make one bounded pass step. A null cursor starts at byte zero. A changed
/// target starts over, and an EOF checkpoint never short-circuits a new pass.
/// Normal concurrent publications need no writer lock over the object walk.
pub fn step(store: *tx.Store, access: tx.Access, target: Target, cursor: *?Cursor, budget: *Budget) !Outcome {
    const id = try Identity.fromTarget(access, target);
    if (cursor.* == null or !std.meta.eql(cursor.*.?.identity, id) or cursor.*.?.offset == id.length)
        cursor.* = .{ .identity = id };
    const initial = cursor.*.?.offset;
    if (initial > id.length) return error.InvalidCursor;
    checkTarget(store, access, target) catch |err| return classify(cursor, err);
    if (budget.operations == 0 or budget.bytes == 0) return .paused;
    var reader = store.retainRangeReader(access) catch |err| return classify(cursor, err);
    defer reader.release();
    var walk: Walk = .{
        .owner = reader.owner,
        .native = rlo.ArenaSource.init(store.a, reader.source),
        .budget = budget,
        .length = target.length,
        .next = initial,
    };
    const failure: ?anyerror = blk: {
        const length = rlo.visitRange(store.a, .{ .context = &walk, .readFn = Walk.fetch }, id.root, initial, null, .{
            .context = &walk,
            .visitFn = Walk.verifiedPart,
        }) catch |err| break :blk err;
        break :blk if (length == id.length and walk.next == id.length) null else error.InvalidObjectLength;
    };
    checkTarget(store, access, target) catch |err| return classify(cursor, err);
    if (failure) |err| switch (err) {
        error.OperationBudgetExceeded, error.ByteBudgetExceeded => {
            cursor.*.?.offset = walk.next;
            return .paused;
        },
        error.InvalidCursor => {
            cursor.*.?.offset = 0;
            return err;
        },
        else => return classify(cursor, err),
    };
    cursor.*.?.offset = walk.next;
    return .verified;
}

fn classify(cursor: *?Cursor, err: anyerror) Outcome {
    return switch (err) {
        error.Corrupt,
        error.InvalidObjectLength,
        error.AddressMismatch,
        error.InvalidPage,
        error.InvalidPartSize,
        error.InvalidAddress,
        error.Redacted,
        error.NotFound,
        => blk: {
            cursor.*.?.offset = 0;
            break :blk .{ .corrupt = err };
        },
        error.BindingChanged, error.PinUnavailable, error.StaleEpoch, error.AccessDenied => blk: {
            cursor.*.?.offset = 0;
            break :blk .{ .unavailable = err };
        },
        else => .{ .unavailable = err },
    };
}

fn checkTarget(store: *tx.Store, access: tx.Access, target: Target) !void {
    const before = try store.describe(access, .{ .scope = access.scope });
    const page = try store.readAt(access, .{
        .scope = access.scope,
        .generation = before.generation,
        .keys = &.{target.key},
        .credit = 8192,
    });
    defer page.deinit(store.a);
    const pin = (try store.pin(access, target.pin_id)) orelse return error.PinUnavailable;
    if (pin.kind != .rlo1 or pin.op != .acquire or !std.meta.eql(pin.owner, access.client) or
        !std.meta.eql(pin.root, target.root)) return error.PinUnavailable;
    const after = try store.describe(access, .{ .scope = access.scope });
    if (before.generation != after.generation) return error.ConcurrentPublication;
    if (page.entries.len != 1 or !std.mem.eql(u8, page.entries[0].key, target.key)) return error.BindingChanged;
    const value = page.entries[0].value;
    if (value.generation != target.generation or !std.meta.eql(value.address, @as(?t.Hash, target.root))) return error.BindingChanged;
}

const Walk = struct {
    owner: *const arena.Arena,
    native: rlo.ArenaSource,
    budget: *Budget,
    length: u64,
    next: u64,
    first: bool = true,

    fn fetch(context: *anyopaque, address: t.Hash, buffer: []u8) !usize {
        const self: *Walk = @ptrCast(@alignCast(context));
        if (self.budget.operations == 0) return error.OperationBudgetExceeded;
        self.budget.operations -= 1;
        const size = try self.owner.looseBlobSize(address);
        if (size > buffer.len) return error.InvalidObjectLength;
        if (size > self.budget.bytes) return error.ByteBudgetExceeded;
        self.budget.bytes -= size;
        const native = self.native.source();
        const count = try native.readFn(native.context, address, buffer[0..@intCast(size)]);
        if (count != size) return error.InvalidObjectLength;
        if (self.first) {
            self.first = false;
            const root = try rlo.decode(buffer[0..count], null);
            if (root.header.length != self.length) return error.InvalidObjectLength;
            if (self.next % root.header.part_size != 0) return error.InvalidCursor;
        }
        return count;
    }

    fn verifiedPart(context: *anyopaque, offset: u64, bytes: []const u8) !void {
        const self: *Walk = @ptrCast(@alignCast(context));
        if (offset != self.next or bytes.len == 0 or bytes.len > self.length - offset) return error.InvalidObjectLength;
        self.next = offset + bytes.len;
    }
};

const prefix = "\x00rural/scrub/1/";
const Stream = [prefix.len + 32]u8;
var registrar_token: u8 = 0;
const progress_size = 8 + Cursor.size;

pub fn authorized(q: t.Commit, token: ?*const anyopaque) bool {
    if (token == @as(?*const anyopaque, &registrar_token)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}

pub const Position = struct {
    sequence: u64 = 0,
    serial: u64 = 0,
    cursor: ?Cursor = null,
};

pub const Advancement = struct {
    outcome: Outcome,
    position: Position,
    receipt: ?tx.Result = null,

    pub fn deinit(self: Advancement, a: std.mem.Allocator) void {
        if (self.receipt) |result| result.deinit(a);
    }
};

/// Store progress in the same transaction domain. Only the trusted host
/// creates this registrar. Hold the region guard and pin across advance.
/// The caller balances receipt retention against its other maintenance work.
pub const Journal = struct {
    store: *tx.Store,
    access: tx.Access,

    fn name(self: Journal, pin: t.Id) Stream {
        return prefix.* ++ self.access.client ++ pin;
    }

    /// After uncertain publication, recover this position before resuming.
    /// Terminal offsets describe past observations. A new pass starts at 0.
    pub fn position(self: Journal, pin: t.Id) !Position {
        if (!self.access.maintain) return error.AccessDenied;
        const stream = self.name(pin);
        const end = try self.store.frontier(self.access, &stream);
        if (end.sequence == 0) return .{};
        const raw = try self.store.factPayload(self.access, &stream, end.sequence, progress_size);
        defer self.store.a.free(raw);
        if (raw.len != progress_size) return error.Corrupt;
        const serial = std.mem.readInt(u64, raw[0..8], .little);
        const c = Cursor.restoreTrusted(raw[8..]) catch return error.Corrupt;
        if (serial == 0 or !std.meta.eql(c.identity.pin_id, pin) or !std.meta.eql(c.identity.owner, self.access.client) or
            !c.identity.scope.eql(self.access.scope) or c.identity.epoch != self.access.epoch) return error.Corrupt;
        return .{ .sequence = end.sequence, .serial = serial, .cursor = c };
    }

    /// No caller-provided progress bytes. A race loses the sequence compare.
    /// Leave no progress record for an error, a change of binding or an
    /// insufficient budget that did not verify a single complete unit.
    pub fn advance(self: Journal, target: Target, after: u64, serial: u64, budget: *Budget) !Advancement {
        if (!self.access.maintain or !self.access.write) return error.AccessDenied;
        const previous = try self.position(target.pin_id);
        if (previous.sequence != after) return error.ProgressChanged;
        if (serial == 0 or serial <= previous.serial) return error.SerialConflict;
        if (previous.cursor) |prior| {
            if (prior.identity.copy_revision > target.copy_revision) return error.StaleCopyRevision;
        }
        var cursor = previous.cursor;
        const outcome = try step(self.store, self.access, target, &cursor, budget);
        const result: Advancement = .{ .outcome = outcome, .position = previous };
        switch (outcome) {
            .unavailable, .corrupt => return result,
            .paused => if (cursor.?.offset == 0 or std.meta.eql(cursor, previous.cursor)) return result,
            .verified => {},
        }
        const sequence = try std.math.add(u64, after, 1);
        const stream = self.name(target.pin_id);
        var raw: [progress_size]u8 = undefined;
        std.mem.writeInt(u64, raw[0..8], serial, .little);
        raw[8..].* = try cursor.?.encode();
        const address = arena.blake3Multihash(&raw);
        var caller = self.access;
        caller.registrar = &registrar_token;
        const receipt = try self.store.commitWithReply(caller, .{
            .scope = caller.scope,
            .epoch = caller.epoch,
            .client = caller.client,
            .serial = serial,
            .expected = &.{.{ .key = target.key, .generation = target.generation, .address = target.root }},
            .facts = &.{.{ .stream = &stream, .sequence = sequence, .kind = 1, .schema = 1, .payload = address }},
            .reply = address,
        }, &raw);
        return .{ .outcome = outcome, .position = .{ .sequence = sequence, .serial = serial, .cursor = cursor }, .receipt = receipt };
    }
};
