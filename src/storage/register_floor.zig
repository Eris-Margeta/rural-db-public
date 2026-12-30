//! RU-17 rollback evidence for one enrolled projection. This store has its
//! own owner, capability and durable history. The host must protect it
//! independently of the projection, including against cloning and rollback.
//! Its records are lower bounds only. They never authorize data access.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const r = @import("transaction_records.zig");
const arena = @import("arena.zig");
const Reader = @import("store_payload.zig").Reader;
const p = @import("register_projection.zig");
const Floor = p.Floor;

const prefix = "\x00rural/register-floor/1/";
const key = prefix ++ "head";
const magic = "RURFLR01";
const identity_size = 3 * 16 + 8 + 34 + 32 + 8;
const size = magic.len + 16 + identity_size * 2 + 16 + 16 + 32 + 8 + 8 + 34;
var permit: u8 = 0;

pub fn authorized(q: t.Commit, token: ?*const anyopaque) bool {
    if (token == @as(?*const anyopaque, &permit)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}

fn le(value: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    r.number(&bytes, value);
    return bytes;
}

fn identity(value: tx.writer.Identity) [identity_size]u8 {
    return value.scope.store_id ++ value.scope.tenant_id ++ value.scope.domain_id ++
        le(value.epoch) ++ value.genesis ++ value.authority ++ le(value.max_replies);
}

fn takeIdentity(input: *Reader) !tx.writer.Identity {
    return .{
        .scope = .{ .store_id = (try input.id()).*, .tenant_id = (try input.id()).*, .domain_id = (try input.id()).* },
        .epoch = try input.int(u64),
        .genesis = (try input.hash()).*,
        .authority = (try input.take(32))[0..32].*,
        .max_replies = try input.int(u64),
    };
}

fn encode(client: t.Id, floor: Floor) ![size]u8 {
    try floor.validate();
    const absent: t.Hash = @splat(0);
    return magic.* ++ client ++ identity(floor.control) ++ floor.client ++ floor.cluster ++
        identity(floor.identity) ++ floor.initial ++ le(floor.generation) ++ le(floor.index) ++ (floor.address orelse absent);
}

fn decode(client: t.Id, raw: []const u8) !Floor {
    if (raw.len != size or !std.mem.eql(u8, raw[0..magic.len], magic)) return error.Corrupt;
    var input = Reader.init(raw[magic.len..]);
    if (!std.meta.eql((try input.id()).*, client)) return error.WrongIdentity;
    const floor = Floor{
        .control = try takeIdentity(&input),
        .client = (try input.id()).*,
        .cluster = (try input.id()).*,
        .identity = try takeIdentity(&input),
        .initial = (try input.take(32))[0..32].*,
        .generation = try input.int(u64),
        .index = try input.int(u64),
        .address = try r.optional(try input.take(34)),
    };
    try input.finish();
    try floor.validate();
    return floor;
}

const Record = struct { serial: u64, hash: t.Hash, floor: Floor };

const Fence = struct {
    policy: p.Policy,
    endpoint: @import("register_majority.zig").Claim,
    live: @import("register_majority.zig").Claim,

    fn valid(ctx: *const anyopaque) bool {
        const self: *const Fence = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(self.endpoint, self.live)) {
            const includes = self.policy.includes orelse return false;
            if (!includes(self.policy.context, self.endpoint, self.live)) return false;
        }
        return self.policy.current(self.policy.context, self.live.entry);
    }
};

/// One private transaction store and one dedicated client. The embedded
/// mutex serializes enroll/advance. An immutable fact and CAS head retain
/// the result even after the corresponding generic reply has been retired.
pub const Keeper = struct {
    store: *tx.Store,
    access: tx.Access,
    mutex: std.Io.Mutex = .init,

    fn distinct(self: *Keeper, floor: Floor) !void {
        const id = self.access.scope.store_id;
        if (std.meta.eql(id, floor.control.scope.store_id) or std.meta.eql(id, floor.identity.scope.store_id))
            return error.WrongIdentity;
    }

    fn load(self: *Keeper) !?Record {
        if (self.store.config.writer != null or !self.access.read or !self.access.write or !self.access.maintain or
            std.mem.allEqual(u8, &self.access.client, 0)) return error.AccessDenied;
        const n = (try self.store.frontier(self.access, key)).sequence;
        if (n == 0) return null;
        const fact = try self.store.fact(self.access, key, n) orelse return error.Corrupt;
        if (fact.kind != 1 or fact.schema != 1) return error.Corrupt;
        const raw = try self.store.boundPayload(self.access, key, n, fact.payload, size);
        defer self.store.a.free(raw);
        const floor = try decode(self.access.client, raw);
        try self.distinct(floor);
        if ((try self.store.clientWindow(self.access)).last != n) return error.Corrupt;
        return .{ .serial = n, .hash = fact.payload, .floor = floor };
    }

    pub fn read(self: *Keeper) !Floor {
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        return (try self.load() orelse return error.NotEnrolled).floor;
    }

    /// Explicit provisioning only. A missing or empty keeper on recovery
    /// must never cause the restored local state to become a trust root.
    pub fn enroll(self: *Keeper, journal: *p.Journal) !void {
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        if (try self.load() != null) return error.AlreadyEnrolled;
        const floor = try journal.floor();
        try self.distinct(floor);
        if (floor.generation != 0 or floor.index != 0 or
            (try self.store.describe(self.access, .{ .scope = self.access.scope })).generation != 0)
            return error.NotEmpty;
        try self.append(null, floor, null);
    }

    /// Publish only a locally verified projection under the same live
    /// session. The historical endpoint needs an independent inclusion
    /// check. The guard performs no network or disk operations.
    pub fn advance(self: *Keeper, journal: *p.Journal, minimum: Floor, live: p.Entry) !Floor {
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const old = try self.load() orelse return error.NotEnrolled;
        if (!std.meta.eql(old.floor, minimum)) return error.StaleFloor;
        try journal.requireFloor(old.floor);
        const next = try journal.floor();
        const head = try journal.current() orelse return error.NoCommittedPrefix;
        const fence = Fence{ .policy = journal.policy, .endpoint = try head.claim(), .live = try live.claim() };
        if (next.index != head.index or !std.meta.eql(next.address, @as(?t.Hash, fence.endpoint.entry)) or
            head.index > live.index or (head.index == live.index and !std.meta.eql(head, live))) return error.WrongPredecessor;
        if (!Fence.valid(&fence)) return error.UnconfirmedPrefix;
        if (std.meta.eql(old.floor, next)) return next;
        if (next.generation <= old.floor.generation or next.index < old.floor.index or
            next.index - old.floor.index > next.generation - old.floor.generation) return error.StaleFloor;
        try self.append(old, next, .{ .context = &fence, .valid = Fence.valid });
        if (!Fence.valid(&fence)) return error.UnconfirmedPrefix;
        return next;
    }

    fn append(self: *Keeper, prior: ?Record, floor: Floor, guard: ?tx.Store.PublicationCheck) !void {
        var access = self.access;
        access.registrar = &permit;
        const previous = if (prior) |old| old.serial else 0;
        const serial = std.math.add(u64, previous, 1) catch return error.LimitExceeded;
        const bytes = try encode(access.client, floor);
        const address = arena.blake3Multihash(&bytes);
        const window = try self.store.clientWindow(access);
        if (previous != window.last) return error.WrongPredecessor;
        if (previous - window.floor == self.store.config.max_replies) {
            const retire = t.Retire{
                .scope = access.scope,
                .client = access.client,
                .through = previous,
                .expected_floor = window.floor,
            };
            const admission = p.Admission{ .base = access.policy, .client = access.client, .request = .{ .retire = retire }, .fence = guard };
            _ = try self.store.retireChecked(access, retire, admission.check());
        }
        const request = t.Commit{
            .scope = access.scope,
            .epoch = access.epoch,
            .client = access.client,
            .serial = serial,
            .expected = &.{.{ .key = key, .generation = previous, .address = if (prior) |old| old.hash else null }},
            .writes = &.{.{ .key = key, .address = address }},
            .facts = &.{.{ .stream = key, .sequence = serial, .kind = 1, .schema = 1, .payload = address }},
            .reply = address,
        };
        const admission = p.Admission{ .base = access.policy, .client = access.client, .request = .{ .commit = request }, .fence = guard };
        const receipt = try self.store.commitWithReplyChecked(access, request, &bytes, admission.check());
        defer receipt.deinit(self.store.a);
        if (receipt.replayed) return error.StaleFloor;
    }
};

test "transaction majority keeper codec binds recipients and refuses malformed lengths and missing addresses" {
    const e = std.testing;
    const client: t.Id = @splat(1);
    const control = tx.writer.Identity{
        .scope = .{ .store_id = @splat(2), .tenant_id = @splat(3), .domain_id = @splat(4) },
        .epoch = 5,
        .genesis = arena.blake3Multihash("control"),
        .authority = @splat(6),
        .max_replies = 7,
    };
    var data = control;
    data.scope.store_id = @splat(8);
    data.genesis = arena.blake3Multihash("data");
    var floor = Floor{
        .control = control,
        .client = @splat(9),
        .cluster = @splat(10),
        .identity = data,
        .initial = @splat(11),
        .generation = 0,
        .index = 0,
        .address = null,
    };
    try e.expectEqualDeep(floor, try decode(client, &try encode(client, floor)));
    floor.index = 3;
    floor.generation = 5;
    floor.address = arena.blake3Multihash("entry");
    const bytes = try encode(client, floor);
    try e.expectEqualDeep(floor, try decode(client, &bytes));
    for (0..size) |i| try e.expectError(error.Corrupt, decode(client, bytes[0..i]));
    try e.expectError(error.Corrupt, decode(client, &(bytes ++ [_]u8{0})));
    try e.expectError(error.WrongIdentity, decode(@splat(12), &bytes));
    var broken = bytes;
    broken[0] ^= 1;
    try e.expectError(error.Corrupt, decode(client, &broken));
    broken = bytes;
    @memset(broken[size - 34 ..], 0);
    try e.expectError(error.Malformed, decode(client, &broken));
    broken = bytes;
    broken[size - 34] ^= 1;
    try e.expectError(error.Corrupt, decode(client, &broken));
    broken = bytes;
    r.number(broken[size - 50 ..], 2);
    try e.expectError(error.Malformed, decode(client, &broken));
}

test "transaction majority keeper refuses ordinary writes and facts under the private prefix" {
    const e = std.testing;
    const a = e.allocator;
    const io = e.io;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const config = tx.Config{ .scope = .{ .store_id = @splat(31), .tenant_id = @splat(32), .domain_id = @splat(33) }, .epoch = 1, .authority = @splat(34), .max_replies = 1 };
    const access = tx.Access{ .scope = config.scope, .epoch = 1, .client = @splat(36), .authority = config.authority, .read = true, .write = true, .maintain = true };
    try tx.create(a, io, tmp.dir, "keeper", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "keeper", config);
    defer store.close();
    const address = try store.stage(access, "forged");
    var q = t.Commit{ .scope = config.scope, .epoch = 1, .client = access.client, .serial = 1, .reply = address };
    q.expected = &.{.{ .key = key, .generation = 0 }};
    q.writes = &.{.{ .key = key, .address = address }};
    try e.expectError(error.AccessDenied, store.commit(access, q));
    q.expected = &.{};
    q.writes = &.{};
    q.facts = &.{.{ .stream = key, .sequence = 1, .kind = 1, .schema = 1, .payload = address }};
    try e.expectError(error.AccessDenied, store.commit(access, q));
    try e.expectEqual(0, store.directory.slot.generation);
}
