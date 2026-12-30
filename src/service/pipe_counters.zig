//! RU-08 handshake counters and sender indices in a private Rural domain.
//! The host supplies a dedicated client and a writer authority whose durable
//! cut is protected independently of the journal, including during restore.
const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const arena = @import("../storage/arena.zig");
const Key = @import("../storage/transaction_records.zig").Key;
const t = tx.types;

const StaticKey = [32]u8;
const prefix = "\x00rural/pipe-counters/1/";
const index_prefix = prefix ++ "index/";
const peer_prefix = prefix ++ "peer/";
const magic = "RPC1";
const row_size = 89;
var token: u8 = 0;

pub fn authorized(q: t.Commit, registrar: ?*const anyopaque) bool {
    if (registrar == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |row| if (std.mem.startsWith(u8, row.key, prefix)) return false;
    for (q.facts) |row| if (std.mem.startsWith(u8, row.stream, prefix)) return false;
    return true;
}

pub const Ticket = struct { counter: u64, index: u32 };

const Row = struct {
    outbound: u64 = 0,
    inbound: u64 = 0,
    index: u32 = 0,
    last_inbound: bool = false,

    fn counter(self: Row, inbound: bool) u64 {
        return if (inbound) self.inbound else self.outbound;
    }

    fn advance(self: Row, node_index: u32, inbound: ?u64) !Row {
        if (self.index > node_index) return error.Corrupt;
        var next = self;
        if (inbound) |received| {
            if (received <= next.inbound) return error.CounterReplayed;
            next.inbound = received;
        } else {
            next.outbound = std.math.add(u64, next.outbound, 1) catch return error.CounterExhausted;
        }
        next.index = std.math.add(u32, node_index, 1) catch return error.IndexExhausted;
        next.last_inbound = inbound != null;
        return next;
    }

    fn encode(self: Row, local: StaticKey, peer: StaticKey) [row_size]u8 {
        var raw: [row_size]u8 = undefined;
        raw[0..4].* = magic.*;
        raw[4..36].* = local;
        raw[36..68].* = peer;
        std.mem.writeInt(u64, raw[68..76], self.outbound, .little);
        std.mem.writeInt(u64, raw[76..84], self.inbound, .little);
        std.mem.writeInt(u32, raw[84..88], self.index, .little);
        raw[88] = @intFromBool(self.last_inbound);
        return raw;
    }

    fn decode(raw: []const u8, local: StaticKey, peer: ?StaticKey) !Row {
        if (raw.len != row_size or !std.mem.eql(u8, raw[0..4], magic) or
            !std.mem.eql(u8, raw[4..36], &local) or raw[88] > 1) return error.Corrupt;
        if (peer) |expected| if (!std.mem.eql(u8, raw[36..68], &expected)) return error.Corrupt;
        const row: Row = .{
            .outbound = std.mem.readInt(u64, raw[68..76], .little),
            .inbound = std.mem.readInt(u64, raw[76..84], .little),
            .index = std.mem.readInt(u32, raw[84..88], .little),
            .last_inbound = raw[88] == 1,
        };
        if (row.index == 0 or row.outbound > row.index or row.counter(row.last_inbound) == 0) return error.Corrupt;
        return row;
    }
};

pub const Journal = struct {
    store: *tx.Store,
    access: tx.Access,
    local: StaticKey,

    fn caller(self: Journal) !tx.Access {
        if (self.store.config.writer == null) return error.WriterRequired;
        var access = self.access;
        if (!access.read or !access.write or !access.maintain) return error.AccessDenied;
        access.registrar = &token;
        return access;
    }

    fn read(self: Journal, access: tx.Access, keys: []const []const u8) !tx.Page {
        const head = try self.store.describe(access, .{ .scope = access.scope });
        const page = try self.store.readAt(access, .{
            .scope = access.scope,
            .generation = head.generation,
            .keys = keys,
            .credit = 512,
        });
        errdefer page.deinit(self.store.a);
        if (page.next != null or page.entries.len != keys.len) return error.Corrupt;
        for (page.entries, keys) |entry, key| if (!std.mem.eql(u8, entry.key, key)) return error.Corrupt;
        return page;
    }

    fn load(self: Journal, access: tx.Access, key: []const u8, value: Key, peer: ?StaticKey) !Row {
        const address = value.address orelse {
            if (value.generation != 0) return error.Corrupt;
            return .{};
        };
        const raw = try self.store.boundPayload(access, key, value.generation, address, row_size);
        defer self.store.a.free(raw);
        return Row.decode(raw, self.local, peer);
    }

    /// Begin one outbound attempt. A failed or ambiguous operation produces
    /// no ticket. The host must reopen a fenced store before trying again.
    pub fn begin(self: Journal, peer: StaticKey) !Ticket {
        return self.advance(peer, null);
    }

    /// The caller has already authenticated the peer static key and counter.
    pub fn accept(self: Journal, peer: StaticKey, counter: u64) !Ticket {
        return self.advance(peer, counter);
    }

    fn advance(self: Journal, peer: StaticKey, inbound: ?u64) !Ticket {
        const access = try self.caller();
        const index_key = index_prefix.* ++ self.local;
        const peer_key = peer_prefix.* ++ self.local ++ peer;
        const page = try self.read(access, &.{ &index_key, &peer_key });
        defer page.deinit(self.store.a);
        const index_row = page.entries[0].value;
        const peer_row = page.entries[1].value;
        const last = try self.load(access, &index_key, index_row, null);
        const held = try self.load(access, &peer_key, peer_row, peer);
        const next = try held.advance(last.index, inbound);

        const client = try self.store.clientWindow(access);
        const serial = std.math.add(u64, client.last, 1) catch return error.SerialExhausted;
        // There is no receipt consumer. The dedicated client's old replies
        // can be retired independently of the current counter bindings.
        if (client.last > client.floor) _ = try self.store.retire(access, .{
            .scope = access.scope,
            .client = access.client,
            .through = client.last,
            .expected_floor = client.floor,
        });

        const raw = next.encode(self.local, peer);
        const address = arena.blake3Multihash(&raw);
        const result = try self.store.commitWithReply(access, .{
            .scope = access.scope,
            .client = access.client,
            .epoch = access.epoch,
            .serial = serial,
            .expected = &.{
                .{ .key = &index_key, .generation = index_row.generation, .address = index_row.address },
                .{ .key = &peer_key, .generation = peer_row.generation, .address = peer_row.address },
            },
            .writes = &.{
                .{ .key = &index_key, .address = address },
                .{ .key = &peer_key, .address = address },
            },
            .reply = address,
        }, &raw);
        defer result.deinit(self.store.a);
        if (result.replayed) return error.HistoricalTicket;
        return .{ .counter = next.counter(next.last_inbound), .index = next.index };
    }

    /// Check the latest durable ticket for this peer. The host serializes
    /// the check and its use with handshake installation for that peer.
    pub fn current(self: Journal, peer: StaticKey, inbound: bool, ticket: Ticket) !bool {
        const access = try self.caller();
        if (ticket.index == 0 or ticket.counter == 0) return false;
        const key = peer_prefix.* ++ self.local ++ peer;
        const page = try self.read(access, &.{&key});
        defer page.deinit(self.store.a);
        const row = self.load(access, &key, page.entries[0].value, peer) catch |err| switch (err) {
            error.CompareFailed => return false,
            else => return err,
        };
        return row.index == ticket.index and row.last_inbound == inbound and row.counter(inbound) == ticket.counter;
    }
};

test "peer pipe counter allocates the last possible sender index once" {
    const maximum = std.math.maxInt(u32);
    const row: Row = .{ .outbound = 7, .inbound = 9, .index = maximum - 1, .last_inbound = true };
    const last = try row.advance(maximum - 1, null);
    try std.testing.expectEqual(maximum, last.index);
    try std.testing.expectEqual(@as(u64, 8), last.outbound);
    try std.testing.expectError(error.IndexExhausted, last.advance(maximum, null));
    try std.testing.expectError(error.IndexExhausted, last.advance(maximum, 10));
}
