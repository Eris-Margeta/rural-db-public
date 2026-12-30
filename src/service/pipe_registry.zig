//! Durable RU-08 enrollment floor for an ordered pair of static X25519 IDs.
//! The host verifies the record and issuer before install and supplies a
//! dedicated maintenance client backed by an independent writer authority.
const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const arena = @import("../storage/arena.zig");
const Key = @import("../storage/transaction_records.zig").Key;
const t = tx.types;

pub const Stamp = @import("pipe_declaration.zig").Stamp;
pub const max_record_bytes = 16_384;
const StaticKey = [32]u8;
const prefix = "\x00rural/pipe-registry/1/";
const magic = "RPR1";
const revoked_offset = 108;
const header_len = revoked_offset + 1;
var token: u8 = 0;

pub fn authorized(q: t.Commit, registrar: ?*const anyopaque) bool {
    if (registrar == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |row| if (std.mem.startsWith(u8, row.key, prefix)) return false;
    for (q.facts) |row| if (std.mem.startsWith(u8, row.stream, prefix)) return false;
    return true;
}

pub const Entry = struct {
    stamp: Stamp,
    revoked: bool,
    bytes: []const u8,
};

const Snapshot = struct {
    value: Key,
    raw: ?[]u8 = null,
    entry: ?Entry = null,

    fn deinit(self: Snapshot, allocator: std.mem.Allocator) void {
        if (self.raw) |raw| allocator.free(raw);
    }
};

fn validStamp(stamp: Stamp) bool {
    return stamp.generation != 0 and !std.mem.allEqual(u8, &stamp.digest, 0);
}

pub const Registry = struct {
    store: *tx.Store,
    access: tx.Access,
    local: StaticKey,
    remote: StaticKey,

    fn caller(self: *const Registry) !tx.Access {
        if (self.access.policy != null or self.access.registrar != null) return error.AccessDenied;
        if (std.mem.allEqual(u8, &self.local, 0) or std.mem.allEqual(u8, &self.remote, 0) or
            std.mem.eql(u8, &self.local, &self.remote)) return error.InvalidIdentity;
        var access = self.access;
        access.registrar = &token;
        try self.store.checkPipeRegistry(access);
        return access;
    }

    fn decode(self: *const Registry, raw: []const u8) !Entry {
        if (raw.len <= header_len or raw.len > header_len + max_record_bytes or
            !std.mem.eql(u8, raw[0..4], magic) or !std.mem.eql(u8, raw[4..36], &self.local) or
            !std.mem.eql(u8, raw[36..68], &self.remote) or raw[revoked_offset] > 1) return error.Corrupt;
        const stamp: Stamp = .{
            .generation = std.mem.readInt(u64, raw[68..76], .little),
            .digest = raw[76..108].*,
        };
        if (!validStamp(stamp)) return error.Corrupt;
        return .{ .stamp = stamp, .revoked = raw[revoked_offset] == 1, .bytes = raw[header_len..] };
    }

    fn read(self: *const Registry, access: tx.Access, key: []const u8) !Snapshot {
        const head = try self.store.describe(access, .{ .scope = access.scope });
        const page = try self.store.readAt(access, .{
            .scope = access.scope,
            .generation = head.generation,
            .keys = &.{key},
            .credit = 512,
        });
        defer page.deinit(self.store.a);
        if (page.next != null or page.entries.len != 1 or !std.mem.eql(u8, page.entries[0].key, key)) {
            return error.Corrupt;
        }
        const value = page.entries[0].value;
        const address = value.address orelse {
            if (value.generation != 0) return error.Corrupt;
            return .{ .value = value };
        };
        const raw = try self.store.boundPayload(access, key, value.generation, address, header_len + max_record_bytes);
        errdefer self.store.a.free(raw);
        return .{ .value = value, .raw = raw, .entry = try self.decode(raw) };
    }

    /// The returned byte slice borrows out. Revoked entries retain their
    /// stamp and record so callers can distinguish revocation from absence.
    pub fn load(self: *const Registry, out: []u8) !?Entry {
        const access = try self.caller();
        const key = prefix.* ++ self.local ++ self.remote;
        const current = try self.read(access, &key);
        defer current.deinit(self.store.a);
        const entry = current.entry orelse return null;
        if (out.len < entry.bytes.len) return error.OutputTooSmall;
        @memcpy(out[0..entry.bytes.len], entry.bytes);
        return .{ .stamp = entry.stamp, .revoked = entry.revoked, .bytes = out[0..entry.bytes.len] };
    }

    /// Publish a host-approved generation. Repeating the current live
    /// approval is a read-only success. Revocation requires a newer approval.
    pub fn install(self: *const Registry, stamp: Stamp, data: []const u8) !void {
        const access = try self.caller();
        if (!validStamp(stamp)) return error.InvalidStamp;
        if (data.len == 0 or data.len > max_record_bytes) return error.InvalidRecord;
        const key = prefix.* ++ self.local ++ self.remote;
        const current = try self.read(access, &key);
        defer current.deinit(self.store.a);
        if (current.entry) |entry| {
            if (stamp.generation < entry.stamp.generation) return error.StaleGeneration;
            if (stamp.generation == entry.stamp.generation) {
                if (!std.meta.eql(stamp, entry.stamp) or !std.mem.eql(u8, data, entry.bytes)) return error.GenerationFork;
                if (entry.revoked) return error.RevokedPipe;
                return;
            }
        }

        const raw = try self.store.a.alloc(u8, header_len + data.len);
        defer self.store.a.free(raw);
        raw[0..4].* = magic.*;
        raw[4..36].* = self.local;
        raw[36..68].* = self.remote;
        std.mem.writeInt(u64, raw[68..76], stamp.generation, .little);
        raw[76..108].* = stamp.digest;
        raw[revoked_offset] = 0;
        @memcpy(raw[header_len..], data);
        try self.publish(access, &key, current.value, raw);
    }

    /// Keep the exact current binding, mark it revoked and preserve its
    /// generation floor. A repeated revocation performs no writes.
    pub fn revoke(self: *const Registry, stamp: Stamp) !void {
        const access = try self.caller();
        if (!validStamp(stamp)) return error.InvalidStamp;
        const key = prefix.* ++ self.local ++ self.remote;
        const current = try self.read(access, &key);
        defer current.deinit(self.store.a);
        const entry = current.entry orelse return error.MissingEnrollment;
        if (stamp.generation < entry.stamp.generation) return error.StaleGeneration;
        if (stamp.generation > entry.stamp.generation) return error.StampMismatch;
        if (!std.meta.eql(stamp, entry.stamp)) return error.GenerationFork;
        if (entry.revoked) return;
        const raw = current.raw.?;
        raw[revoked_offset] = 1;
        try self.publish(access, &key, current.value, raw);
    }

    fn publish(self: *const Registry, access: tx.Access, key: []const u8, previous: Key, raw: []const u8) !void {
        const client = try self.store.clientWindow(access);
        const serial = std.math.add(u64, client.last, 1) catch return error.SerialExhausted;
        if (client.last > client.floor) _ = try self.store.retire(access, .{
            .scope = access.scope,
            .client = access.client,
            .through = client.last,
            .expected_floor = client.floor,
        });
        const address = arena.blake3Multihash(raw);
        const result = try self.store.commitWithReply(access, .{
            .scope = access.scope,
            .client = access.client,
            .epoch = access.epoch,
            .serial = serial,
            .expected = &.{.{ .key = key, .generation = previous.generation, .address = previous.address }},
            .writes = &.{.{ .key = key, .address = address }},
            .reply = address,
        }, raw);
        defer result.deinit(self.store.a);
        if (result.replayed) return error.HistoricalRegistryUpdate;
    }
};
