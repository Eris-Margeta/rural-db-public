//! Durable wire-budget reservations for a signed pipe declaration.
//! The serialized host supplies a dedicated maintenance client, a protected
//! store, and the same declaration digest across reconnects. A successful
//! spend authorizes one use of those bytes. Dropped reservations stay charged.
const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const arena = @import("../storage/arena.zig");
const Key = @import("../storage/transaction_records.zig").Key;
const t = tx.types;

const Digest = [32]u8;
const prefix = "\x00rural/pipe-meter/1/";
const magic = "RPM1";
const row_size = 84;
var token: u8 = 0;

pub fn authorized(q: t.Commit, registrar: ?*const anyopaque) bool {
    if (registrar == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |row| if (std.mem.startsWith(u8, row.key, prefix)) return false;
    for (q.facts) |row| if (std.mem.startsWith(u8, row.stream, prefix)) return false;
    return true;
}

const Row = struct {
    limit: u64,
    reserved: u64,

    fn encode(self: Row, local: Digest, declaration: Digest) [row_size]u8 {
        var raw: [row_size]u8 = undefined;
        raw[0..4].* = magic.*;
        raw[4..36].* = local;
        raw[36..68].* = declaration;
        std.mem.writeInt(u64, raw[68..76], self.limit, .little);
        std.mem.writeInt(u64, raw[76..84], self.reserved, .little);
        return raw;
    }

    fn decode(raw: []const u8, local: Digest, declaration: Digest) !Row {
        if (raw.len != row_size or !std.mem.eql(u8, raw[0..4], magic) or
            !std.mem.eql(u8, raw[4..36], &local) or !std.mem.eql(u8, raw[36..68], &declaration)) return error.Corrupt;
        const row: Row = .{
            .limit = std.mem.readInt(u64, raw[68..76], .little),
            .reserved = std.mem.readInt(u64, raw[76..84], .little),
        };
        if (row.reserved == 0 or row.reserved > row.limit) return error.Corrupt;
        return row;
    }
};

pub const Meter = struct {
    store: *tx.Store,
    access: tx.Access,
    local: Digest,
    declaration: Digest,
    limit: u64,
    block: u64 = 65536,
    cache: ?Cache = null,

    const Cache = struct {
        owner: *const Meter,
        store: *tx.Store,
        access: tx.Access,
        local: Digest,
        declaration: Digest,
        limit: u64,
        block: u64,
        life: t.Id,
        available: u64,

        fn matches(self: Cache, meter: *const Meter) bool {
            return self.owner == meter and self.store == meter.store and
                std.meta.eql(self.access, meter.access) and std.meta.eql(self.local, meter.local) and
                std.meta.eql(self.declaration, meter.declaration) and self.limit == meter.limit and self.block == meter.block;
        }
    };

    const Authority = struct { access: tx.Access, life: t.Id };

    fn check(self: *Meter) !Authority {
        if (self.cache) |cache| if (!cache.matches(self)) return error.InvalidMeter;
        // A meter holds dedicated whole-domain maintenance authority.
        if (self.access.policy != null or self.access.registrar != null) return error.AccessDenied;
        var access = self.access;
        access.registrar = &token;
        const life = self.store.checkPipeMeter(access) catch |err| {
            self.forfeit();
            return err;
        };
        if (self.cache) |cache| {
            if (!std.meta.eql(cache.life, life)) {
                self.forfeit();
                return error.InvalidMeter;
            }
        }
        return .{ .access = access, .life = life };
    }

    fn forfeit(self: *Meter) void {
        if (self.cache) |*cache| cache.available = 0;
    }

    fn load(self: *Meter, access: tx.Access, key: []const u8) !struct { value: Key, reserved: u64 } {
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
            return .{ .value = value, .reserved = 0 };
        };
        const raw = try self.store.boundPayload(access, key, value.generation, address, row_size);
        defer self.store.a.free(raw);
        const row = try Row.decode(raw, self.local, self.declaration);
        if (row.limit != self.limit) return error.WireBudgetChanged;
        return .{ .value = value, .reserved = row.reserved };
    }

    /// Return the charged total, including allowances a process may have lost.
    pub fn reserved(self: *Meter) !u64 {
        const authority = try self.check();
        const key = prefix.* ++ self.local ++ self.declaration;
        return (try self.load(authority.access, &key)).reserved;
    }

    /// Check whether a spend fits at the current cut. The serialized owner
    /// holds this check across its use. Only spend reserves or consumes bytes.
    pub fn checkAvailable(self: *Meter, bytes: u64) !void {
        const authority = try self.check();
        const available = if (self.cache) |cache| cache.available else 0;
        if (self.cache != null and bytes <= available) return;

        const key = prefix.* ++ self.local ++ self.declaration;
        const current = try self.load(authority.access, &key);
        if (bytes - available > self.limit - current.reserved) return error.WireBudgetExceeded;
    }

    /// Charge the exact wire byte count before use. After the first reservation
    /// keep this value at the same address for the rest of the writer life.
    pub fn spend(self: *Meter, bytes: u64) !void {
        const authority = try self.check();
        if (self.cache) |*cache| {
            if (bytes <= cache.available) {
                cache.available -= bytes;
                return;
            }
        }

        const key = prefix.* ++ self.local ++ self.declaration;
        const current = try self.load(authority.access, &key);
        if (bytes == 0) return;
        const available = if (self.cache) |cache| cache.available else 0;
        const shortage = bytes - available;
        const remaining = self.limit - current.reserved;
        if (shortage > remaining) return error.WireBudgetExceeded;
        const extra = @min(remaining, @max(self.block, shortage));

        self.reserve(authority.access, &key, current.value, current.reserved + extra) catch |err| {
            // An uncertain or recycled decision never yields a local allowance.
            if (err == error.OutcomeUnknown or err == error.HistoricalReservation) self.forfeit();
            return err;
        };
        const confirmed = try self.check();
        if (!std.meta.eql(confirmed.life, authority.life)) return error.InvalidMeter;
        self.cache = .{
            .owner = self,
            .store = self.store,
            .access = self.access,
            .local = self.local,
            .declaration = self.declaration,
            .limit = self.limit,
            .block = self.block,
            .life = confirmed.life,
            .available = extra - shortage,
        };
    }

    fn reserve(self: *Meter, access: tx.Access, key: []const u8, previous: Key, total: u64) !void {
        const client = try self.store.clientWindow(access);
        const serial = std.math.add(u64, client.last, 1) catch return error.SerialExhausted;
        if (client.last > client.floor) _ = try self.store.retire(access, .{
            .scope = access.scope,
            .client = access.client,
            .through = client.last,
            .expected_floor = client.floor,
        });

        const raw = (Row{ .limit = self.limit, .reserved = total }).encode(self.local, self.declaration);
        const address = arena.blake3Multihash(&raw);
        const result = try self.store.commitWithReply(access, .{
            .scope = access.scope,
            .client = access.client,
            .epoch = access.epoch,
            .serial = serial,
            .expected = &.{.{ .key = key, .generation = previous.generation, .address = previous.address }},
            .writes = &.{.{ .key = key, .address = address }},
            .reply = address,
        }, &raw);
        defer result.deinit(self.store.a);
        if (result.replayed) return error.HistoricalReservation;
    }
};
