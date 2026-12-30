//! RU-08 Policy control body for RU-07 table catch-up. The enclosing version
//! selects this layout: u64 from (exclusive), u64 through, u32 count, signed
//! RU-07 tables (each a u32 length and exact bytes), then the 32-byte RU-07
//! TableStamp digest. Integers are little-endian. Versions rise strictly and
//! may skip numbers as RU-07 permits. Empty vectors have from == through and
//! carry a stamp only. The store comes from independently trusted enrollment.
const std = @import("std");
const frames = @import("peer_frames.zig");
const codec = @import("../storage/replica_codec.zig");
const check = @import("../storage/replica_check.zig");
const replica = @import("../storage/replica_store.zig");
const format = @import("../storage/grove_format.zig");
const Store = replica.Store(format);

pub const max_records = 64;
pub const max_body = frames.max_control_body;
const header_len = 20;
const digest_len = 32;
const minimum_body = header_len + digest_len;

pub const Scratch = [max_records][]const u8;
pub const DecodeError = codec.Error || error{ PolicyTooLarge, PolicyDigestMismatch };

pub const Policy = struct {
    from: u64,
    through: u64,
    records: []const []const u8,
    digest: [digest_len]u8,

    pub fn encodedLen(self: Policy) DecodeError!usize {
        if (self.records.len > max_records) return error.PolicyTooLarge;
        if (self.through == 0 or self.through > codec.max_sequence or self.from > self.through or
            (self.from == self.through) != (self.records.len == 0)) return error.Malformed;
        var previous = self.from;
        var length: usize = minimum_body;
        var store_id: ?codec.StoreId = null;
        for (self.records) |record| {
            if (record.len > codec.max_table_len or 4 + record.len > max_body - length) return error.PolicyTooLarge;
            const table = try codec.Table.decode(record);
            try table.checkRows();
            if (table.version() <= previous or table.version() > self.through) return error.Malformed;
            const store = table.storeId();
            if (std.mem.allEqual(u8, &store, 0)) return error.Malformed;
            if (store_id) |expected| if (!std.meta.eql(expected, store)) return error.Malformed;
            store_id = store;
            previous = table.version();
            length += 4 + record.len;
            if (previous == self.through and !std.meta.eql(check.TableStamp.fromTable(.{ .table = table }).digest, self.digest))
                return error.PolicyDigestMismatch;
        }
        if (previous != self.through) return error.Malformed;
        return length;
    }

    pub fn encode(self: Policy, out: []u8) (DecodeError || error{BufferTooSmall})![]const u8 {
        const len = try self.encodedLen();
        if (out.len < len) return error.BufferTooSmall;
        std.mem.writeInt(u64, out[0..8], self.from, .little);
        std.mem.writeInt(u64, out[8..16], self.through, .little);
        std.mem.writeInt(u32, out[16..20], @intCast(self.records.len), .little);
        var rest = out[header_len..len];
        for (self.records) |record| {
            std.mem.writeInt(u32, rest[0..4], @intCast(record.len), .little);
            @memcpy(rest[4..][0..record.len], record);
            rest = rest[4 + record.len ..];
        }
        rest[0..digest_len].* = self.digest;
        return out[0..len];
    }

    /// Bounds the entire body and record count before touching scratch. The
    /// result borrows both scratch and the input. Parsing grants no trust.
    pub fn decode(bytes: []const u8, scratch: *Scratch) DecodeError!Policy {
        if (bytes.len > max_body) return error.PolicyTooLarge;
        if (bytes.len < minimum_body) return error.Malformed;
        const count = std.mem.readInt(u32, bytes[16..20], .little);
        if (count > max_records) return error.PolicyTooLarge;
        const tail = bytes.len - digest_len;
        var rows = bytes[header_len..tail];
        for (scratch[0..count]) |*record| {
            if (rows.len < 4) return error.Malformed;
            const size = std.mem.readInt(u32, rows[0..4], .little);
            if (size > codec.max_table_len) return error.PolicyTooLarge;
            if (size > rows.len - 4) return error.Malformed;
            record.* = rows[4..][0..size];
            rows = rows[4 + size ..];
        }
        if (rows.len != 0) return error.Malformed;
        const self: Policy = .{
            .from = std.mem.readInt(u64, bytes[0..8], .little),
            .through = std.mem.readInt(u64, bytes[8..16], .little),
            .records = scratch[0..count],
            .digest = bytes[tail..][0..digest_len].*,
        };
        _ = try self.encodedLen();
        return self;
    }
};

/// The caller owns the store's exclusive writer and serializes all policy
/// publication. `trust` comes from independent current authority, not the
/// wire body. Never installs a pin. Verifies the complete proposal before
/// any writes. Each RU-07 transition is durable separately, so a failed I/O
/// may leave a verified prefix. Resubmit against the same independent target
/// after reopening. Keep admission closed until this returns a fresh owned
/// snapshot. Remote durability and format/feature floors belong to the host.
pub fn install(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, policy: Policy, trust: check.AdmissionTrust, options: replica.Options) !replica.Admission {
    _ = try policy.encodedLen();
    if (policy.through != trust.current.version or !std.meta.eql(policy.digest, trust.current.digest))
        return error.PolicyTargetMismatch;
    var state = try Store.load(a, io, dir, trust.store_id, options);
    defer state.deinit();
    const start = try preflight(a, policy, trust, &state);
    for (policy.records[start..]) |record| _ = try Store.putTable(a, io, dir, trust.store_id, record, options);
    return Store.loadAdmission(a, io, dir, trust, options);
}

fn preflight(a: std.mem.Allocator, policy: Policy, trust: check.AdmissionTrust, state: *const replica.State) !usize {
    const pin = state.pin orelse return error.NoPin;
    if (!std.meta.eql(pin, trust.pin)) return error.PinDiffers;
    var held = state.table;
    const installed = if (held) |table| table.table.version() else 0;
    if (installed > policy.through) return error.TableReplayed;
    if (installed < policy.from) return error.PolicyGap;
    var anchored = installed == policy.from;
    var pending: usize = 0;
    while (pending < state.handovers.len and state.handovers[pending].table.version() <= installed) : (pending += 1) {}
    const durable_handover = if (pending < state.handovers.len) state.handovers[state.handovers.len - 1].table.version() else 0;
    var handovers: std.ArrayList(check.InForce) = .empty;
    defer handovers.deinit(a);
    try handovers.appendSlice(a, state.handovers);

    var start = policy.records.len;
    var past_handover: usize = 0;
    for (policy.records, 0..) |record, i| {
        const table = try codec.Table.decode(record);
        if (!std.meta.eql(table.storeId(), trust.store_id)) return error.WrongStore;
        if (table.version() <= installed) {
            // Superseded ordinary tables are no longer on disk. Such bytes
            // cannot change the installation. Compare every durable anchor
            // still available before admitting a newer suffix.
            try check.checkSignature(table.signedBy(), table.message(), table.signature());
            while (past_handover < pending and state.handovers[past_handover].table.version() < table.version()) : (past_handover += 1) {}
            if (past_handover < pending) {
                const known = state.handovers[past_handover].table;
                if (known.version() == table.version()) try sameTable(known, table);
            }
            if (table.version() == installed) {
                try sameTable(held.?.table, table);
                anchored = true;
            }
            continue;
        }
        if (!anchored) return error.PolicyGap;
        const is_pending = pending < state.handovers.len;
        if (is_pending) {
            const existing = state.handovers[pending].table;
            if (table.version() != existing.version()) return error.PolicyGap;
            try sameTable(existing, table);
            pending += 1;
        }
        const next = switch (try check.checkTable(trust.store_id, record, pin, held)) {
            .unchanged => return error.Malformed,
            .accepted => |accepted| accepted,
        };
        if (!is_pending and !std.meta.eql(table.signedBy(), table.adminKey())) try handovers.append(a, next);
        held = next;
        if (start == policy.records.len and table.version() >= durable_handover) start = i;
    }
    if (!anchored or pending != state.handovers.len) return error.PolicyGap;
    _ = try check.checkAdmission(trust, pin, held, handovers.items);
    return start;
}

fn sameTable(expected: codec.Table, offered: codec.Table) error{TableForked}!void {
    if (!std.mem.eql(u8, expected.message(), offered.message())) return error.TableForked;
}
