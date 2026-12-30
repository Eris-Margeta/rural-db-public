//! RS-02 bounded CAS cost: heads base image plus append-only heads journal.
//!
//! Base image `log/heads.bin`:
//!   RHEADS02: magic[8] | records | sha256[32]              (generation 0, ABI 1.5)
//!   RHEADS03: magic[8] | generation:u64le | records | sha256[32]
//!   records: (key_len:u16le, key, value[34])*, strictly ascending unsigned-byte key order.
//! Journal `log/heads.journal` (only valid next to an RHEADS03 base):
//!   header: "RHJRNL01" | generation:u64le | sha256(first 16 bytes)[32]   (48 bytes)
//!   record: body_len:u32le | body | sha256(body_len ‖ body)[32]
//!   body:   seq:u64le | count:u8 (1..16) | (key_len:u16le, key, has:u8 (0|1), value[34])*count
//! Each successful cas/cas_all appends exactly one record (append → fsync → acknowledge).
//! Records hold absolute values, so replay order equals write order.
//!
//! Generations: a fold writes a new RHEADS03 base with generation g+1 (temp + rename +
//! directory sync), then a fresh empty journal with generation g+1 (temp + rename + directory
//! sync). A journal with generation < base generation is stale (its records are already in the
//! base) and is ignored; generation > base is corruption. An RHEADS03 base is also the format
//! marker: an ABI 1.5 archive accepts only RHEADS02 and refuses the store.
const std = @import("std");

pub const Hash = [34]u8;
pub const base_v2_magic = "RHEADS02";
pub const base_v3_magic = "RHEADS03";
pub const journal_magic = "RHJRNL01";
pub const journal_name = "heads.journal";
pub const journal_tmp_name = "heads.journal.tmp";
pub const header_bytes: usize = 48;
pub const max_ops: usize = 16;
pub const max_key: usize = 512;
/// Largest record: 4 + 8 + 1 + 16 * (2 + 512 + 1 + 34) + 32.
pub const max_record_bytes: usize = 4 + 9 + max_ops * (2 + max_key + 1 + 34) + 32;
/// Format constant (not a timer): a record that would take the journal past this size
/// triggers a fold first. Bounds reopen replay (HJ-4) and amortises fold cost (HJ-3).
pub const fold_bytes: usize = 1 << 20;
/// Largest journal file a reader accepts.
pub const max_journal_bytes: usize = fold_bytes + max_record_bytes;
pub const max_records_bytes: usize = 64 * 1024 * 1024;
pub const max_base_bytes: usize = max_records_bytes + 48;

pub const Op = struct { key: []const u8, new: ?Hash };

/// H-05 (RO-2): the journal end a writer has made durable (fsync done) and published to
/// read handles. Bytes past it may be an in-flight record a failed fsync will unwind.
pub const Committed = struct { generation: u64, end: u64 };

/// The prefix of a whole journal file `bytes` a read handle may replay under `limit`:
/// up to `limit.end` for the published generation, only the header for any other
/// generation (a fold happened after the publication: the base carries those records).
pub fn committedPrefix(bytes: []const u8, limit: Committed) []const u8 {
    if (bytes.len < header_bytes) return bytes;
    const gen = std.mem.readInt(u64, bytes[8..16], .little);
    const end: u64 = if (gen == limit.generation) @max(limit.end, header_bytes) else header_bytes;
    return bytes[0..@intCast(@min(bytes.len, end))];
}

pub fn recordLen(ops: []const Op) usize {
    var n: usize = 4 + 9 + 32;
    for (ops) |op| n += 2 + op.key.len + 1 + 34;
    return n;
}

/// Encode one record into `out` (len == recordLen(ops)).
pub fn encodeRecord(out: []u8, seq: u64, ops: []const Op) void {
    std.debug.assert(ops.len >= 1 and ops.len <= max_ops and out.len == recordLen(ops));
    const body_len: u32 = @intCast(out.len - 4 - 32);
    std.mem.writeInt(u32, out[0..4], body_len, .little);
    std.mem.writeInt(u64, out[4..12], seq, .little);
    out[12] = @intCast(ops.len);
    var o: usize = 13;
    for (ops) |op| {
        std.mem.writeInt(u16, out[o..][0..2], @intCast(op.key.len), .little);
        o += 2;
        @memcpy(out[o..][0..op.key.len], op.key);
        o += op.key.len;
        out[o] = @intFromBool(op.new != null);
        o += 1;
        out[o..][0..34].* = op.new orelse @splat(0);
        o += 34;
    }
    std.crypto.hash.sha2.Sha256.hash(out[0..o], out[o..][0..32], .{});
}

pub fn encodeHeader(gen: u64) [header_bytes]u8 {
    var h: [header_bytes]u8 = undefined;
    @memcpy(h[0..8], journal_magic);
    std.mem.writeInt(u64, h[8..16], gen, .little);
    std.crypto.hash.sha2.Sha256.hash(h[0..16], h[16..48], .{});
    return h;
}

fn lessKey(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Encoded size of an image holding `record_bytes` of (len,key,value) records.
pub fn imageLen(record_bytes: usize) usize {
    return 8 + 8 + record_bytes + 32;
}

/// RHEADS03 image of `keys` with generation `gen`. Caller owns the result.
pub fn encodeImage(a: std.mem.Allocator, keys: *const std.StringHashMap(Hash), gen: u64) ![]u8 {
    const names = try a.alloc([]const u8, keys.count());
    defer a.free(names);
    var it = keys.keyIterator();
    var count: usize = 0;
    var total: usize = 0;
    while (it.next()) |key| {
        names[count] = key.*;
        count += 1;
        total += 2 + key.len + 34;
    }
    if (total > max_records_bytes) return error.LogLimitExceeded;
    std.mem.sort([]const u8, names, {}, lessKey);
    const data = try a.alloc(u8, imageLen(total));
    errdefer a.free(data);
    @memcpy(data[0..8], base_v3_magic);
    std.mem.writeInt(u64, data[8..16], gen, .little);
    var o: usize = 16;
    for (names) |key| {
        std.mem.writeInt(u16, data[o..][0..2], @intCast(key.len), .little);
        o += 2;
        @memcpy(data[o..][0..key.len], key);
        o += key.len;
        data[o..][0..34].* = keys.get(key).?;
        o += 34;
    }
    std.crypto.hash.sha2.Sha256.hash(data[0..o], data[o..][0..32], .{});
    return data;
}

/// Verified base image: generation (0 for RHEADS02) and the record region.
pub const Base = struct { generation: u64, records: []const u8 };

pub fn checkBase(bytes: []const u8) error{Corrupt}!Base {
    if (bytes.len < 40 or bytes.len > max_base_bytes) return error.Corrupt;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.Corrupt;
    if (std.mem.eql(u8, bytes[0..8], base_v2_magic)) return .{ .generation = 0, .records = bytes[8 .. bytes.len - 32] };
    if (std.mem.eql(u8, bytes[0..8], base_v3_magic)) {
        if (bytes.len < 48) return error.Corrupt;
        const gen = std.mem.readInt(u64, bytes[8..16], .little);
        if (gen == 0) return error.Corrupt;
        return .{ .generation = gen, .records = bytes[16 .. bytes.len - 32] };
    }
    return error.Corrupt;
}

/// Replay outcome. `valid_end` is the byte length of the verified prefix; bytes past it
/// are a torn, never-acknowledged tail (HJ-5).
pub const Replay = struct {
    generation: u64,
    stale: bool = false,
    records: u64 = 0,
    last_seq: u64 = 0,
    valid_end: u64 = 0,
    torn_bytes: u64 = 0,
};

pub fn validKey(key: []const u8) bool {
    return key.len != 0 and key.len <= max_key;
}

/// Parse a record body; when `apply` is non-null, applies it to the map (owning keys).
fn applyBody(a: std.mem.Allocator, keys: ?*std.StringHashMap(Hash), body: []const u8) !void {
    if (body.len < 9) return error.Corrupt;
    const count = body[8];
    if (count == 0 or count > max_ops) return error.Corrupt;
    var o: usize = 9;
    var seen: [max_ops][]const u8 = undefined;
    for (0..count) |i| {
        if (body.len - o < 2) return error.Corrupt;
        const len = std.mem.readInt(u16, body[o..][0..2], .little);
        o += 2;
        if (len == 0 or len > max_key or body.len - o < @as(usize, len) + 35) return error.Corrupt;
        const key = body[o..][0..len];
        o += len;
        for (seen[0..i]) |prior| if (std.mem.eql(u8, prior, key)) return error.Corrupt;
        seen[i] = key;
        const has = body[o];
        o += 1;
        const value: Hash = body[o..][0..34].*;
        o += 34;
        if (has > 1) return error.Corrupt;
        if (has == 0 and !std.mem.allEqual(u8, &value, 0)) return error.Corrupt;
    }
    if (o != body.len) return error.Corrupt;
    const map = keys orelse return;
    o = 9;
    for (0..count) |_| {
        const len = std.mem.readInt(u16, body[o..][0..2], .little);
        const key = body[o + 2 ..][0..len];
        o += 2 + len;
        const has = body[o] == 1;
        const value: Hash = body[o + 1 ..][0..34].*;
        o += 35;
        if (has) {
            if (map.getPtr(key)) |slot| {
                slot.* = value;
            } else {
                const owned = try a.dupe(u8, key);
                errdefer a.free(owned);
                try map.put(owned, value);
            }
        } else if (map.fetchRemove(key)) |removed| a.free(removed.key);
    }
}

/// True when a complete, checksummed record with a sequence after `last_seq` starts
/// anywhere in `bytes[from..]`: then the damage before it is not the final record.
fn laterRecord(bytes: []const u8, from: usize, last_seq: u64) bool {
    var p = from;
    while (p + 4 + 9 + 32 <= bytes.len) : (p += 1) {
        const body_len = std.mem.readInt(u32, bytes[p..][0..4], .little);
        if (body_len < 9) continue;
        const total = 4 + @as(usize, body_len) + 32;
        if (total > max_record_bytes or total > bytes.len - p) continue;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes[p..][0 .. 4 + body_len], &digest, .{});
        if (!std.mem.eql(u8, &digest, bytes[p + 4 + body_len ..][0..32])) continue;
        if (std.mem.readInt(u64, bytes[p + 4 ..][0..8], .little) > last_seq) return true;
    }
    return false;
}

/// Verify `bytes` (a whole journal file) against base generation `base_gen` and apply
/// its records to `keys`. Torn tail = the bad bytes are the final record only: an
/// incomplete last record, a bad checksum ending exactly at EOF, or a garbage length,
/// and in every case no complete checksummed later record follows (HJ-5). Anything
/// else invalid, including mid-file damage, is corruption: acknowledged records are
/// never silently dropped.
pub fn replay(a: std.mem.Allocator, keys: *std.StringHashMap(Hash), bytes: []const u8, base_gen: u64) !Replay {
    if (bytes.len < header_bytes or bytes.len > max_journal_bytes) return error.Corrupt;
    const expect = encodeHeader(std.mem.readInt(u64, bytes[8..16], .little));
    if (!std.mem.eql(u8, bytes[0..header_bytes], &expect)) return error.Corrupt;
    const gen = std.mem.readInt(u64, bytes[8..16], .little);
    if (gen == 0 or gen > base_gen) return error.Corrupt;
    var result: Replay = .{ .generation = gen, .valid_end = header_bytes };
    if (gen < base_gen) {
        result.stale = true;
        return result;
    }
    var o: usize = header_bytes;
    while (o < bytes.len) {
        const rest = bytes.len - o;
        if (rest < 4) break; // torn length prefix
        const body_len = std.mem.readInt(u32, bytes[o..][0..4], .little);
        const total = 4 + @as(usize, body_len) + 32;
        if (body_len < 9 or total > max_record_bytes) {
            // A garbage length can only be the torn last record.
            if (rest <= max_record_bytes and !laterRecord(bytes, o + 1, result.last_seq)) break;
            return error.Corrupt;
        }
        if (total > rest) {
            // Incomplete last record, unless a damaged length hides later records.
            if (!laterRecord(bytes, o + 1, result.last_seq)) break;
            return error.Corrupt;
        }
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes[o..][0 .. 4 + body_len], &digest, .{});
        if (!std.mem.eql(u8, &digest, bytes[o + 4 + body_len ..][0..32])) {
            // Torn final write, unless a damaged length swallowed later records.
            if (total == rest and !laterRecord(bytes, o + 1, result.last_seq)) break;
            return error.Corrupt;
        }
        const body = bytes[o + 4 ..][0..body_len];
        const seq = std.mem.readInt(u64, body[0..8], .little);
        if (seq != result.last_seq + 1) return error.Corrupt;
        try applyBody(a, null, body);
        try applyBody(a, keys, body);
        result.last_seq = seq;
        result.records += 1;
        o += total;
    }
    result.valid_end = o;
    result.torn_bytes = bytes.len - o;
    return result;
}

/// Read-only materialised heads of a log directory: base image plus journal replay.
/// Never repairs. Used by fsck, maintenance and the tiered store.
pub const State = struct {
    allocator: std.mem.Allocator,
    keys: std.StringHashMap(Hash),
    base_generation: u64 = 0,
    journal: ?Replay = null,
    pub fn deinit(self: *State) void {
        var it = self.keys.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.keys.deinit();
    }
};

pub fn parseRecords(a: std.mem.Allocator, keys: *std.StringHashMap(Hash), records: []const u8) !void {
    var offset: usize = 0;
    var previous: ?[]const u8 = null;
    while (offset < records.len) {
        if (records.len - offset < 2) return error.Corrupt;
        const len = std.mem.readInt(u16, records[offset..][0..2], .little);
        if (len == 0 or len > 512 or records.len - offset < 2 + @as(usize, len) + 34) return error.Corrupt;
        const key = records[offset + 2 ..][0..len];
        if (previous) |prev| if (std.mem.order(u8, prev, key) != .lt) return error.Corrupt;
        const value: Hash = records[offset + 2 + len ..][0..34].*;
        const owned = try a.dupe(u8, key);
        errdefer a.free(owned);
        try keys.put(owned, value);
        previous = key;
        offset += 2 + @as(usize, len) + 34;
    }
}

/// Decode base bytes and optional journal bytes into a materialised state.
pub fn materialize(a: std.mem.Allocator, base: []const u8, journal: ?[]const u8) !State {
    const checked = try checkBase(base);
    var state: State = .{ .allocator = a, .keys = std.StringHashMap(Hash).init(a), .base_generation = checked.generation };
    errdefer state.deinit();
    try parseRecords(a, &state.keys, checked.records);
    if (journal) |bytes| state.journal = try replay(a, &state.keys, bytes, checked.generation);
    return state;
}

pub fn readOptional(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, name: []const u8, limit: usize) !?[]u8 {
    const file = dir.openFile(io, name, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size > limit) return error.Corrupt;
    const size: usize = @intCast(stat.size);
    const bytes = try a.alloc(u8, size);
    errdefer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != size) return error.Corrupt;
    return bytes;
}

/// Load heads.bin (required) and heads.journal (optional) from a log directory.
pub fn load(a: std.mem.Allocator, io: std.Io, log: std.Io.Dir) !State {
    const base = (try readOptional(a, io, log, "heads.bin", max_base_bytes)) orelse return error.Corrupt;
    defer a.free(base);
    const journal = try readOptional(a, io, log, journal_name, max_journal_bytes);
    defer if (journal) |j| a.free(j);
    return materialize(a, base, journal);
}

const t = std.testing;

fn testHash(b: u8) Hash {
    var h: Hash = @splat(b);
    h[0] = 0x12;
    h[1] = 32;
    return h;
}

test "journal replay applies records, ignores stale and truncates torn tails" {
    const a = t.allocator;
    var keys = std.StringHashMap(Hash).init(a);
    defer {
        var it = keys.keyIterator();
        while (it.next()) |k| a.free(k.*);
        keys.deinit();
    }
    const base = try encodeImage(a, &keys, 3);
    defer a.free(base);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try buf.appendSlice(a, &encodeHeader(3));
    const r1 = [_]Op{ .{ .key = "a", .new = testHash(1) }, .{ .key = "b", .new = testHash(2) } };
    const r2 = [_]Op{.{ .key = "a", .new = null }};
    var rec: [max_record_bytes]u8 = undefined;
    encodeRecord(rec[0..recordLen(&r1)], 1, &r1);
    try buf.appendSlice(a, rec[0..recordLen(&r1)]);
    encodeRecord(rec[0..recordLen(&r2)], 2, &r2);
    try buf.appendSlice(a, rec[0..recordLen(&r2)]);
    const full = buf.items.len;
    {
        var s = try materialize(a, base, buf.items);
        defer s.deinit();
        try t.expectEqual(@as(u32, 1), s.keys.count());
        try t.expectEqual(testHash(2), s.keys.get("b").?);
        try t.expectEqual(@as(u64, 2), s.journal.?.records);
        try t.expectEqual(@as(u64, 0), s.journal.?.torn_bytes);
    }
    // Every cut inside the last record is a torn tail, never corruption.
    for (full - recordLen(&r2) + 1..full) |cut| {
        var s = try materialize(a, base, buf.items[0..cut]);
        defer s.deinit();
        try t.expectEqual(@as(u32, 2), s.keys.count());
        try t.expectEqual(@as(u64, full - recordLen(&r2)), s.journal.?.valid_end);
    }
    // A flipped byte in the first record (followed by a good one) is corruption.
    buf.items[header_bytes + 20] ^= 1;
    try t.expectError(error.Corrupt, materialize(a, base, buf.items));
    buf.items[header_bytes + 20] ^= 1;
    // Torn final record with a garbage (zeroed) length: torn, earlier records kept.
    {
        const r1_end = header_bytes + recordLen(&r1);
        var torn: std.ArrayList(u8) = .empty;
        defer torn.deinit(a);
        try torn.appendSlice(a, buf.items[0..r1_end]);
        try torn.appendNTimes(a, 0, recordLen(&r2));
        var s = try materialize(a, base, torn.items);
        defer s.deinit();
        try t.expectEqual(@as(u32, 2), s.keys.count());
        try t.expectEqual(@as(u64, r1_end), s.journal.?.valid_end);
        // Bad checksum on the final record that ends at EOF: torn.
        @memcpy(torn.items[r1_end..], buf.items[r1_end..full]);
        torn.items[full - 1] ^= 1;
        var s2 = try materialize(a, base, torn.items);
        defer s2.deinit();
        try t.expectEqual(@as(u64, r1_end), s2.journal.?.valid_end);
    }
    // Mid-file damage near the end (a good record still follows) is corruption, never a
    // torn tail: zeroed length, garbage length, inflated length to EOF, oversized length.
    for ([_]u32{ 0, 5, @intCast(full - header_bytes - 36), @intCast(full - header_bytes - 36 + 1), 0xffff_ffff }) |bad| {
        var copy = try a.dupe(u8, buf.items);
        defer a.free(copy);
        std.mem.writeInt(u32, copy[header_bytes..][0..4], bad, .little);
        try t.expectError(error.Corrupt, materialize(a, base, copy));
    }
    // Stale journal (older generation) is ignored; newer is corruption.
    const base4 = try encodeImage(a, &keys, 4);
    defer a.free(base4);
    {
        var s = try materialize(a, base4, buf.items);
        defer s.deinit();
        try t.expect(s.journal.?.stale);
        try t.expectEqual(@as(u32, 0), s.keys.count());
    }
    const base2 = try encodeImage(a, &keys, 2);
    defer a.free(base2);
    try t.expectError(error.Corrupt, materialize(a, base2, buf.items));
}
