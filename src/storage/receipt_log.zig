//! Pure GROVE receipt records and SHA-256 chain hashing (SPEC sections 1 and 4).
//! Depends only on std; decoded fields borrow the input bytes.
const std = @import("std");
const faultio = @import("grove_fault_io.zig");
const hj = @import("heads_journal.zig");
/// Test seam (test builds only): runs in loadKeys between the heads.bin read and the
/// heads.journal read, where a concurrent writer fold can land (H-04).
pub var test_after_base_read: ?*const fn () void = null;
pub const heads_journal = hj;

pub const Hash = [34]u8;
pub const CasResult = union(enum) { swapped, mismatch: ?Hash };
pub const max_field_bytes: usize = 1 << 20;
pub const genesis: Hash = .{ 0x12, 0x20 } ++ .{0} ** 32;
pub const Receipt = struct { seq: u64, prev: Hash, hash: Hash, kind: []const u8, at: []const u8, body: []const u8 };
pub const Error = error{ InvalidNode, InvalidKey, InvalidRecord, FieldTooLarge };

fn allocationCount(comptime Size: type, comptime Row: type, rows: u64) error{LogLimitExceeded}!Size {
    const count = std.math.cast(Size, rows) orelse return error.LogLimitExceeded;
    _ = std.math.mul(Size, count, @sizeOf(Row)) catch return error.LogLimitExceeded;
    return count;
}

fn readCount(comptime Size: type, sequence: u64, from: u64, limit: u64) error{LogLimitExceeded}!Size {
    // Both serving paths reject zero before asking for a one-based range.
    std.debug.assert(from != 0);
    const available = if (from > sequence) 0 else sequence - from + 1;
    return allocationCount(Size, Receipt, @min(limit, available));
}

pub fn chainHash(prev: Hash, kind: []const u8, at: []const u8, body: []const u8) Hash {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(&prev);
    hasher.update(kind);
    hasher.update("\n");
    hasher.update(at);
    hasher.update("\n");
    hasher.update(body);
    var result = genesis;
    hasher.final(result[2..34]);
    return result;
}

/// GROVE contract 1.0.0 (§2.9). Binary receipts retain the phase-1 layout.
pub const v1 = struct {
    const max_body_bytes = 16_384;
    const hashed_format = "{{\"at\":\"{s}\",\"body\":{s},\"kind\":\"{s}\",\"node\":\"{s}\",\"prev_hash\":\"{s}\",\"seq\":{d}}}";

    fn validHash(hash: Hash) bool {
        return hash[0] == 0x12 and hash[1] == 0x20;
    }

    fn validateNodeField(node: []const u8) Error!void {
        if (node.len == 0 or node.len > 32) return error.InvalidRecord;
        for (node) |c| switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '_' => {},
            else => return error.InvalidRecord,
        };
    }

    fn validTimestamp(at: []const u8) bool {
        if (at.len != 20) return false;
        for (at, 0..) |c, i| {
            const valid = switch (i) {
                4, 7 => c == '-',
                10 => c == 'T',
                13, 16 => c == ':',
                19 => c == 'Z',
                else => std.ascii.isDigit(c),
            };
            if (!valid) return false;
        }
        const year = std.fmt.parseInt(u16, at[0..4], 10) catch return false;
        const month = std.fmt.parseInt(u8, at[5..7], 10) catch return false;
        const day = std.fmt.parseInt(u8, at[8..10], 10) catch return false;
        const days: u8 = switch (month) {
            4, 6, 9, 11 => 30,
            2 => if (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)) 29 else 28,
            1, 3, 5, 7, 8, 10, 12 => 31,
            else => return false,
        };
        const hour = std.fmt.parseInt(u8, at[11..13], 10) catch return false;
        const minute = std.fmt.parseInt(u8, at[14..16], 10) catch return false;
        const second = std.fmt.parseInt(u8, at[17..19], 10) catch return false;
        return day >= 1 and day <= days and hour < 24 and minute < 60 and second < 60;
    }

    fn validateFields(node: []const u8, kind: []const u8, at: []const u8, body: []const u8) Error!void {
        if (body.len > max_body_bytes) return error.FieldTooLarge;
        try validateNodeField(node);
        if (kind.len == 0 or kind.len > 32 or !std.ascii.isLower(kind[0])) return error.InvalidRecord;
        for (kind) |c| if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '_') return error.InvalidRecord;
        if (!validTimestamp(at) or body.len < 2 or body[0] != '{' or body[body.len - 1] != '}') return error.InvalidRecord;
    }

    fn predecessor(prev: Hash, hex: *[64]u8) []const u8 {
        if (std.mem.eql(u8, &prev, &genesis)) return "GENESIS";
        hex.* = std.fmt.bytesToHex(prev[2..].*, .lower);
        return hex;
    }

    fn validateEnvelope(node: []const u8, seq: u64, prev: Hash, kind: []const u8, at: []const u8, body: []const u8) Error!void {
        try validateFields(node, kind, at, body);
        if (!validHash(prev) or seq == 0 or (seq == 1) != std.mem.eql(u8, &prev, &genesis)) return error.InvalidRecord;
    }

    /// Caller owns the returned text; body is already canonical and is copied verbatim.
    pub fn hashedText(allocator: std.mem.Allocator, node: []const u8, seq: u64, prev: Hash, kind: []const u8, at: []const u8, body: []const u8) ![]u8 {
        try validateEnvelope(node, seq, prev, kind, at, body);
        var hex: [64]u8 = undefined;
        return std.fmt.allocPrint(allocator, hashed_format, .{ at, body, kind, node, predecessor(prev, &hex), seq });
    }

    pub fn chainHash(allocator: std.mem.Allocator, node: []const u8, seq: u64, prev: Hash, kind: []const u8, at: []const u8, body: []const u8) !Hash {
        const text = try hashedText(allocator, node, seq, prev, kind, at, body);
        defer allocator.free(text);
        return hashText(prev, text);
    }

    fn hashText(prev: Hash, text: []const u8) Hash {
        var hex: [64]u8 = undefined;
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(predecessor(prev, &hex));
        hasher.update(text);
        var hash = genesis;
        hasher.final(hash[2..]);
        return hash;
    }

    pub fn verifyNext(node: []const u8, prev_seq: u64, prev_hash: Hash, r: Receipt) bool {
        if (prev_seq == std.math.maxInt(u64) or r.seq != prev_seq + 1 or !std.mem.eql(u8, &r.prev, &prev_hash) or !validHash(r.hash)) return false;
        // Bounded scratch: format literal plus maximum field widths and u64 decimal.
        var scratch: [hashed_format.len + 20 + max_body_bytes + 32 + 32 + 64 + 20]u8 = undefined;
        validateEnvelope(node, r.seq, r.prev, r.kind, r.at, r.body) catch return false;
        var hex: [64]u8 = undefined;
        const text = std.fmt.bufPrint(&scratch, hashed_format, .{ r.at, r.body, r.kind, node, predecessor(r.prev, &hex), r.seq }) catch return false;
        return std.mem.eql(u8, &r.hash, &hashText(r.prev, text));
    }

    pub fn receiptText(allocator: std.mem.Allocator, node: []const u8, r: Receipt) ![]u8 {
        try validateEnvelope(node, r.seq, r.prev, r.kind, r.at, r.body);
        if (!validHash(r.hash)) return error.InvalidRecord;
        var prev_hex: [64]u8 = undefined;
        const hash_hex = std.fmt.bytesToHex(r.hash[2..].*, .lower);
        return std.fmt.allocPrint(allocator, "{{\"at\":\"{s}\",\"body\":{s},\"hash\":\"{s}\",\"kind\":\"{s}\",\"node\":\"{s}\",\"prev_hash\":\"{s}\",\"seq\":{d}}}", .{ r.at, r.body, hash_hex, r.kind, node, predecessor(r.prev, &prev_hex), r.seq });
    }
};

pub fn validateNode(node: []const u8) Error!void {
    if (node.len == 0 or node.len > 32) return error.InvalidNode;
    for (node) |c| switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '_' => {},
        else => return error.InvalidNode,
    };
}

pub fn validateKey(key: []const u8) Error!void {
    if (key.len == 0 or key.len > 512) return error.InvalidKey;
}

pub fn encodedLen(r: Receipt) usize {
    return 88 + r.kind.len + r.at.len + r.body.len;
}

pub fn encode(allocator: std.mem.Allocator, r: Receipt) (Error || std.mem.Allocator.Error)![]u8 {
    const bytes = try allocEncoding(allocator, r.kind, r.at, r.body);
    encodeInto(bytes, r);
    return bytes;
}

pub fn allocEncoding(allocator: std.mem.Allocator, kind: []const u8, at: []const u8, body: []const u8) (Error || std.mem.Allocator.Error)![]u8 {
    inline for (.{ kind, at, body }) |field| {
        if (field.len > max_field_bytes) return error.FieldTooLarge;
    }
    return allocator.alloc(u8, 88 + kind.len + at.len + body.len);
}

pub fn encodeInto(bytes: []u8, r: Receipt) void {
    std.debug.assert(bytes.len == encodedLen(r));
    std.mem.writeInt(u64, bytes[0..8], r.seq, .little);
    @memcpy(bytes[8..42], &r.prev);
    @memcpy(bytes[42..76], &r.hash);
    var offset: usize = 76;
    inline for (.{ r.kind, r.at, r.body }) |field| {
        std.mem.writeInt(u32, bytes[offset..][0..4], @intCast(field.len), .little);
        offset += 4;
        @memcpy(bytes[offset..][0..field.len], field);
        offset += field.len;
    }
}

pub fn decode(bytes: []const u8) Error!struct { receipt: Receipt, consumed: usize } {
    if (bytes.len < 88) return error.InvalidRecord;
    var r: Receipt = .{
        .seq = std.mem.readInt(u64, bytes[0..8], .little),
        .prev = bytes[8..42].*,
        .hash = bytes[42..76].*,
        .kind = "",
        .at = "",
        .body = "",
    };
    var offset: usize = 76;
    inline for (.{ &r.kind, &r.at, &r.body }) |field| {
        if (bytes.len - offset < 4) return error.InvalidRecord;
        const len = std.mem.readInt(u32, bytes[offset..][0..4], .little);
        offset += 4;
        if (len > max_field_bytes or len > bytes.len - offset) return error.InvalidRecord;
        field.* = bytes[offset..][0..len];
        offset += len;
    }
    return .{ .receipt = r, .consumed = offset };
}

pub fn verifyNext(prev_seq: u64, prev_hash: Hash, r: Receipt) bool {
    if (prev_seq == std.math.maxInt(u64)) return false;
    return r.seq == prev_seq + 1 and std.mem.eql(u8, &r.prev, &prev_hash) and
        std.mem.eql(u8, &r.hash, &chainHash(r.prev, r.kind, r.at, r.body));
}

const timestamp = "2026-10-24T00:00:00Z";
fn sample() Receipt {
    return .{ .seq = 1, .prev = genesis, .hash = chainHash(genesis, "t", timestamp, "{\"i\":1}"), .kind = "t", .at = timestamp, .body = "{\"i\":1}" };
}

test "golden chain and verifyNext mutations" {
    const r = sample();
    try std.testing.expectEqualStrings("1220f67454e9253574e5b639eeb302a2b81cd33a13cae757516514fe5bff32c6c17c", &std.fmt.bytesToHex(r.hash, .lower));
    var next = r;
    next.seq = 2;
    next.prev = r.hash;
    next.body = "{\"i\":2}";
    next.hash = chainHash(next.prev, next.kind, next.at, next.body);
    try std.testing.expectEqualStrings("122024ae69b56a685cc4b144996eff79a3d41f39bd83a11ff13f8584d808e6f5b86c", &std.fmt.bytesToHex(next.hash, .lower));
    try std.testing.expect(verifyNext(0, genesis, r));
    try std.testing.expect(verifyNext(1, r.hash, next));
    var changed = next;
    changed.seq = 3;
    try std.testing.expect(!verifyNext(1, r.hash, changed));
    changed = next;
    changed.prev[2] ^= 1;
    try std.testing.expect(!verifyNext(1, r.hash, changed));
    changed = next;
    changed.kind = "other";
    try std.testing.expect(!verifyNext(1, r.hash, changed));
    changed = next;
    changed.body = "other";
    try std.testing.expect(!verifyNext(1, r.hash, changed));
    try std.testing.expect(!verifyNext(std.math.maxInt(u64), r.hash, next));
}

test "round trip empty fields and concatenated records" {
    const allocator = std.testing.allocator;
    const r = sample();
    var empty = r;
    empty.seq = 2;
    empty.kind = "";
    empty.at = "";
    empty.body = "";
    const first = try encode(allocator, r);
    defer allocator.free(first);
    const second = try encode(allocator, empty);
    defer allocator.free(second);
    const joined = try std.mem.concat(allocator, u8, &.{ first, second });
    defer allocator.free(joined);
    const a = try decode(joined);
    const b = try decode(joined[a.consumed..]);
    try std.testing.expectEqualDeep(r, a.receipt);
    try std.testing.expectEqualDeep(empty, b.receipt);
    try std.testing.expectEqual(encodedLen(r), a.consumed);
    try std.testing.expectEqual(joined.len, a.consumed + b.consumed);
    try std.testing.expect(a.receipt.kind.ptr == joined[80..].ptr);
}

test "every truncation and oversized fields" {
    const allocator = std.testing.allocator;
    const bytes = try encode(allocator, sample());
    defer allocator.free(bytes);
    for (0..bytes.len) |len| try std.testing.expectError(error.InvalidRecord, decode(bytes[0..len]));
    std.mem.writeInt(u32, bytes[76..80], max_field_bytes + 1, .little);
    try std.testing.expectError(error.InvalidRecord, decode(bytes));
    std.mem.writeInt(u32, bytes[76..80], max_field_bytes, .little);
    try std.testing.expectError(error.InvalidRecord, decode(bytes));
    const large = try allocator.alloc(u8, max_field_bytes + 1);
    defer allocator.free(large);
    for (0..3) |i| {
        var r = sample();
        switch (i) {
            0 => r.kind = large,
            1 => r.at = large,
            else => r.body = large,
        }
        try std.testing.expectError(error.FieldTooLarge, encode(allocator, r));
    }
}

test "node and key validation table" {
    const cases = [_]struct { value: []const u8, node_ok: bool }{
        .{ .value = "", .node_ok = false },
        .{ .value = "a", .node_ok = true },
        .{ .value = "a" ** 32, .node_ok = true },
        .{ .value = "a" ** 33, .node_ok = false },
        .{ .value = "a" ** 64, .node_ok = false },
        .{ .value = "a" ** 65, .node_ok = false },
        .{ .value = "conf-src", .node_ok = true },
        .{ .value = "a b", .node_ok = false },
        .{ .value = "a/b", .node_ok = false },
    };
    for (cases) |case| {
        if (case.node_ok) try validateNode(case.value) else try std.testing.expectError(error.InvalidNode, validateNode(case.value));
        if (case.value.len != 0) try validateKey(case.value) else try std.testing.expectError(error.InvalidKey, validateKey(case.value));
    }
    try validateNode("AZaz09-_");
    try validateKey("k" ** 512);
    try std.testing.expectError(error.InvalidKey, validateKey("k" ** 513));
}

const Io = std.Io;
const codec = @import("frame.zig");
pub const Options = struct { segment_bytes: u64 = 64 * 1024 * 1024, max_payload: usize = 3 << 20, sync: bool = true, chain_v1: bool = false };
const Index = struct { segment: u32, offset: u64, len: u32 };
pub const RepairedTail = struct { node: []u8, segment: u32, valid_bytes: u64, dropped_bytes: u64, last_seq: u64 };
const Node = struct {
    seq: u64 = 0,
    hash: Hash = genesis,
    segment: u32 = 1,
    size: u64 = 0,
    index: std.ArrayList(Index) = .empty,
};

pub fn freeReceipt(allocator: std.mem.Allocator, r: Receipt) void {
    allocator.free(r.kind);
    allocator.free(r.at);
    allocator.free(r.body);
}
pub fn freeReceipts(allocator: std.mem.Allocator, rs: []Receipt) void {
    for (rs) |r| freeReceipt(allocator, r);
    allocator.free(rs);
}
fn ownReceipt(a: std.mem.Allocator, r: Receipt) !Receipt {
    var result = r;
    result.kind = try a.dupe(u8, r.kind);
    errdefer a.free(result.kind);
    result.at = try a.dupe(u8, r.at);
    errdefer a.free(result.at);
    result.body = try a.dupe(u8, r.body);
    return result;
}
fn equalReceipt(a: Receipt, b: Receipt) bool {
    return a.seq == b.seq and std.mem.eql(u8, &a.prev, &b.prev) and
        std.mem.eql(u8, &a.hash, &b.hash) and std.mem.eql(u8, a.kind, b.kind) and
        std.mem.eql(u8, a.at, b.at) and std.mem.eql(u8, a.body, b.body);
}
fn segmentName(buf: *[14]u8, number: u32) ![]const u8 {
    if (number == 0 or number > 999999) return error.LogLimitExceeded;
    return std.fmt.bufPrint(buf, "seg-{d:0>6}.log", .{number});
}
fn syncDir(dir: Io.Dir, io: Io) !void {
    const f = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer f.close(io);
    try f.sync(io);
}

/// Owned, read-only RHEADS02/RHEADS03 base-image decoder for offline inspection. No legacy
/// fallback. A journaled store is materialised with `heads_journal.load`.
pub const Heads = struct {
    allocator: std.mem.Allocator,
    keys: std.StringHashMap(Hash),
    generation: u64 = 0,
    pub fn deinit(self: *Heads) void {
        var it = self.keys.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.keys.deinit();
    }
};
pub fn decodeHeads(a: std.mem.Allocator, bytes: []const u8) !Heads {
    const base = try hj.checkBase(bytes);
    var result = Heads{ .allocator = a, .keys = std.StringHashMap(Hash).init(a), .generation = base.generation };
    errdefer result.deinit();
    try parseHeadRecords(a, &result.keys, base.records);
    return result;
}
fn parseHeadRecords(a: std.mem.Allocator, keys: *std.StringHashMap(Hash), records: []const u8) !void {
    return hj.parseRecords(a, keys, records);
}

/// Bounded, owned operational rows. Values are digests for CAS and empty for
/// nodes. Enumeration copies only the selected page from already resident maps.
pub const EnumerationRow = struct {
    key: []const u8,
    value: []const u8,
    pub fn deinit(self: EnumerationRow, a: std.mem.Allocator) void {
        a.free(self.key);
        a.free(self.value);
    }
};
pub const EnumerationPage = struct {
    rows: []EnumerationRow,
    more: bool,
    pub fn deinit(self: EnumerationPage, a: std.mem.Allocator) void {
        for (self.rows) |row| row.deinit(a);
        a.free(self.rows);
    }
};
const Enumeration = struct {
    a: std.mem.Allocator,
    selected: []EnumerationRow, // borrowed keys/values, valid under log mutex
    count: usize = 0,
    after: []const u8,
    fn init(a: std.mem.Allocator, after: []const u8, limit: u32) !Enumeration {
        if (limit == 0 or limit > 1024 or after.len > 512) return error.InvalidScan;
        return .{ .a = a, .after = after, .selected = try a.alloc(EnumerationRow, @as(usize, limit) + 1) };
    }
    fn deinit(self: Enumeration) void {
        self.a.free(self.selected);
    }
    fn offer(self: *Enumeration, row: EnumerationRow) void {
        if (std.mem.order(u8, row.key, self.after) != .gt) return;
        var i: usize = 0;
        while (i < self.count and std.mem.order(u8, self.selected[i].key, row.key) == .lt) : (i += 1) {}
        if (i == self.selected.len) return;
        const end = @min(self.count, self.selected.len - 1);
        std.mem.copyBackwards(EnumerationRow, self.selected[i + 1 .. end + 1], self.selected[i..end]);
        self.selected[i] = row;
        self.count = @min(self.count + 1, self.selected.len);
    }
    fn finish(self: *Enumeration) !EnumerationPage {
        const rows = try self.a.alloc(EnumerationRow, @min(self.count, self.selected.len - 1));
        var done: usize = 0;
        errdefer {
            for (rows[0..done]) |row| row.deinit(self.a);
            self.a.free(rows);
        }
        for (rows, self.selected[0..rows.len]) |*row, selected| {
            const key = try self.a.dupe(u8, selected.key);
            errdefer self.a.free(key);
            row.* = .{ .key = key, .value = try self.a.dupe(u8, selected.value) };
            done += 1;
        }
        return .{ .rows = rows, .more = self.count == self.selected.len };
    }
};

pub const ReceiptLog = struct {
    allocator: std.mem.Allocator,
    io: Io,
    dir: Io.Dir,
    options: Options,
    nodes: std.StringHashMap(Node),
    poisoned: bool = false,
    repaired_tails: u64 = 0,
    /// Detail of each repaired tail of this handle (RS-08); length equals repaired_tails.
    repairs: std.ArrayList(RepairedTail) = .empty,
    pending_repair: ?struct { segment: u32, valid: u64, dropped: u64 } = null,
    mutex: Io.Mutex = .init,
    keys: std.StringHashMap(Hash),
    /// RS-02: generation of log/heads.bin (0 = RHEADS02/legacy/none).
    heads_gen: u64 = 0,
    /// A journal of `heads_gen` exists; its verified prefix ends at `journal_end`.
    journal_live: bool = false,
    journal_end: u64 = 0,
    journal_seq: u64 = 0,
    /// Unacknowledged torn journal bytes found at open; truncated before the next append.
    journal_torn: u64 = 0,
    /// K1: set before `loadKeys` by an open that will serve writes. `loadJournal` then keeps the
    /// journal bytes it replayed in `journal_unsealed` until `sealJournal` has made them durable.
    journal_seal: bool = false,
    journal_unsealed: ?[]u8 = null,
    /// Torn journal bytes reported at open (HJ-5).
    heads_journal_torn: u64 = 0,
    /// H-04: RHEADS03 generation of the heads.bin this load read (null = none yet).
    loaded_base_gen: ?u64 = null,
    /// H-05: read handles replay the journal only up to this published committed end.
    journal_committed: ?hj.Committed = null,
    /// Encoded size of the key records of the materialised image (bound 64 MiB).
    image_bytes: usize = 0,
    /// Bytes written to log/ by CAS publication (journal records, folds); RS-02 evidence.
    heads_bytes_written: u64 = 0,
    heads_folds: u64 = 0,
    /// RK-06b stage B: journal records appended by `casDeferred` and not yet synced.
    heads_unsynced: u64 = 0,

    fault: faultio.State = .{},
    fault_parent: faultio.Link = faultio.none,
    fn faults(self: *ReceiptLog) faultio.Link {
        if (@import("builtin").is_test) return self.fault_parent orelse &self.fault;
        return {};
    }

    pub fn open(allocator: std.mem.Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options) !ReceiptLog {
        try validateNode(name);
        if (options.segment_bytes == 0 or options.max_payload > std.math.maxInt(u32) - codec.header_size) return error.InvalidLimits;
        // FORMAT belongs to the store root, not log/. Its presence forbids
        // legacy heads, even if the marker itself is damaged. Full FORMAT
        // admission/identity validation belongs to the store-open integration.
        const require_v2_heads = if (parent.statFile(io, "FORMAT", .{})) |_| true else |err| switch (err) {
            error.FileNotFound => false,
            else => return err,
        };
        parent.createDir(io, name, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const dir = try parent.openDir(io, name, .{});
        if (options.sync) syncDir(parent, io) catch |err| {
            dir.close(io);
            return err;
        };
        var result: ReceiptLog = .{ .allocator = allocator, .io = io, .dir = dir, .options = options, .nodes = std.StringHashMap(Node).init(allocator), .keys = std.StringHashMap(Hash).init(allocator) };
        errdefer result.close();
        result.journal_seal = options.sync;
        try result.loadKeys(require_v2_heads);
        try result.sealJournal();
        if (options.sync) try syncDir(dir, io);
        return result;
    }
    pub fn close(self: *ReceiptLog) void {
        var it = self.nodes.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.index.deinit(self.allocator);
        }
        self.nodes.deinit();
        for (self.repairs.items) |r| self.allocator.free(r.node);
        self.repairs.deinit(self.allocator);
        var keys = self.keys.keyIterator();
        while (keys.next()) |key| self.allocator.free(key.*);
        self.keys.deinit();
        self.dropUnsealed();
        self.dir.close(self.io);
    }
    /// H-04 (RO-5): a read handle reads heads.bin and then heads.journal; a writer fold
    /// between the two reads leaves it holding (base g, journal g+1), which replay calls
    /// Corrupt. When heads.bin changed since it was read, the pair is re-read (bounded);
    /// a torn pair at rest (base unchanged) stays Corrupt.
    fn loadKeys(self: *ReceiptLog, require_v2: bool) !void {
        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            self.loaded_base_gen = null;
            self.loadKeysOnce(require_v2) catch |err| {
                if (err != error.Corrupt or attempt >= 8 or !(try self.baseMoved())) return err;
                self.clearKeys();
                continue;
            };
            return;
        }
    }
    /// True when heads.bin now carries a different RHEADS03 generation than the one read.
    fn baseMoved(self: *ReceiptLog) !bool {
        const seen = self.loaded_base_gen orelse return false;
        const file = self.dir.openFile(self.io, "heads.bin", .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        defer file.close(self.io);
        var prefix: [16]u8 = undefined;
        if (try faultio.readAll(.log, self.io, file, &prefix, 0) != prefix.len) return false;
        if (!std.mem.eql(u8, prefix[0..8], hj.base_v3_magic)) return false;
        return std.mem.readInt(u64, prefix[8..16], .little) != seen;
    }
    fn clearKeys(self: *ReceiptLog) void {
        var it = self.keys.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.keys.clearRetainingCapacity();
        self.dropUnsealed();
        self.image_bytes = 0;
        self.heads_gen = 0;
    }
    fn loadKeysOnce(self: *ReceiptLog, require_v2: bool) !void {
        var legacy_file = false;
        const file = self.dir.openFile(self.io, "heads.bin", .{}) catch |err| switch (err) {
            error.FileNotFound => legacy: {
                if (require_v2) return error.Corrupt;
                const stat = self.dir.statFile(self.io, "heads", .{}) catch |legacy_err| switch (legacy_err) {
                    error.FileNotFound => return,
                    else => return legacy_err,
                };
                if (stat.kind != .file) return;
                legacy_file = true;
                break :legacy try self.dir.openFile(self.io, "heads", .{});
            },
            else => return err,
        };
        defer file.close(self.io);
        const size64 = (try file.stat(self.io)).size;
        if (size64 > hj.max_base_bytes) return error.Corrupt;
        const size: usize = @intCast(size64);
        const buffer = try self.allocator.alloc(u8, size);
        defer self.allocator.free(buffer);
        if (try faultio.readAll(.log, self.io, file, buffer, 0) != size) return error.Corrupt;
        if (size >= 8 and (std.mem.eql(u8, buffer[0..8], hj.base_v2_magic) or std.mem.eql(u8, buffer[0..8], hj.base_v3_magic))) {
            const base = try hj.checkBase(buffer);
            self.heads_gen = base.generation;
            if (std.mem.eql(u8, buffer[0..8], hj.base_v3_magic)) self.loaded_base_gen = base.generation;
            try self.parseHeads(base.records);
        } else {
            // heads.bin is always a v2 publication. In particular, zero bytes
            // or damaged magic must never become an empty/legacy snapshot.
            if (!legacy_file or require_v2) return error.Corrupt;
            try self.parseHeads(buffer);
        }
        var it = self.keys.keyIterator();
        while (it.next()) |key| self.image_bytes += 2 + key.len + 34;
        if (@import("builtin").is_test) if (test_after_base_read) |hook| hook();
        if (legacy_file) {
            // A journal is only ever written next to an RHEADS03 base.
            if (try fileExistsIn(self.io, self.dir, hj.journal_name)) return error.Corrupt;
            return;
        }
        try self.loadJournal();
    }
    fn fileExistsIn(io: Io, dir: Io.Dir, name: []const u8) !bool {
        _ = dir.statFile(io, name, .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        return true;
    }
    fn loadJournal(self: *ReceiptLog) !void {
        const bytes = (try hj.readOptional(self.allocator, self.io, self.dir, hj.journal_name, hj.max_journal_bytes)) orelse return;
        defer if (self.journal_unsealed == null) self.allocator.free(bytes);
        const view = if (self.journal_committed) |limit| hj.committedPrefix(bytes, limit) else bytes;
        const replay = try hj.replay(self.allocator, &self.keys, view, self.heads_gen);
        var it = self.keys.keyIterator();
        self.image_bytes = 0;
        while (it.next()) |key| self.image_bytes += 2 + key.len + 34;
        if (self.image_bytes > hj.max_records_bytes) return error.Corrupt;
        if (replay.stale) return;
        self.journal_live = true;
        self.journal_end = replay.valid_end;
        self.journal_seq = replay.last_seq;
        self.journal_torn = replay.torn_bytes;
        self.heads_journal_torn = replay.torn_bytes;
        if (self.journal_seal) self.journal_unsealed = bytes;
    }
    fn dropUnsealed(self: *ReceiptLog) void {
        if (self.journal_unsealed) |bytes| self.allocator.free(bytes);
        self.journal_unsealed = null;
    }
    /// K1: the journal this open replayed may exist only in
    /// the page cache: its writer died between the append and its fsync, or that fsync failed. Make
    /// it durable before one value of it is served or published to read handles (`headsCommitted`).
    /// As for the COMMIT slot (H-02) an fsync alone is no proof after a failed one, so the verified
    /// bytes are written back in place first. A journal without records is sealed too: its length
    /// may be an `unwindAppend` cut that was never synced, and the cut record would come back.
    /// A torn tail stays as it is (never served; cut and synced before the next append). Any error
    /// refuses the open. No-op for read handles, recovery and `sync = false`.
    fn sealJournal(self: *ReceiptLog) !void {
        const bytes = self.journal_unsealed orelse return;
        const file = try self.dir.openFile(self.io, hj.journal_name, .{ .mode = .read_write });
        defer file.close(self.io);
        try faultio.write(self.faults(), self.io, file, .metadata_write, bytes[0..@intCast(self.journal_end)], 0);
        try faultio.sync(self.faults(), self.io, file, .metadata_sync);
        self.dropUnsealed();
    }
    /// Write the materialised heads as a new RHEADS03 base (generation + 1), then start an
    /// empty journal of that generation. Caller holds the mutex.
    fn fold(self: *ReceiptLog) !void {
        const gen = self.heads_gen + 1;
        const image = try hj.encodeImage(self.allocator, &self.keys, gen);
        defer self.allocator.free(image);
        {
            const file = try self.dir.createFile(self.io, "heads.bin.tmp", .{ .permissions = .fromMode(0o600) });
            defer file.close(self.io);
            defer self.dir.deleteFile(self.io, "heads.bin.tmp") catch {};
            try faultio.write(self.faults(), self.io, file, .metadata_write, image, 0);
            try faultio.sync(self.faults(), self.io, file, .metadata_sync);
            faultio.rename(self.faults(), self.io, self.dir, "heads.bin.tmp", "heads.bin", false) catch {
                self.poisoned = true;
                return error.AppendOutcomeUnknown;
            };
            faultio.syncDir(self.faults(), self.io, self.dir, .publication_sync) catch {
                self.poisoned = true;
                return error.AppendOutcomeUnknown;
            };
        }
        // The base now holds every acknowledged record; any older journal is stale.
        self.heads_gen = gen;
        self.journal_live = false;
        self.heads_bytes_written += image.len;
        self.heads_folds += 1;
        const header = hj.encodeHeader(gen);
        {
            const file = try self.dir.createFile(self.io, hj.journal_tmp_name, .{ .permissions = .fromMode(0o600) });
            defer file.close(self.io);
            defer self.dir.deleteFile(self.io, hj.journal_tmp_name) catch {};
            try faultio.write(self.faults(), self.io, file, .metadata_write, &header, 0);
            try faultio.sync(self.faults(), self.io, file, .metadata_sync);
            // Either name state is valid (stale journal or empty journal of `gen`); the
            // journal only goes live once its directory entry is durable.
            try faultio.rename(self.faults(), self.io, self.dir, hj.journal_tmp_name, hj.journal_name, false);
            try faultio.syncDir(self.faults(), self.io, self.dir, .publication_sync);
        }
        self.heads_bytes_written += header.len;
        self.heads_unsynced = 0; // the synced base holds every record
        self.journal_live = true;
        self.journal_end = header.len;
        self.journal_seq = 0;
        self.journal_torn = 0;
    }
    /// Append one CAS record (HJ-2); durable before return when `options.sync`. On a plain error nothing was published; on
    /// AppendOutcomeUnknown the log is poisoned. Caller holds the mutex.
    fn journalAppend(self: *ReceiptLog, ops: []const hj.Op) !void {
        return self.journalAppendSynced(ops, true);
    }
    fn journalAppendSynced(self: *ReceiptLog, ops: []const hj.Op, sync_now: bool) !void {
        const len = hj.recordLen(ops);
        if (self.heads_gen == 0 or !self.journal_live or self.journal_end + len > hj.fold_bytes) try self.fold();
        if (len <= 256) {
            var record: [256]u8 = undefined;
            hj.encodeRecord(record[0..len], self.journal_seq + 1, ops);
            try self.writeJournalRecord(record[0..len], sync_now);
        } else {
            try self.journalAppendLarge(ops, len, sync_now);
        }
    }
    noinline fn journalAppendLarge(self: *ReceiptLog, ops: []const hj.Op, len: usize, sync_now: bool) !void {
        var record: [hj.max_record_bytes]u8 = undefined;
        hj.encodeRecord(record[0..len], self.journal_seq + 1, ops);
        try self.writeJournalRecord(record[0..len], sync_now);
    }
    fn writeJournalRecord(self: *ReceiptLog, record: []const u8, sync_now: bool) !void {
        const file = try self.dir.openFile(self.io, hj.journal_name, .{ .mode = .read_write });
        defer file.close(self.io);
        if (self.journal_torn != 0) {
            try file.setLength(self.io, self.journal_end);
            try file.sync(self.io);
            self.journal_torn = 0;
        }
        faultio.write(self.faults(), self.io, file, .metadata_write, record, self.journal_end) catch |err| return self.unwindAppend(file, err);
        // RK-5 (GROVE SPEC §4): with sync off a CAS journal append is not synced: heads are
        // exactly as durable as the log. Fold, torn-tail cut and unwind stay synced.
        if (self.options.sync and sync_now) {
            faultio.sync(self.faults(), self.io, file, .metadata_sync) catch |err| return self.unwindAppend(file, err);
            self.heads_unsynced = 0;
        } else if (self.options.sync) self.heads_unsynced += 1;
        self.journal_end += record.len;
        self.journal_seq += 1;
        self.heads_bytes_written += record.len;
    }
    /// A failed append may have left record bytes: cut them back to the acknowledged end.
    /// If that cannot be made durable the outcome is unknown.
    fn unwindAppend(self: *ReceiptLog, file: Io.File, err: anytype) (@TypeOf(err) || error{AppendOutcomeUnknown}) {
        file.setLength(self.io, self.journal_end) catch {
            self.poisoned = true;
            return error.AppendOutcomeUnknown;
        };
        file.sync(self.io) catch {
            self.poisoned = true;
            return error.AppendOutcomeUnknown;
        };
        return err;
    }
    /// RS-02 fold at checkpoint: only when the live journal holds records.
    pub fn foldHeads(self: *ReceiptLog) !void {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.poisoned) return error.AppendOutcomeUnknown;
        if (!self.journal_live or self.journal_end <= hj.header_bytes) return;
        try self.fold();
    }
    const heads_magic = "RHEADS02";
    fn parseHeads(self: *ReceiptLog, records: []const u8) !void {
        try parseHeadRecords(self.allocator, &self.keys, records);
    }
    pub fn getKey(self: *ReceiptLog, key: []const u8) !?Hash {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.poisoned) return error.AppendOutcomeUnknown;
        try validateKey(key);
        return self.keys.get(key);
    }
    /// Read-only, exclusive unsigned-byte cursor; scratch is O(limit), not
    /// O(number of CAS keys). Does not duplicate/parse the complete heads file.
    pub fn scanCas(self: *ReceiptLog, a: std.mem.Allocator, after: []const u8, limit: u32) !EnumerationPage {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.poisoned) return error.AppendOutcomeUnknown;
        var page = try Enumeration.init(a, after, limit);
        defer page.deinit();
        var it = self.keys.iterator();
        while (it.next()) |entry| page.offer(.{ .key = entry.key_ptr.*, .value = entry.value_ptr });
        return page.finish();
    }
    pub const CasOp = struct { key: []const u8, expected: ?Hash, new: ?Hash };
    pub const CasAllResult = union(enum) {
        swapped,
        mismatch: struct { index: usize, current: ?Hash },
    };
    fn validateCasCount(count: usize) Error!void {
        if (count == 0 or count > 16) return error.InvalidRecord;
    }
    pub fn casAll(self: *ReceiptLog, ops: []const CasOp) !CasAllResult {
        try validateCasCount(ops.len);
        for (ops, 0..) |op, i| {
            try validateKey(op.key);
            for (ops[0..i]) |prior| {
                if (std.mem.eql(u8, prior.key, op.key)) return error.InvalidRecord;
            }
        }
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.poisoned) return error.AppendOutcomeUnknown;
        for (ops, 0..) |op, i| {
            const current = self.keys.get(op.key);
            const matches = if (op.expected) |e| if (current) |c| std.mem.eql(u8, &e, &c) else false else current == null;
            if (!matches) return .{ .mismatch = .{ .index = i, .current = current } };
        }
        // RS-02: reserve every allocation first, append one journal record, then install
        // the batch in memory without allocating or failing.
        try faultio.reserve(self.faults());
        var owned: [16]?[]u8 = @splat(null);
        defer for (owned) |maybe| if (maybe) |key| self.allocator.free(key);
        var added: usize = 0;
        var removed: usize = 0;
        var new_keys: u32 = 0;
        var jops: [16]hj.Op = undefined;
        for (ops, 0..) |op, i| {
            jops[i] = .{ .key = op.key, .new = op.new };
            const present = self.keys.contains(op.key);
            if (op.new != null and !present) {
                owned[i] = try self.allocator.dupe(u8, op.key);
                added += 2 + op.key.len + 34;
                new_keys += 1;
            } else if (op.new == null and present) removed += 2 + op.key.len + 34;
        }
        if (self.image_bytes + added - removed > hj.max_records_bytes) return error.LogLimitExceeded;
        try self.keys.ensureUnusedCapacity(new_keys);
        try self.journalAppend(jops[0..ops.len]);
        faultio.observe(self.faults(), .memory_publish);
        for (ops, 0..) |op, i| {
            if (op.new) |value| {
                if (owned[i]) |key| {
                    self.keys.putAssumeCapacity(key, value);
                    owned[i] = null;
                } else self.keys.getPtr(op.key).?.* = value;
            } else if (self.keys.fetchRemove(op.key)) |gone| self.allocator.free(gone.key);
        }
        self.image_bytes = self.image_bytes + added - removed;
        faultio.observe(self.faults(), .acknowledge);
        return .swapped;
    }
    pub fn cas(self: *ReceiptLog, key: []const u8, expected: ?Hash, new: Hash) !CasResult {
        return self.casSynced(key, expected, new, true);
    }
    /// RK-06b stage B (design note ONE-APPEND 2.1 step 5b): `cas` whose journal record
    /// is written but not synced; the caller syncs with `syncHeads` (bounded count, fold, close).
    /// Only for keys whose value is derived from a durable record (the KV head from its receipt).
    pub fn casDeferred(self: *ReceiptLog, key: []const u8, expected: ?Hash, new: Hash) !CasResult {
        return self.casSynced(key, expected, new, false);
    }
    /// Syncs the heads journal (stage B step 5d). A failure poisons the log: the outcome of the
    /// deferred records is unknown to this handle (AppendOutcomeUnknown); reopen decides.
    pub fn syncHeads(self: *ReceiptLog) !void {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.poisoned) return error.AppendOutcomeUnknown;
        if (self.heads_unsynced == 0 or !self.options.sync) return;
        const file = try self.dir.openFile(self.io, hj.journal_name, .{ .mode = .read_write });
        defer file.close(self.io);
        faultio.sync(self.faults(), self.io, file, .metadata_sync) catch {
            self.poisoned = true;
            return error.AppendOutcomeUnknown;
        };
        self.heads_unsynced = 0;
    }
    fn casSynced(self: *ReceiptLog, key: []const u8, expected: ?Hash, new: Hash, sync_now: bool) !CasResult {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.poisoned) return error.AppendOutcomeUnknown;
        try validateKey(key);
        const current = self.keys.get(key);
        const matches = if (expected) |e| if (current) |c| std.mem.eql(u8, &e, &c) else false else current == null;
        if (!matches) return .{ .mismatch = current };
        if (self.keys.count() >= 64 * 1024 * 1024 / 36) return error.LogLimitExceeded;
        const added: usize = if (current == null) 2 + key.len + 34 else 0;
        if (self.image_bytes + added > hj.max_records_bytes) return error.LogLimitExceeded;
        try faultio.reserve(self.faults());
        // Reserve all memory before the durable append.
        var owned = if (current == null) try self.allocator.dupe(u8, key) else null;
        defer if (owned) |bytes| self.allocator.free(bytes);
        try self.keys.ensureUnusedCapacity(1);
        try self.journalAppendSynced(&.{.{ .key = key, .new = new }}, sync_now);
        faultio.observe(self.faults(), .memory_publish);
        if (owned) |k| {
            self.keys.putAssumeCapacity(k, new);
            owned = null;
        } else self.keys.getPtr(key).?.* = new;
        self.image_bytes += added;
        faultio.observe(self.faults(), .acknowledge);
        return .swapped;
    }
    fn frameAt(self: *ReceiptLog, dir: Io.Dir, segment: u32, offset: u64) ![]u8 {
        var name: [14]u8 = undefined;
        const f = try dir.openFile(self.io, try segmentName(&name, segment), .{});
        defer f.close(self.io);
        var header: [codec.header_size]u8 = undefined;
        if (try faultio.readAll(.log, self.io, f, &header, offset) != header.len) return error.Corrupt;
        const fields = codec.inspectHeader(&header, self.options.max_payload) catch return error.Corrupt;
        const len = fields.payload_length;
        const payload_offset = std.math.add(u64, offset, header.len) catch return error.Corrupt;
        const bytes = try self.allocator.alloc(u8, header.len + len);
        errdefer self.allocator.free(bytes);
        @memcpy(bytes[0..header.len], &header);
        if (try faultio.readAll(.log, self.io, f, bytes[header.len..], payload_offset) != len) return error.Corrupt;
        _ = codec.decode(bytes, self.options.max_payload) catch return error.Corrupt;
        return bytes;
    }
    /// Detail of the tails this handle repaired, in repair order (RS-08).
    pub fn repairedTailDetails(self: *const ReceiptLog) []const RepairedTail {
        return self.repairs.items;
    }
    pub fn repairedTails(self: *const ReceiptLog) u64 {
        return self.repaired_tails;
    }
    fn loadFrame(self: *ReceiptLog, dir: Io.Dir, segment: u32, offset: u64, size: u64, last: bool, seq: u64) !?[]u8 {
        var name: [14]u8 = undefined;
        const file = try dir.openFile(self.io, try segmentName(&name, segment), .{ .mode = .read_write });
        defer file.close(self.io);
        var header: [codec.header_size]u8 = undefined;
        const remaining = size - offset;
        const header_read = try file.readPositionalAll(self.io, &header, offset);
        var repair = header_read < header.len;
        if (!repair) {
            const fields = codec.inspectHeader(&header, self.options.max_payload) catch return error.Corrupt;
            const next = seq != std.math.maxInt(u64) and fields.sequence == seq + 1;
            const length = codec.header_size + fields.payload_length;
            if (remaining < length) {
                if (!next) return error.Corrupt;
                repair = true;
            } else {
                const bytes = try self.allocator.alloc(u8, length);
                errdefer self.allocator.free(bytes);
                @memcpy(bytes[0..header.len], &header);
                if (try file.readPositionalAll(self.io, bytes[header.len..], offset + header.len) != fields.payload_length) return error.Corrupt;
                _ = codec.decode(bytes, self.options.max_payload) catch |err| {
                    if (err != error.ChecksumMismatch or !last or !next or remaining != length) return error.Corrupt;
                    try file.setLength(self.io, offset);
                    try file.sync(self.io);
                    self.repaired_tails += 1;
                    self.pending_repair = .{ .segment = segment, .valid = offset, .dropped = size - offset };
                    self.allocator.free(bytes);
                    return null;
                };
                return bytes;
            }
        }
        if (repair) {
            if (!last) return error.Corrupt;
            try file.setLength(self.io, offset);
            try file.sync(self.io);
            self.repaired_tails += 1;
            self.pending_repair = .{ .segment = segment, .valid = offset, .dropped = size - offset };
        }
        return null;
    }
    fn nodeState(self: *ReceiptLog, node: []const u8, create: bool) !?*Node {
        if (self.poisoned) return error.AppendOutcomeUnknown;
        if (self.options.chain_v1) try v1.validateNodeField(node) else try validateNode(node);
        if (self.nodes.getPtr(node)) |n| return n;
        var state: Node = .{};
        errdefer state.index.deinit(self.allocator);
        const maybe_dir = self.dir.openDir(self.io, node, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (maybe_dir) |dir| {
            defer dir.close(self.io);
            var count: u32 = 0;
            var highest: u32 = 0;
            var it = dir.iterate();
            while (try it.next(self.io)) |entry| {
                if (!std.mem.startsWith(u8, entry.name, "seg-") or !std.mem.endsWith(u8, entry.name, ".log")) continue;
                if (entry.name.len != 14 or entry.kind != .file) return error.Corrupt;
                for (entry.name[4..10]) |c| if (c < '0' or c > '9') return error.Corrupt;
                const number = std.fmt.parseInt(u32, entry.name[4..10], 10) catch return error.Corrupt;
                if (number == 0 or count == 999999) return error.Corrupt;
                count += 1;
                highest = @max(highest, number);
            }
            if (count != highest) return error.Corrupt;
            for (1..@as(usize, highest) + 1) |number| {
                const segment: u32 = @intCast(number);
                var name: [14]u8 = undefined;
                const stat = try dir.statFile(self.io, try segmentName(&name, segment), .{});
                var offset: u64 = 0;
                while (offset < stat.size) {
                    if (state.index.items.len == std.math.maxInt(u32)) return error.LogLimitExceeded;
                    const bytes = (try self.loadFrame(dir, segment, offset, stat.size, segment == highest, state.seq)) orelse break;
                    defer self.allocator.free(bytes);
                    const framed = codec.decode(bytes, self.options.max_payload) catch return error.Corrupt;
                    const decoded = decode(framed.frame.payload) catch return error.Corrupt;
                    const r = decoded.receipt;
                    if (framed.frame.kind != .transaction or framed.frame.sequence != r.seq or decoded.consumed != framed.frame.payload.len or !self.verifyReceipt(node, state.seq, state.hash, r)) return error.Corrupt;
                    try state.index.append(self.allocator, .{ .segment = segment, .offset = offset, .len = @intCast(bytes.len) });
                    state.seq = r.seq;
                    state.hash = r.hash;
                    offset += bytes.len;
                }
                state.segment = segment;
                state.size = offset;
            }
            if (self.pending_repair) |p| {
                self.pending_repair = null;
                const name_copy = try self.allocator.dupe(u8, node);
                errdefer self.allocator.free(name_copy);
                try self.repairs.append(self.allocator, .{ .node = name_copy, .segment = p.segment, .valid_bytes = p.valid, .dropped_bytes = p.dropped, .last_seq = state.seq });
            }
            if (self.options.sync) {
                // Only the last segment can contain a complete frame from a
                // writer whose sync failed. Seal it before replay or reads.
                if (highest != 0) {
                    var name: [14]u8 = undefined;
                    const file = try dir.openFile(self.io, try segmentName(&name, highest), .{});
                    defer file.close(self.io);
                    try file.sync(self.io);
                }
                try syncDir(dir, self.io);
                try syncDir(self.dir, self.io);
            }
        } else if (!create) return null;
        const key = try self.allocator.dupe(u8, node);
        errdefer self.allocator.free(key);
        try self.nodes.put(key, state);
        return self.nodes.getPtr(node).?;
    }
    pub fn head(self: *ReceiptLog, node: []const u8) !u64 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        return if (try self.nodeState(node, false)) |state| state.seq else 0;
    }
    fn verifyReceipt(self: *const ReceiptLog, node: []const u8, prev_seq: u64, prev_hash: Hash, r: Receipt) bool {
        return if (self.options.chain_v1) v1.verifyNext(node, prev_seq, prev_hash, r) else verifyNext(prev_seq, prev_hash, r);
    }
    pub fn append(self: *ReceiptLog, node: []const u8, kind: []const u8, at: []const u8, body: []const u8) !Receipt {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.options.chain_v1) try v1.validateFields(node, kind, at, body);
        const state = if (try self.nodeState(node, false)) |existing| existing.* else Node{};
        if (state.index.items.len == std.math.maxInt(u32)) return error.LogLimitExceeded;
        const r: Receipt = .{ .seq = state.seq + 1, .prev = state.hash, .hash = if (self.options.chain_v1) try v1.chainHash(self.allocator, node, state.seq + 1, state.hash, kind, at, body) else chainHash(state.hash, kind, at, body), .kind = kind, .at = at, .body = body };
        return self.appendReceipt(node, r);
    }
    fn appendReceipt(self: *ReceiptLog, node: []const u8, r: Receipt) !Receipt {
        const state = (try self.nodeState(node, true)).?;
        const payload = try encode(self.allocator, r);
        defer self.allocator.free(payload);
        const bytes = try codec.encode(self.allocator, .{ .kind = .transaction, .sequence = r.seq, .payload = payload }, self.options.max_payload);
        defer self.allocator.free(bytes);
        const owned = try ownReceipt(self.allocator, r);
        errdefer freeReceipt(self.allocator, owned);
        try state.index.ensureUnusedCapacity(self.allocator, 1);
        var segment = state.segment;
        var offset = state.size;
        const total = std.math.add(u64, offset, bytes.len) catch return error.LogLimitExceeded;
        if (offset != 0 and total > self.options.segment_bytes) {
            segment += 1;
            offset = 0;
        }
        var name: [14]u8 = undefined;
        const filename = try segmentName(&name, segment);
        self.dir.createDir(self.io, node, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const dir = try self.dir.openDir(self.io, node, .{});
        defer dir.close(self.io);
        const file = try dir.createFile(self.io, filename, .{ .truncate = false, .permissions = .fromMode(0o600) });
        defer file.close(self.io);
        self.persist(dir, file, bytes, offset) catch {
            self.poisoned = true;
            return error.AppendOutcomeUnknown;
        };
        state.index.appendAssumeCapacity(.{ .segment = segment, .offset = offset, .len = @intCast(bytes.len) });
        state.seq = r.seq;
        state.hash = r.hash;
        state.segment = segment;
        state.size = offset + bytes.len;
        faultio.observe(self.faults(), .acknowledge);
        return owned;
    }
    pub fn importSegment(self: *ReceiptLog, node: []const u8, receipts: []const Receipt) !u64 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.options.chain_v1) {
            try v1.validateNodeField(node);
            for (receipts) |r| try v1.validateFields(node, r.kind, r.at, r.body);
        } else try validateNode(node);
        if (receipts.len > std.math.maxInt(u32)) return error.LogLimitExceeded;
        const sorted = try self.allocator.dupe(Receipt, receipts);
        defer self.allocator.free(sorted);
        std.mem.sort(Receipt, sorted, {}, struct {
            fn less(_: void, a: Receipt, b: Receipt) bool {
                return a.seq < b.seq;
            }
        }.less);
        var count: usize = 0;
        for (sorted) |r| {
            if (count != 0 and sorted[count - 1].seq == r.seq) {
                if (!equalReceipt(sorted[count - 1], r)) return error.ChainBroken;
                continue;
            }
            sorted[count] = r;
            count += 1;
        }
        const state = if (try self.nodeState(node, false)) |existing| existing.* else Node{};
        const head_seq = state.seq;
        var seq = head_seq;
        var hash = state.hash;
        var first_new: usize = 0;
        for (sorted[0..count]) |r| {
            if (r.seq <= head_seq) {
                if (r.seq == 0) return error.ChainBroken;
                const stored = try self.readInternal(self.allocator, node, r.seq, 1);
                defer freeReceipts(self.allocator, stored);
                if (stored.len != 1 or !equalReceipt(stored[0], r)) return error.ChainBroken;
                first_new += 1;
            } else {
                if (!self.verifyReceipt(node, seq, hash, r)) return error.ChainBroken;
                seq = r.seq;
                hash = r.hash;
            }
        }
        // Check encoding and segment limits for the entire batch before writing.
        if (count - first_new > std.math.maxInt(u32) - state.index.items.len) return error.LogLimitExceeded;
        var segment = state.segment;
        var size = state.size;
        for (sorted[first_new..count]) |r| {
            inline for (.{ r.kind, r.at, r.body }) |field| {
                if (field.len > max_field_bytes) return error.FieldTooLarge;
            }
            const len = encodedLen(r);
            if (len > self.options.max_payload) return error.FieldTooLarge;
            const frame_len = len + codec.header_size;
            const total = std.math.add(u64, size, frame_len) catch return error.LogLimitExceeded;
            if (size != 0 and total > self.options.segment_bytes) {
                if (segment == 999999) return error.LogLimitExceeded;
                segment += 1;
                size = 0;
            }
            size += frame_len;
        }
        for (sorted[first_new..count], 0..) |r, i| {
            const owned = self.appendReceipt(node, r) catch |err| {
                self.poisoned = true;
                return if (i == 0) err else error.AppendOutcomeUnknown;
            };
            freeReceipt(self.allocator, owned);
        }
        return seq;
    }
    fn persist(self: *ReceiptLog, dir: Io.Dir, file: Io.File, bytes: []const u8, offset: u64) !void {
        try faultio.write(self.faults(), self.io, file, .frame_write, bytes, offset);
        if (self.options.sync) {
            try faultio.sync(self.faults(), self.io, file, .file_sync);
            if (offset == 0) {
                try syncDir(dir, self.io);
                try syncDir(self.dir, self.io);
            }
        }
    }
    pub fn read(self: *ReceiptLog, allocator: std.mem.Allocator, node: []const u8, from: u64, limit: u64) ![]Receipt {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        return self.readInternal(allocator, node, from, limit);
    }
    fn readInternal(self: *ReceiptLog, allocator: std.mem.Allocator, node: []const u8, from: u64, limit: u64) ![]Receipt {
        if (self.poisoned) return error.AppendOutcomeUnknown;
        if (from == 0) return error.InvalidRecord;
        const state = (try self.nodeState(node, false)) orelse return allocator.alloc(Receipt, 0);
        const count = try readCount(usize, state.seq, from, limit);
        const result = try allocator.alloc(Receipt, count);
        var filled: usize = 0;
        errdefer {
            for (result[0..filled]) |r| freeReceipt(allocator, r);
            allocator.free(result);
        }
        if (count == 0) return result;
        const dir = try self.dir.openDir(self.io, node, .{});
        defer dir.close(self.io);
        for (result, 0..) |*r, i| {
            const index = state.index.items[@as(usize, @intCast(from - 1)) + i];
            const bytes = try self.frameAt(dir, index.segment, index.offset);
            defer self.allocator.free(bytes);
            if (bytes.len != index.len) return error.Corrupt;
            const framed = codec.decode(bytes, self.options.max_payload) catch return error.Corrupt;
            const decoded = decode(framed.frame.payload) catch return error.Corrupt;
            if (decoded.consumed != framed.frame.payload.len or framed.frame.kind != .transaction or framed.frame.sequence != from + i or decoded.receipt.seq != from + i) return error.Corrupt;
            r.* = try ownReceipt(allocator, decoded.receipt);
            filled += 1;
        }
        return result;
    }
};

test "RU-19 receipt read checks wide counts and native allocation length" {
    const testing = std.testing;
    const max32 = std.math.maxInt(u32);
    const first_wide: u64 = @as(u64, max32) + 1;
    const rows32 = max32 / @sizeOf(Receipt);
    try testing.expectEqual(max32, try allocationCount(u32, u8, max32));
    try testing.expectError(error.LogLimitExceeded, allocationCount(u32, u8, first_wide));
    try testing.expectEqual(rows32, try readCount(u32, first_wide, 1, rows32));
    try testing.expectError(error.LogLimitExceeded, readCount(u32, first_wide, 1, rows32 + 1));
    try testing.expectError(error.LogLimitExceeded, readCount(u32, first_wide, 1, first_wide));
    try testing.expectEqual(@as(u32, 1), try readCount(u32, first_wide, first_wide, first_wide));
    try testing.expectEqual(@as(u32, 0), try readCount(u32, first_wide, first_wide + 1, first_wide));

    const native_rows = std.math.maxInt(usize) / @sizeOf(Receipt);
    try testing.expectEqual(native_rows, try readCount(usize, native_rows, 1, native_rows));
    try testing.expectError(error.LogLimitExceeded, readCount(usize, native_rows + 1, 1, native_rows + 1));
}

/// Receive the format module from the test root. The standalone checker
/// supplies it through a separate module and must never import it twice.
pub fn narrowReadTest(comptime f: type) !void {
    const testing = std.testing;
    const S = Format2(f);
    const identity: f.Format = .{ .store_id = @splat(1), .node = "local" };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(testing.allocator, testing.io, tmp.dir, identity, .{});
    defer log.close();

    // Exercise the serving read range without constructing a huge log.
    // Only the in-memory head is patched, and no indexing is needed.
    const state = log.states.getPtr("local").?;
    const saved = state.commit.head;
    defer state.commit.head = saved;
    state.commit.head.seq = @as(u64, std.math.maxInt(u32)) + 1;
    if (@bitSizeOf(usize) == 32) {
        try testing.expectError(error.LogLimitExceeded, log.read(testing.failing_allocator, "local", 1, state.commit.head.seq));
    }
    const empty = try log.read(testing.failing_allocator, "local", state.commit.head.seq + 1, state.commit.head.seq);
    defer freeReceipts(testing.failing_allocator, empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
}

test "durable append reopen independent nodes and read bounds" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = true });
    defer log.close();
    var previous = genesis;
    for (1..4) |seq| {
        const r = try log.append("n1", "t", timestamp, "body");
        defer freeReceipt(a, r);
        try std.testing.expectEqual(seq, r.seq);
        try std.testing.expect(verifyNext(seq - 1, previous, r));
        previous = r.hash;
    }
    const other = try log.append("n2", "other", "", "");
    defer freeReceipt(a, other);
    try std.testing.expectEqual(@as(u64, 1), other.seq);
    try std.testing.expectEqualDeep(genesis, other.prev);
    try std.testing.expectEqual(@as(u64, 0), try log.head("missing"));
    try std.testing.expectError(error.InvalidNode, log.append("a/b", "", "", ""));
    try std.testing.expectError(error.InvalidNode, log.head("a/b"));
    try std.testing.expectError(error.InvalidNode, log.read(a, "a/b", 1, 1));
    try std.testing.expectError(error.InvalidRecord, log.read(a, "n1", 0, 1));
    const empty = try log.read(a, "n1", 5, 2);
    defer freeReceipts(a, empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
    const zero = try log.read(a, "n1", 1, 0);
    defer freeReceipts(a, zero);
    try std.testing.expectEqual(@as(usize, 0), zero.len);
    const before = try log.read(a, "n1", 1, 10);
    defer freeReceipts(a, before);
    var reopened = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
    defer reopened.close();
    try std.testing.expectEqual(@as(u64, 3), try reopened.head("n1"));
    const after = try reopened.read(a, "n1", 1, 10);
    defer freeReceipts(a, after);
    try std.testing.expectEqualDeep(before, after);
    const tail = try reopened.read(a, "n1", 2, std.math.maxInt(u64));
    defer freeReceipts(a, tail);
    try std.testing.expectEqual(@as(usize, 2), tail.len);
}

test "receipts are returned in append order after reopen" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false, .segment_bytes = 512 });
        defer log.close();
        for (0..30) |i| {
            var b1: [16]u8 = undefined;
            const body1 = try std.fmt.bufPrint(&b1, "n1-{d}", .{i});
            const r1 = try log.append("n1", "t", timestamp, body1);
            freeReceipt(a, r1);
            var b2: [16]u8 = undefined;
            const body2 = try std.fmt.bufPrint(&b2, "n2-{d}", .{i});
            const r2 = try log.append("n2", "t", timestamp, body2);
            freeReceipt(a, r2);
        }
        try std.testing.expect(log.nodes.get("n1").?.segment > 1);
    }
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false, .segment_bytes = 512 });
    defer log.close();
    for ([_][]const u8{ "n1", "n2" }) |node| {
        const rs = try log.read(a, node, 1, 100);
        defer freeReceipts(a, rs);
        try std.testing.expectEqual(@as(usize, 30), rs.len);
        var hash = genesis;
        for (rs, 0..) |r, i| {
            try std.testing.expectEqual(@as(u64, i + 1), r.seq);
            var expected_buf: [16]u8 = undefined;
            const expected = try std.fmt.bufPrint(&expected_buf, "{s}-{d}", .{ node, i });
            try std.testing.expectEqualStrings(expected, r.body);
            try std.testing.expect(verifyNext(@as(u64, i), hash, r));
            hash = r.hash;
        }
        const mid = try log.read(a, node, 11, 5);
        defer freeReceipts(a, mid);
        try std.testing.expectEqual(@as(usize, 5), mid.len);
        for (mid, 0..) |r, i| {
            try std.testing.expectEqual(@as(u64, 11 + i), r.seq);
        }
    }
}

test "segments reopen two hundred receipts" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false, .segment_bytes = 4096 });
        defer log.close();
        for (0..200) |_| {
            const r = try log.append("n1", "t", timestamp, "payload");
            freeReceipt(a, r);
        }
        try std.testing.expect(log.nodes.get("n1").?.segment > 1);
    }
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false, .segment_bytes = 4096 });
    defer log.close();
    try std.testing.expectEqual(@as(u64, 200), try log.head("n1"));
    const rs = try log.read(a, "n1", 1, 200);
    defer freeReceipts(a, rs);
    try std.testing.expectEqual(@as(usize, 200), rs.len);
    var hash = genesis;
    for (rs, 0..) |r, i| {
        try std.testing.expect(verifyNext(i, hash, r));
        try std.testing.expectEqualStrings("payload", r.body);
        hash = r.hash;
    }
}

test "missing segment and poisoned calls" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
    defer log.close();
    try log.dir.createDir(io, "gap", .fromMode(0o700));
    const f = try log.dir.createFile(io, "gap/seg-000002.log", .{});
    f.close(io);
    try std.testing.expectError(error.Corrupt, log.head("gap"));
    log.poisoned = true;
    try std.testing.expectError(error.AppendOutcomeUnknown, log.head("n1"));
    try std.testing.expectError(error.AppendOutcomeUnknown, log.append("n1", "", "", ""));
    try std.testing.expectError(error.AppendOutcomeUnknown, log.read(a, "n1", 0, 1));
}

test "import shuffled duplicated segments idempotence continuation and rejection" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
    defer log.close();
    for (0..10) |_| {
        const r = try log.append("src", "t", timestamp, "body");
        freeReceipt(a, r);
    }
    const source = try log.read(a, "src", 1, 10);
    defer freeReceipts(a, source);
    const before = try log.dir.statFile(io, "src/seg-000001.log", .{});
    try std.testing.expectEqual(@as(u64, 10), try log.importSegment("src", source));
    const after = try log.dir.statFile(io, "src/seg-000001.log", .{});
    try std.testing.expectEqual(before.size, after.size);
    try std.testing.expectEqual(@as(u64, 10), try log.importSegment("src", &.{}));
    try std.testing.expectError(error.InvalidNode, log.importSegment("a/b", &.{}));
    var duplicated: [20]Receipt = undefined;
    for (source, 0..) |r, i| {
        duplicated[i * 2] = r;
        duplicated[i * 2 + 1] = r;
    }
    var prng = std.Random.DefaultPrng.init(404);
    prng.random().shuffle(Receipt, &duplicated);
    try std.testing.expectEqual(@as(u64, 10), try log.importSegment("dst", &duplicated));
    const imported = try log.read(a, "dst", 1, 10);
    defer freeReceipts(a, imported);
    try std.testing.expectEqualDeep(source, imported);
    var chain: [20]Receipt = undefined;
    @memcpy(chain[0..10], source);
    for (10..20) |i| {
        const prev = chain[i - 1].hash;
        chain[i] = .{ .seq = i + 1, .prev = prev, .hash = chainHash(prev, "t", timestamp, "next"), .kind = "t", .at = timestamp, .body = "next" };
    }
    try std.testing.expectEqual(@as(u64, 20), try log.importSegment("dst", chain[10..]));
    const all = try log.read(a, "dst", 1, 20);
    defer freeReceipts(a, all);
    var hash = genesis;
    for (all, 0..) |r, i| {
        try std.testing.expect(verifyNext(i, hash, r));
        hash = r.hash;
    }
    try std.testing.expectError(error.ChainBroken, log.importSegment("gap", chain[5..]));
    try std.testing.expectEqual(@as(u64, 0), try log.head("gap"));
    try std.testing.expectError(error.FileNotFound, log.dir.statFile(io, "gap/seg-000001.log", .{}));
    chain[2].body = "forged";
    try std.testing.expectError(error.ChainBroken, log.importSegment("forged", chain[0..5]));
    try std.testing.expectEqual(@as(u64, 0), try log.head("forged"));
    try std.testing.expectError(error.FileNotFound, log.dir.statFile(io, "forged/seg-000001.log", .{}));
    try std.testing.expectError(error.ChainBroken, log.importSegment("src", chain[0..5]));
    try std.testing.expectEqual(@as(u64, 10), try log.head("src"));
    const conflict = [_]Receipt{ source[2], chain[2] };
    try std.testing.expectError(error.ChainBroken, log.importSegment("conflict", &conflict));
    try std.testing.expectEqual(@as(u64, 0), try log.head("conflict"));
}

test "CAS swaps mismatches and durable sorted keys" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const r1 = chainHash(genesis, "1", "", "");
    const r2a = chainHash(r1, "a", "", "");
    const r2b = chainHash(r1, "b", "", "");
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        defer log.close();
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", null, r1));
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", r1, r2a));
        const before = try log.dir.statFile(io, "heads.bin", .{});
        try std.testing.expectEqualDeep(CasResult{ .mismatch = r2a }, try log.cas("k", r1, r2b));
        const after = try log.dir.statFile(io, "heads.bin", .{});
        try std.testing.expectEqualDeep(before, after);
        try std.testing.expectEqualDeep(@as(?Hash, r2a), try log.getKey("k"));
        try std.testing.expectEqualDeep(CasResult{ .mismatch = null }, try log.cas("unset", r1, r2b));
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k2", null, r1));
        try std.testing.expectEqualDeep(CasResult{ .mismatch = r1 }, try log.cas("k2", null, r2b));
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("a", null, r2b));
        try std.testing.expectError(error.InvalidKey, log.cas("", null, r1));
        try std.testing.expectError(error.InvalidKey, log.getKey("x" ** 513));
    }
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
    defer log.close();
    try std.testing.expectEqualDeep(@as(?Hash, r2a), try log.getKey("k"));
    try std.testing.expectEqualDeep(@as(?Hash, r1), try log.getKey("k2"));
    try std.testing.expectEqualDeep(@as(?Hash, r2b), try log.getKey("a"));
}

test "two concurrent CAS callers have exactly one winner" {
    const Worker = struct {
        log: *ReceiptLog,
        start: *std.atomic.Value(bool),
        value: Hash,
        result: ?CasResult = null,
        failed: bool = false,
        fn run(self: *@This()) void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            self.result = self.log.cas("k3", null, self.value) catch {
                self.failed = true;
                return;
            };
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(std.testing.allocator, std.testing.io, tmp.dir, "log", .{});
    defer log.close();
    var start = std.atomic.Value(bool).init(false);
    var workers = [_]Worker{
        .{ .log = &log, .start = &start, .value = genesis },
        .{ .log = &log, .start = &start, .value = chainHash(genesis, "other", "", "") },
    };
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{&workers[0]});
    const t2 = std.Thread.spawn(.{}, Worker.run, .{&workers[1]}) catch |err| {
        start.store(true, .release);
        t1.join();
        return err;
    };
    start.store(true, .release);
    t1.join();
    t2.join();
    var swapped: usize = 0;
    for (workers) |worker| {
        try std.testing.expect(!worker.failed);
        switch (worker.result.?) {
            .swapped => swapped += 1,
            .mismatch => |current| try std.testing.expectEqualDeep(try log.getKey("k3"), current),
        }
    }
    try std.testing.expectEqual(@as(usize, 1), swapped);
}

test "heads rejects bad lengths trailing bytes and noncanonical order" {
    const io = std.testing.io;
    const cases = [_][]const u8{ "\x00\x00", "\x01\x02", "\x01", "\x01\x00k", "\x01\x00k" ++ .{0} ** 34 ++ "x", "\x01\x00z" ++ .{0} ** 34 ++ "\x01\x00a" ++ .{0} ** 34 };
    for (cases) |bytes| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.createDir(io, "log", .default_dir);
        const file = try tmp.dir.createFile(io, "log/heads", .{});
        try file.writePositionalAll(io, bytes, 0);
        file.close(io);
        try std.testing.expectError(error.Corrupt, ReceiptLog.open(std.testing.allocator, io, tmp.dir, "log", .{}));
    }
}

fn defaultSegmentStress() !void {
    // Keep leak checks without retaining a stack trace for every temporary
    // allocation in this 100,000-receipt stress run.
    var checked: std.heap.DebugAllocator(.{ .stack_trace_frames = 0 }) = .init;
    defer if (checked.deinit() == .leak) @panic("receipt stress run leaked");
    const a = checked.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        defer log.close();
        for (0..100_000) |_| {
            const r = try log.append("node", "t", timestamp, "b" ** 700);
            freeReceipt(a, r);
        }
        try std.testing.expect(log.nodes.get("node").?.segment >= 2);
        _ = try log.dir.statFile(io, "node/seg-000001.log", .{});
        _ = try log.dir.statFile(io, "node/seg-000002.log", .{});
    }
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
    defer log.close();
    try std.testing.expectEqual(@as(u64, 100_000), try log.head("node"));
}

test "repair every fifth frame truncation and checksum tail only" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var source = std.testing.tmpDir(.{});
    defer source.cleanup();
    var original = try ReceiptLog.open(a, io, source.dir, "log", .{ .sync = false });
    defer original.close();
    for (0..5) |_| {
        const r = try original.append("n", "t", timestamp, "body");
        freeReceipt(a, r);
    }
    const indexes = original.nodes.get("n").?.index.items;
    const fifth: usize = @intCast(indexes[4].offset);
    const length: usize = @intCast(indexes[4].len);
    const bytes = try a.alloc(u8, fifth + length);
    defer a.free(bytes);
    const src = try source.dir.openFile(io, "log/n/seg-000001.log", .{});
    defer src.close(io);
    try std.testing.expectEqual(bytes.len, try src.readPositionalAll(io, bytes, 0));
    // All interior cuts, a complete bad tail, and corruption before the tail.
    for (1..length + 2) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        defer log.close();
        try log.dir.createDir(io, "n", .default_dir);
        const file = try log.dir.createFile(io, "n/seg-000001.log", .{ .read = true });
        defer file.close(io);
        try file.writePositionalAll(io, bytes, 0);
        if (case < length) {
            try file.setLength(io, fifth + case);
        } else {
            const at = if (case == length) fifth + codec.header_size else @as(usize, @intCast(indexes[2].offset)) + codec.header_size;
            try file.writePositionalAll(io, &.{bytes[at] ^ 1}, at);
        }
        if (case == length + 1) {
            try std.testing.expectError(error.Corrupt, log.head("n"));
            try std.testing.expectEqual(@as(u64, bytes.len), (try file.stat(io)).size);
            const after = try a.alloc(u8, bytes.len);
            defer a.free(after);
            _ = try file.readPositionalAll(io, after, 0);
            const at: usize = @intCast(indexes[2].offset + codec.header_size);
            after[at] ^= 1;
            try std.testing.expectEqualSlices(u8, bytes, after);
            try std.testing.expectEqual(@as(u64, 0), log.repairedTails());
            continue;
        }
        try std.testing.expectEqual(@as(u64, 4), try log.head("n"));
        try std.testing.expectEqual(@as(u64, fifth), (try file.stat(io)).size);
        try std.testing.expectEqual(@as(u64, 1), log.repairedTails());
        const next = try log.append("n", "t", timestamp, "next");
        defer freeReceipt(a, next);
        try std.testing.expectEqual(@as(u64, 5), next.seq);
        var reopened = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        defer reopened.close();
        const receipts = try reopened.read(a, "n", 1, 5);
        defer freeReceipts(a, receipts);
        try std.testing.expectEqual(@as(usize, 5), receipts.len);
        var hash = genesis;
        for (receipts, 0..) |r, i| {
            try std.testing.expect(verifyNext(i, hash, r));
            hash = r.hash;
        }
        try std.testing.expectEqual(@as(u64, 0), reopened.repairedTails());
    }
}

test "empty last segment and nonrepairable tails" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    for (0..6) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        defer log.close();
        try log.dir.createDir(io, "n", .default_dir);
        var r = sample();
        if (case == 3) r.prev[2] ^= 1;
        const payload = try encode(a, r);
        defer a.free(payload);
        const bytes = try codec.encode(a, .{ .kind = .transaction, .sequence = if (case == 2) 2 else 1, .payload = payload }, log.options.max_payload);
        defer a.free(bytes);
        const file = try log.dir.createFile(io, "n/seg-000001.log", .{ .read = true });
        defer file.close(io);
        if (case != 0) {
            try file.writePositionalAll(io, bytes, 0);
            if (case == 1 or case == 4) {
                try file.writePositionalAll(io, &.{bytes[64] ^ 1}, 64);
                if (case == 1) try file.writePositionalAll(io, "x", bytes.len);
            }
            if (case == 2 or case == 5) try file.setLength(io, bytes.len - 1);
            if (case == 4 or case == 5) {
                const last = try log.dir.createFile(io, "n/seg-000002.log", .{});
                last.close(io);
            }
        }
        const size = (try file.stat(io)).size;
        const before = try a.alloc(u8, @intCast(size));
        defer a.free(before);
        _ = try file.readPositionalAll(io, before, 0);
        if (case == 0) {
            try std.testing.expectEqual(@as(u64, 0), try log.head("n"));
        } else {
            try std.testing.expectError(error.Corrupt, log.head("n"));
        }
        try std.testing.expectEqual(size, (try file.stat(io)).size);
        const after = try a.alloc(u8, @intCast(size));
        defer a.free(after);
        _ = try file.readPositionalAll(io, after, 0);
        try std.testing.expectEqualSlices(u8, before, after);
        try std.testing.expectEqual(@as(u64, 0), log.repairedTails());
    }
}

test "heads node and CAS coexist after reopen" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        defer log.close();
        const r = try log.append("heads", "t", timestamp, "body");
        defer freeReceipt(a, r);
        {
            var reopened = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
            defer reopened.close();
            try std.testing.expectEqual(@as(u64, 1), try reopened.head("heads"));
        }
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("key", null, genesis));
    }
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
    defer log.close();
    try std.testing.expectEqual(@as(u64, 1), try log.head("heads"));
    try std.testing.expectEqualDeep(@as(?Hash, genesis), try log.getKey("key"));
}

test "legacy heads file loads and next swap uses heads bin" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "log", .default_dir);
    const file = try tmp.dir.createFile(io, "log/heads", .{});
    try file.writePositionalAll(io, "\x01\x00k" ++ genesis, 0);
    file.close(io);
    const next = chainHash(genesis, "next", "", "");
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        defer log.close();
        try std.testing.expectEqualDeep(@as(?Hash, genesis), try log.getKey("k"));
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", genesis, next));
        _ = try log.dir.statFile(io, "heads.bin", .{});
    }
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
    defer log.close();
    try std.testing.expectEqualDeep(@as(?Hash, next), try log.getKey("k"));
}

test "unknown node lookups do not cache state" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(a, std.testing.io, tmp.dir, "log", .{});
    defer log.close();
    for (0..1000) |i| {
        var buffer: [32]u8 = undefined;
        const node = try std.fmt.bufPrint(&buffer, "unknown-{d}", .{i});
        try std.testing.expectEqual(@as(u64, 0), try log.head(node));
        const receipts = try log.read(a, node, 1, 1);
        defer freeReceipts(a, receipts);
        try std.testing.expectEqual(@as(usize, 0), receipts.len);
        try std.testing.expectEqual(@as(u64, 0), try log.importSegment(node, &.{}));
    }
    try std.testing.expectEqual(@as(u32, 0), log.nodes.count());
}

test "v1 V-4 hashed texts hashes and stored canonical receipts" {
    const a = std.testing.allocator;
    const at = "2026-10-24T19:14:07Z";
    const zeros = "0" ** 128;
    const cases = [_]struct { kind: []const u8, body: []const u8, text: []const u8, hash: []const u8 }{
        .{
            .kind = "view_opened",
            .body = "{\"view\":\"view:core:H-64:1\"}",
            .text = "{\"at\":\"2026-10-24T19:14:07Z\",\"body\":{\"view\":\"view:core:H-64:1\"},\"kind\":\"view_opened\",\"node\":\"hub\",\"prev_hash\":\"GENESIS\",\"seq\":1}",
            .hash = "37383fc66760eeee1cdab5236dd8813c7df37b2d10eb2706617b5ea42c7f043a",
        },
        .{
            .kind = "view_edit",
            .body = "{\"path\":\"a.txt\",\"view\":\"view:core:H-64:1\"}",
            .text = "{\"at\":\"2026-10-24T19:14:07Z\",\"body\":{\"path\":\"a.txt\",\"view\":\"view:core:H-64:1\"},\"kind\":\"view_edit\",\"node\":\"hub\",\"prev_hash\":\"37383fc66760eeee1cdab5236dd8813c7df37b2d10eb2706617b5ea42c7f043a\",\"seq\":2}",
            .hash = "ac976f38f0d360fa1545055055b9bd313d5da444d991b7d56e68a67144026598",
        },
        .{
            .kind = "checkpoint",
            .body = "{\"key\":\"km:hub:1\",\"sig\":\"" ++ zeros ++ "\"}",
            .text = "{\"at\":\"2026-10-24T19:14:07Z\",\"body\":{\"key\":\"km:hub:1\",\"sig\":\"" ++ zeros ++ "\"},\"kind\":\"checkpoint\",\"node\":\"hub\",\"prev_hash\":\"ac976f38f0d360fa1545055055b9bd313d5da444d991b7d56e68a67144026598\",\"seq\":3}",
            .hash = "61fa7df56166f105534afc88859af8da6770de22b7b0ecfb01c5b386f9d78041",
        },
    };
    var prev = genesis;
    for (cases, 0..) |case, i| {
        const text = try v1.hashedText(a, "hub", i + 1, prev, case.kind, at, case.body);
        defer a.free(text);
        try std.testing.expectEqualStrings(case.text, text);
        const hash = try v1.chainHash(a, "hub", i + 1, prev, case.kind, at, case.body);
        try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x20 }, hash[0..2]);
        try std.testing.expectEqualStrings(case.hash, &std.fmt.bytesToHex(hash[2..].*, .lower));
        const r: Receipt = .{ .seq = i + 1, .prev = prev, .hash = hash, .kind = case.kind, .at = at, .body = case.body };
        try std.testing.expect(v1.verifyNext("hub", i, prev, r));
        try std.testing.expect(!v1.verifyNext("other", i, prev, r));
        const stored = try v1.receiptText(a, "hub", r);
        defer a.free(stored);
        const split = std.mem.indexOf(u8, case.text, ",\"kind\"").?;
        const expected = try std.fmt.allocPrint(a, "{s},\"hash\":\"{s}\"{s}", .{ case.text[0..split], case.hash, case.text[split..] });
        defer a.free(expected);
        try std.testing.expectEqualStrings(expected, stored);
        prev = hash;
    }
}

test "v1 field boundaries reject before append or import writes" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false, .chain_v1 = true });
    defer log.close();
    const bad = [_]struct { node: []const u8 = "hub", kind: []const u8 = "a", at: []const u8 = timestamp, body: []const u8 = "{}" }{
        .{ .kind = "" },
        .{ .kind = "A" },
        .{ .kind = "1a" },
        .{ .kind = "a" ** 33 },
        .{ .kind = "a-b" },
        .{ .node = "hub.local" },
        .{ .node = "" },
        .{ .node = "a" ** 33 },
        .{ .node = "a/b" },
        .{ .at = "" },
        .{ .at = "2026-10-24T19:14:07" },
        .{ .at = "2026-10-24t19:14:07Z" },
        .{ .at = "2026-10-24T19:14:0xZ" },
        .{ .at = "2026-10-24T19:14:07Zx" },
        .{ .at = "1900-02-29T00:00:00Z" },
        .{ .at = "2026-02-29T00:00:00Z" },
        .{ .at = "2026-04-31T00:00:00Z" },
        .{ .at = "2026-00-01T00:00:00Z" },
        .{ .at = "2026-01-00T00:00:00Z" },
        .{ .at = "2026-01-01T24:00:00Z" },
        .{ .at = "2026-01-01T00:60:00Z" },
        .{ .at = "2026-01-01T00:00:60Z" },
        .{ .body = "" },
        .{ .body = "{" },
        .{ .body = "[]" },
        .{ .body = "{} " },
        .{ .body = " {}" },
    };
    for (bad) |case| {
        try std.testing.expectError(error.InvalidRecord, log.append(case.node, case.kind, case.at, case.body));
        try std.testing.expectError(error.InvalidRecord, v1.hashedText(a, case.node, 1, genesis, case.kind, case.at, case.body));
        var r = sample();
        r.kind = case.kind;
        r.at = case.at;
        r.body = case.body;
        try std.testing.expectError(error.InvalidRecord, log.importSegment(case.node, &.{r}));
    }
    const oversized = "{\"x\":\"" ++ "x" ** (16_385 - 8) ++ "\"}";
    try std.testing.expectEqual(@as(usize, 16_385), oversized.len);
    try std.testing.expectError(error.FieldTooLarge, log.append("hub", "a", timestamp, oversized));
    var too_large = sample();
    too_large.body = oversized;
    try std.testing.expectError(error.FieldTooLarge, log.importSegment("hub", &.{too_large}));
    try std.testing.expectEqual(@as(u32, 0), log.nodes.count());
    try std.testing.expectError(error.FileNotFound, log.dir.statFile(io, "hub", .{}));
    for ([_][]const u8{ "hub", "node-1", "a" ** 32 }) |node| {
        for ([_][]const u8{ "a", "a_1", "a" ** 32 }) |kind| {
            const r = try log.append(node, kind, timestamp, "{}");
            defer freeReceipt(a, r);
            try std.testing.expect(v1.verifyNext(node, r.seq - 1, r.prev, r));
        }
    }
    for ([_][]const u8{ "2024-02-29T23:59:59Z", "2000-02-29T00:00:00Z" }) |at| {
        const r = try log.append("hub", "a", at, "{}");
        freeReceipt(a, r);
    }
    const boundary = "{\"x\":\"" ++ "x" ** (16_384 - 8) ++ "\"}";
    const r = try log.append("a" ** 32, "a" ** 32, timestamp, boundary);
    defer freeReceipt(a, r);
    try std.testing.expectEqual(@as(usize, 16_384), r.body.len);
    try std.testing.expect(v1.verifyNext("a" ** 32, r.seq - 1, r.prev, r));
    // Body interiors are the caller's canonical-text responsibility.
    const framed = try v1.hashedText(a, "hub", 1, genesis, "a", timestamp, "{verbatim}");
    defer a.free(framed);
    try std.testing.expect(std.mem.indexOf(u8, framed, "\"body\":{verbatim}") != null);
}

test "v1 append replay import continuation and cross-mode rejection" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .sync = false, .chain_v1 = true, .segment_bytes = 1 };
    {
        var source = try ReceiptLog.open(a, io, tmp.dir, "source", options);
        defer source.close();
        for (0..3) |_| {
            const r = try source.append("hub", "a", timestamp, "{}");
            freeReceipt(a, r);
        }
    }
    var source = try ReceiptLog.open(a, io, tmp.dir, "source", options);
    defer source.close();
    try std.testing.expectEqual(@as(u64, 3), try source.head("hub"));
    const rs = try source.read(a, "hub", 1, 3);
    defer freeReceipts(a, rs);
    var destination = try ReceiptLog.open(a, io, tmp.dir, "destination", options);
    defer destination.close();
    try std.testing.expectEqual(@as(u64, 1), try destination.importSegment("hub", rs[0..1]));
    try std.testing.expectEqual(@as(u64, 3), try destination.importSegment("hub", &.{ rs[2], rs[1], rs[2] }));
    try std.testing.expectEqual(@as(u64, 3), try destination.importSegment("hub", rs));
    try std.testing.expectError(error.ChainBroken, destination.importSegment("other", rs));
    const imported = try destination.read(a, "hub", 1, 3);
    defer freeReceipts(a, imported);
    try std.testing.expectEqualDeep(rs, imported);
    {
        var reopened = try ReceiptLog.open(a, io, tmp.dir, "destination", options);
        defer reopened.close();
        try std.testing.expectEqual(@as(u64, 3), try reopened.head("hub"));
        const next = try reopened.append("hub", "a_1", timestamp, "{}");
        defer freeReceipt(a, next);
        try std.testing.expect(v1.verifyNext("hub", 3, rs[2].hash, next));
    }
    var legacy = try ReceiptLog.open(a, io, tmp.dir, "legacy", .{ .sync = false });
    defer legacy.close();
    try std.testing.expectError(error.ChainBroken, legacy.importSegment("hub", rs));
    try std.testing.expectError(error.FileNotFound, legacy.dir.statFile(io, "hub", .{}));
    const old = try legacy.append("hub", "a", timestamp, "{}");
    defer freeReceipt(a, old);
    var fresh = try ReceiptLog.open(a, io, tmp.dir, "fresh", options);
    defer fresh.close();
    try std.testing.expectError(error.ChainBroken, fresh.importSegment("hub", &.{old}));
    try std.testing.expectError(error.FileNotFound, fresh.dir.statFile(io, "hub", .{}));
    var wrong_v1 = try ReceiptLog.open(a, io, tmp.dir, "legacy", options);
    defer wrong_v1.close();
    try std.testing.expectError(error.Corrupt, wrong_v1.head("hub"));
    var wrong_legacy = try ReceiptLog.open(a, io, tmp.dir, "source", .{ .sync = false });
    defer wrong_legacy.close();
    try std.testing.expectError(error.Corrupt, wrong_legacy.head("hub"));
}

test "v1 verify rejects altered fields sequence and multihash headers" {
    const a = std.testing.allocator;
    const r: Receipt = .{ .seq = 1, .prev = genesis, .hash = try v1.chainHash(a, "hub", 1, genesis, "a", timestamp, "{}"), .kind = "a", .at = timestamp, .body = "{}" };
    for (0..7) |i| {
        var bad = r;
        switch (i) {
            0 => bad.seq = 0,
            1 => bad.seq = 2,
            2 => bad.prev[0] ^= 1,
            3 => bad.hash[0] ^= 1,
            4 => bad.hash[2] ^= 1,
            5 => bad.kind = "b",
            else => bad.at = "2026-10-24T00:00:01Z",
        }
        try std.testing.expect(!v1.verifyNext("hub", 0, genesis, bad));
    }
    try std.testing.expect(!v1.verifyNext("hub", std.math.maxInt(u64), r.hash, r));
    try std.testing.expectError(error.InvalidRecord, v1.hashedText(a, "hub", 0, genesis, "a", timestamp, "{}"));
    try std.testing.expectError(error.InvalidRecord, v1.hashedText(a, "hub", 2, genesis, "a", timestamp, "{}"));
    try std.testing.expectError(error.InvalidRecord, v1.hashedText(a, "hub", 1, r.hash, "a", timestamp, "{}"));
    var bad_hash = r;
    bad_hash.hash[1] = 0;
    try std.testing.expectError(error.InvalidRecord, v1.receiptText(a, "hub", bad_hash));
}

test "v1 fixed seeds preserve body bytes and reject body tampering" {
    const a = std.testing.allocator;
    for (0..1000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        const value = prng.random().int(u64);
        const body = try std.fmt.allocPrint(a, "{{\"x\":\"{d}\\n\\\"\\\\é\"}}", .{value});
        defer a.free(body);
        const hash = try v1.chainHash(a, "hub", 1, genesis, "a", timestamp, body);
        var r: Receipt = .{ .seq = 1, .prev = genesis, .hash = hash, .kind = "a", .at = timestamp, .body = body };
        try std.testing.expect(v1.verifyNext("hub", 0, genesis, r));
        const text = try v1.hashedText(a, "hub", 1, genesis, "a", timestamp, body);
        defer a.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, body) != null);
        r.body = "{}";
        try std.testing.expect(!v1.verifyNext("hub", 0, genesis, r));
    }
}

fn casAllAllocationScenario(allocator: std.mem.Allocator) !void {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(allocator, t.io, tmp.dir, "log", .{});
    defer log.close();
    const old: Hash = @splat(1);
    const new: Hash = @splat(2);
    _ = try log.cas("keep", null, old);
    _ = try log.cas("remove", null, old);
    const result = try log.casAll(&.{
        .{ .key = "keep", .expected = old, .new = new },
        .{ .key = "remove", .expected = old, .new = null },
        .{ .key = "add", .expected = null, .new = new },
    });
    try t.expect(result == .swapped);
    try t.expectEqual(new, (try log.getKey("keep")).?);
    try t.expectEqual(null, try log.getKey("remove"));
    try t.expectEqual(new, (try log.getKey("add")).?);
}

test "casAll allocation failures release staged snapshot ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, casAllAllocationScenario, .{});
}

test "single byte flips in segments never return wrong receipts" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var prng = std.Random.DefaultPrng.init(0x52500608);
    const r = prng.random();

    for (0..24) |i| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        // a. open "log" (.sync = false); append 12 receipts to node "n1"
        var hashes: [12]Hash = undefined;
        {
            var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
            defer log.close();

            for (0..12) |seq| {
                var buf: [64]u8 = undefined;
                const body = try std.fmt.bufPrint(&buf, "b{d}", .{i * 100 + (seq + 1)});
                const receipt = try log.append("n1", "k", timestamp, body);
                hashes[seq] = receipt.hash;
                freeReceipt(a, receipt);
            }
        }

        // b. Corrupt the segment file log/n1/seg-000001.log (every iteration; drop heads.bin)
        const file = try tmp.dir.openFile(io, "log/n1/seg-000001.log", .{ .mode = .read_write });
        defer file.close(io);
        const size = (try file.stat(io)).size;
        const off = r.uintLessThan(u64, size);
        var byte: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try file.readPositionalAll(io, &byte, off));
        byte[0] ^= r.intRangeAtMost(u8, 1, 255);
        try file.writePositionalAll(io, &byte, off);
        try file.sync(io);

        // c. Reopen and verify
        const reopen_log = ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        if (reopen_log) |log| {
            var mut_log = log;
            defer mut_log.close();

            // read(a, "n1", 1, 12) - error is fine; otherwise every returned receipt j must have
            // seq j+1 and hash == hashes[j], and receipts.len <= 12
            const read_result = mut_log.read(a, "n1", 1, 12);
            if (read_result) |receipts| {
                defer freeReceipts(a, receipts);
                try std.testing.expect(receipts.len <= 12);
                for (receipts, 0..) |receipt, j| {
                    try std.testing.expectEqual(@as(u64, @intCast(j + 1)), receipt.seq);
                    try std.testing.expect(std.mem.eql(u8, &receipt.hash, &hashes[j]));
                }
            } else |_| {
                // error is acceptable
            }
        } else |_| {
            // open error is acceptable
        }
    }
}

test "receipt decode survives hostile bytes" {
    const a = std.testing.allocator;
    const base = try encode(a, sample());
    defer a.free(base);

    // Empty slice must not decode
    if (decode(&[_]u8{})) |_| return error.TestUnexpectedResult else |_| {}

    try std.testing.expect(base.len <= 512);

    var prng = std.Random.DefaultPrng.init(0x52500601);
    const r = prng.random();
    var buf: [512]u8 = undefined;

    // Mode 0: flip 1..4 bytes, n = base.len
    // Mode 1: strict prefix (no flips), n < base.len
    // Mode 2: flips + strict prefix
    for (0..2000) |_| {
        @memcpy(buf[0..base.len], base);
        const mode = r.uintLessThan(u8, 3);
        var n: usize = base.len;

        if (mode == 0 or mode == 2) {
            const flips = r.uintLessThan(usize, 4) + 1; // 1..4
            for (0..flips) |_| {
                const idx = r.uintLessThan(usize, base.len);
                buf[idx] ^= r.intRangeAtMost(u8, 1, 255);
            }
        }
        if (mode == 1 or mode == 2) {
            n = r.uintLessThan(usize, base.len);
        }

        const slice = buf[0..n];
        if (decode(slice)) |result| {
            try std.testing.expect(result.consumed <= n);
            if (mode == 1) return error.TestUnexpectedResult;
        } else |_| {
            // error is fine
        }
    }

    // Random garbage bytes
    for (0..256) |_| {
        const n = r.uintLessThan(usize, 513);
        r.bytes(buf[0..n]);
        const slice = buf[0..n];
        if (decode(slice)) |result| {
            try std.testing.expect(result.consumed <= n);
        } else |_| {
            // error is fine
        }
    }
}

test "single byte flips in segments and heads never return wrong data" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var prng = std.Random.DefaultPrng.init(0x52500602);
    const r = prng.random();

    for (0..32) |i| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        // a. open "log" (.sync = false); append 12 receipts to node "n1"
        var hashes: [12]Hash = undefined;
        {
            var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
            defer log.close();

            for (0..12) |seq| {
                var buf: [64]u8 = undefined;
                const body = try std.fmt.bufPrint(&buf, "b{d}", .{i * 100 + (seq + 1)});
                const receipt = try log.append("n1", "k", timestamp, body);
                hashes[seq] = receipt.hash;
                freeReceipt(a, receipt);
            }

            // log.cas("key", null, H) where H = hash of receipt 12 (index 11)
            try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("key", null, hashes[11]));
        }

        // b. Corrupt either segment file or heads.bin
        // Find the segment file path: log/n1/seg-000001.log
        // heads.bin is at log/heads.bin
        const corrupt_segment = i % 2 == 0;
        if (corrupt_segment) {
            // Even i: corrupt the segment file
            const file = try tmp.dir.openFile(io, "log/n1/seg-000001.log", .{ .mode = .read_write });
            defer file.close(io);
            const size = (try file.stat(io)).size;
            const off = r.uintLessThan(u64, size);
            var byte: [1]u8 = undefined;
            try std.testing.expectEqual(@as(usize, 1), try file.readPositionalAll(io, &byte, off));
            byte[0] ^= r.intRangeAtMost(u8, 1, 255);
            try file.writePositionalAll(io, &byte, off);
            try file.sync(io);
        } else {
            // Odd i: corrupt heads.bin
            const file = try tmp.dir.openFile(io, "log/heads.bin", .{ .mode = .read_write });
            defer file.close(io);
            const size = (try file.stat(io)).size;
            const off = r.uintLessThan(u64, size);
            var byte: [1]u8 = undefined;
            try std.testing.expectEqual(@as(usize, 1), try file.readPositionalAll(io, &byte, off));
            byte[0] ^= r.intRangeAtMost(u8, 1, 255);
            try file.writePositionalAll(io, &byte, off);
            try file.sync(io);
        }

        // c. Reopen and verify
        const reopen_log = ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        if (reopen_log) |log| {
            var mut_log = log;
            defer mut_log.close();

            // log.read(a, "n1", 1, 12) - must return error or valid prefix
            const read_result = mut_log.read(a, "n1", 1, 12);
            if (read_result) |receipts| {
                defer freeReceipts(a, receipts);
                // Must be a prefix of the true log: k <= 12 receipts where receipt j has seq j+1 and hash == saved hash[j]
                try std.testing.expect(receipts.len <= 12);
                for (receipts, 0..) |receipt, j| {
                    try std.testing.expectEqual(@as(u64, @intCast(j + 1)), receipt.seq);
                    try std.testing.expect(std.mem.eql(u8, &receipt.hash, &hashes[j]));
                }
            } else |_| {
                // error is acceptable
            }

            // log.getKey("key") - must return error, null, or exactly H
            const key_result = mut_log.getKey("key");
            if (key_result) |maybe_hash| {
                if (maybe_hash) |hash| {
                    try std.testing.expect(std.mem.eql(u8, &hash, &hashes[11]));
                }
            } else |_| {
                // error is acceptable
            }
        } else |_| {
            // open returning error is acceptable
        }
    }
}

test "heads v2 checksum mismatch and truncation are corrupt" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // (a) flip the last byte (inside the SHA-256 trailer)
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
            defer log.close();
            const receipt = try log.append("n", "k", timestamp, "body");
            defer freeReceipt(a, receipt);
            try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("key", null, receipt.hash));
        }
        {
            const file = try tmp.dir.openFile(io, "log/heads.bin", .{ .mode = .read_write });
            defer file.close(io);
            const size = (try file.stat(io)).size;
            var byte: [1]u8 = undefined;
            try std.testing.expectEqual(@as(usize, 1), try file.readPositionalAll(io, &byte, size - 1));
            byte[0] ^= 0x01;
            try file.writePositionalAll(io, &byte, size - 1);
            try file.sync(io);
        }
        try std.testing.expectError(error.Corrupt, ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false }));
    }

    // (b) truncate to 39 bytes: magic present but shorter than magic + trailer
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        {
            var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
            defer log.close();
            const receipt = try log.append("n", "k", timestamp, "body");
            defer freeReceipt(a, receipt);
            try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("key", null, receipt.hash));
        }
        var head: [39]u8 = undefined;
        {
            const file = try tmp.dir.openFile(io, "log/heads.bin", .{});
            defer file.close(io);
            try std.testing.expectEqual(@as(usize, 39), try file.readPositionalAll(io, &head, 0));
        }
        {
            const file = try tmp.dir.createFile(io, "log/heads.bin", .{});
            defer file.close(io);
            try file.writePositionalAll(io, &head, 0);
            try file.sync(io);
        }
        try std.testing.expectError(error.Corrupt, ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false }));
    }
}

// A retained unsettled plan closes every user operation, including CAS.
// Settled plans remain bounded admission evidence; older plans are archived
// only when a subsequent recovery pass reserves its own intent.
fn requireNoRecovery(comptime f: type, a: std.mem.Allocator, io: Io, store: Io.Dir, identity: f.Format) !void {
    const dir = store.openDir(io, "recovery", .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return error.Corrupt,
    };
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind == .directory and std.mem.eql(u8, entry.name, "proof")) continue;
        if (entry.kind == .file and std.mem.eql(u8, entry.name, "plan.intent.next")) continue;
        if (entry.kind != .file or !std.mem.eql(u8, entry.name, "plan.intent")) return error.RecoveryRequired;
        const bytes = try @import("grove_commit.zig").Codec(f).read(a, io, dir, entry.name);
        defer a.free(bytes);
        const plan = try f.decodeRepairPlan(a, bytes);
        defer plan.deinit(a);
        if (!plan.entries[0].intent.settled) return error.RecoveryRequired;
        for (plan.entries) |event| try f.requireIdentity(event.intent.store_id, event.intent.local_node, identity);
        var proofs = @import("grove_recovery.zig").ProofIndex(f){ .a = a, .io = io, .store = store, .identity = identity };
        try proofs.requirePlan(plan);
    }
}

/// Explicit format-2 seam. Production ABI admission is in src/grove_abi.zig. The format
/// parameter keeps the registered subject/format modules from being duplicated.
/// ABI 1.8 (docs/c-interface.md): node N is a follower log of this store when the
/// empty regular file `.embedder/.rural/imported/<N>` exists under the store root. The signed
/// 1.7 checker never opens `.embedder/` (the 1.7 compatibility procedure).
pub const follower_mark_dirs = [_][]const u8{ ".embedder", ".rural", "imported" };
pub const follower_mark_path = ".embedder/.rural/imported";
/// G2 read side. A missing path component or a missing file means "not marked". Every
/// component is opened without following symlinks: a symlink or non-directory on the path, or
/// a mark that is not a regular file, is an error and the caller fails closed.
pub fn followerMarked(io: Io, store: Io.Dir, node: []const u8) !bool {
    try validateNode(node);
    var dirs: [follower_mark_dirs.len]Io.Dir = undefined;
    var opened: usize = 0;
    defer for (dirs[0..opened]) |d| d.close(io);
    var parent = store;
    for (follower_mark_dirs) |name| {
        dirs[opened] = parent.openDir(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        parent = dirs[opened];
        opened += 1;
    }
    const stat = parent.statFile(io, node, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    if (stat.kind != .file) return error.Corrupt;
    return true;
}

pub fn Format2(comptime f: type) type {
    return Format2Variant(f, .none);
}

/// A wrong order of the proven import. replica_store_test.zig shows that its tests see it. It does
/// not compile outside a test build.
pub const BrokenImport = enum { none, check_after_commit };

/// Test-only controls for the three False ACK branches in RuralDurableMark.tla.
pub const WaitTestPoint = enum { before_park, after_wake, poisoned };
const WaitTest = if (@import("builtin").is_test) ?struct {
    context: *anyopaque,
    ack: *const fn (*anyopaque, WaitTestPoint, []const u8, u64) bool,
} else void;

pub fn Format2Variant(comptime f: type, comptime broken: BrokenImport) type {
    if (broken != .none and !@import("builtin").is_test) @compileError("a broken variant is for tests only");
    const publication = @import("grove_commit.zig").Codec(f);
    const replica = @import("replica_store.zig");
    const replica_check = @import("replica_check.zig");
    const replica_codec = @import("replica_codec.zig");
    const ix = @import("grove_receipt_index.zig").Codec(f);
    return struct {
        const Self = @This();
        pub const Snapshot = struct {
            commit: f.Commit,
            rows: []ix.Location,
            unacknowledged_tail: bool,
            physical_end: u64 = 0,
            /// ABI 1.8 G5: this handle made the node's follower mark durable (all four
            /// directory syncs returned) and need not write or sync it again.
            follower_marked: bool = false,
            pub fn deinit(self: Snapshot, a: std.mem.Allocator) void {
                self.commit.deinit(a);
                a.free(self.rows);
            }
        };
        pub const Config = struct {
            /// Verified, cell-bound probe@1 datum, borrowed only during open.
            /// Null preserves the explicit durable legacy/test configuration.
            probe_stamp: ?[]const u8 = null,
            law_receipt_holders: usize = 0,
            segment_bytes: u64 = 64 * 1024 * 1024,
            suffix_receipts: u64 = f.suffix_receipts,
            suffix_bytes: u64 = f.suffix_bytes,
            checkpoint_receipts: u64 = f.suffix_receipts,
            checkpoint_bytes: u64 = f.suffix_bytes,
            index_cache_bytes: usize = f.index_page_bytes * 4,
            /// H-05: read-only views replay heads.journal only up to this end (null = all).
            heads_committed: ?hj.Committed = null,
            /// Bounds of the rows `appendSoft` may hold per node before it syncs itself. A flight
            /// that waits for the disk holds at most as much again.
            soft_receipts: u64 = f.suffix_receipts,
            soft_bytes: u64 = 4 * 1024 * 1024,
        };
        /// One encoded row on its way to the log.
        const Item = struct { seq: u64, hash: Hash, frame: []u8 };
        /// Rows appended without a sync: numbered and chained, held in memory only, in order.
        const Soft = struct { items: std.ArrayList(Item) = .empty, bytes: u64 = 0 };
        const Tip = struct { seq: u64, hash: Hash };
        /// The one group commit under way. While it waits for the disk the mutex is free.
        const Flight = struct { node: []const u8, tip: Tip };
        base: ReceiptLog,
        store: Io.Dir, // borrowed, must outlive this handle
        identity: f.Format,
        config: Config,
        states: std.StringHashMap(Snapshot),
        hook: ?publication.Hook = null,
        fault: faultio.State = .{},
        fault_parent: faultio.Link = faultio.none,
        commit_replacements: u64 = 0,
        acknowledgements: u64 = 0,
        frame_writes: u64 = 0,
        counters: f.Counters = .{},
        recovery_only: bool = false,
        durable_mode: @import("substrate_probe.zig").Mode = .durable,
        commit_frame_writes: u64 = 0,
        recovery_observed: bool = false,
        /// Keys are owned and stay until close, so a key is stable while the mutex is free.
        soft: std.StringHashMapUnmanaged(Soft) = .empty,
        flight: ?Flight = null,
        /// Signalled (broadcast) whenever a flight ended, well or not.
        landed: Io.Condition = .init,
        group_commits: u64 = 0,
        wait_test: WaitTest = if (@import("builtin").is_test) null else {},

        fn faults(self: *Self) faultio.Link {
            if (@import("builtin").is_test) return self.fault_parent orelse &self.fault;
            return {};
        }

        /// Validate the serving state and confirm its durable publication.
        pub fn open(a: std.mem.Allocator, io: Io, store: Io.Dir, expected: f.Format, config: Config) !Self {
            try requireNoRecovery(f, a, io, store, expected);
            var result = try openForRecovery(a, io, store, expected, config, false);
            errdefer result.close();
            try result.verifySettlement();
            return result;
        }
        /// RS-03 shared read-only view (ABI 1.6). Never writes, repairs, confirms,
        /// syncs or truncates: it loads published commits only and ignores any
        /// unacknowledged tail. The caller must reject every mutation itself.
        pub fn openReadOnly(a: std.mem.Allocator, io: Io, store: Io.Dir, expected: f.Format) !Self {
            return openForRecovery(a, io, store, expected, .{}, true);
        }
        /// openReadOnly that trusts heads.journal only up to the end a writer published
        /// after its fsync (H-05, RO-2: never serve an unacknowledged CAS value).
        pub fn openReadOnlyCommitted(a: std.mem.Allocator, io: Io, store: Io.Dir, expected: f.Format, committed: ?hj.Committed) !Self {
            return openForRecovery(a, io, store, expected, .{ .heads_committed = committed }, true);
        }
        /// RS-08 on an RS-03 read view (H-08): true when a writer open would repair, i.e. a
        /// node log carries an unacknowledged tail or the replayed heads journal a torn tail.
        pub fn needsRecovery(self: *const Self) bool {
            var it = self.states.valueIterator();
            while (it.next()) |snap| if (snap.unacknowledged_tail) return true;
            return self.base.heads_journal_torn != 0;
        }
        // Private to the fenced recovery driver. Never returned to a caller.
        fn openForRecovery(a: std.mem.Allocator, io: Io, store: Io.Dir, expected: f.Format, config: Config, recovery: bool) !Self {
            if (config.segment_bytes == 0 or config.suffix_receipts > f.suffix_receipts or config.suffix_bytes > f.suffix_bytes or config.checkpoint_receipts > f.suffix_receipts or config.checkpoint_bytes > f.suffix_bytes or config.index_cache_bytes > f.index_cache_bytes) return error.InvalidLimits;
            const probe = @import("substrate_probe.zig");
            const mode = if (config.probe_stamp) |stamp| try probe.readStamp(stamp) else .durable;
            if (!recovery) try probe.requireServe(mode, config.law_receipt_holders);
            const identity = try replica.Store(f).loadMarker(a, io, store, expected);
            errdefer identity.deinit(a);
            const dir = store.openDir(io, "log", .{ .iterate = true, .follow_symlinks = false }) catch return error.Corrupt;
            // H-03: a writer refuses a device whose logical block is smaller than a slot.
            if (!recovery) publication.requireSlotSector(io, dir, "heads.bin") catch |err| {
                dir.close(io);
                return err;
            };
            var result = Self{
                .base = .{ .allocator = a, .io = io, .dir = dir, .options = .{ .chain_v1 = true }, .nodes = std.StringHashMap(Node).init(a), .keys = std.StringHashMap(Hash).init(a) },
                .store = store,
                .identity = identity,
                .config = config,
                .states = std.StringHashMap(Snapshot).init(a),
                .recovery_only = recovery,
                .durable_mode = mode,
            };
            errdefer {
                var values = result.states.valueIterator();
                while (values.next()) |snap| snap.deinit(a);
                result.states.deinit();
                result.base.close();
            }
            const heads_stat = dir.statFile(io, "heads.bin", .{ .follow_symlinks = false }) catch return error.Corrupt;
            if (heads_stat.kind != .file) return error.Corrupt;
            result.base.journal_committed = config.heads_committed;
            result.base.journal_seal = !recovery;
            try result.base.loadKeys(true);
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (entry.kind != .directory) continue;
                try validateNode(entry.name);
                const snap = try result.loadState(entry.name);
                errdefer snap.deinit(a);
                if (snap.unacknowledged_tail and !recovery) return error.RecoveryRequired;
                try result.states.put(snap.commit.node, snap);
            }
            try result.base.sealJournal();
            // CAS fsyncs heads.bin before rename. Seal a rename whose
            // directory-sync acknowledgement may have been lost.
            if (!recovery) try publication.syncDir(io, dir);
            return result;
        }
        /// Soft rows nobody waited for are dropped: call `settleSoft` first to keep them. No
        /// other call may be under way.
        pub fn close(self: *Self) void {
            var waiting = self.soft.iterator();
            while (waiting.next()) |entry| {
                self.freeItems(&entry.value_ptr.items);
                self.base.allocator.free(entry.key_ptr.*);
            }
            self.soft.deinit(self.base.allocator);
            var it = self.states.valueIterator();
            while (it.next()) |snap| snap.deinit(self.base.allocator);
            self.states.deinit();
            self.identity.deinit(self.base.allocator);
            self.base.close();
        }
        fn isCommitFrame(bytes: []const u8) bool {
            return bytes.len >= 8 and std.mem.eql(u8, bytes[0..8], "RGRV0002");
        }
        fn metadataFrame(probe: *ReceiptLog, dir: Io.Dir, segment: u32, offset: u64) !?[]u8 {
            var name: [14]u8 = undefined;
            const file = try dir.openFile(probe.io, try segmentName(&name, segment), .{ .follow_symlinks = false });
            defer file.close(probe.io);
            var header: [16]u8 = undefined;
            if (try file.readPositionalAll(probe.io, &header, offset) != header.len) return error.Corrupt;
            if (!isCommitFrame(&header)) return null;
            const length = std.mem.readInt(u32, header[12..16], .little);
            if (length > 199) return error.Corrupt;
            const bytes = try probe.allocator.alloc(u8, 48 + @as(usize, length));
            errdefer probe.allocator.free(bytes);
            if (try file.readPositionalAll(probe.io, bytes, offset) != bytes.len) return error.Corrupt;
            const value = try f.decodeCommitSlot(probe.allocator, bytes);
            value.deinit(probe.allocator);
            return bytes;
        }
        fn physicalFrame(probe: *ReceiptLog, dir: Io.Dir, segment: u32, offset: u64) ![]u8 {
            return try metadataFrame(probe, dir, segment, offset) orelse probe.frameAt(dir, segment, offset);
        }
        /// Only two metadata frames can follow one receipt boundary: its
        /// publication and a forced checkpoint (a second checkpoint is a no-op).
        fn physicalEnd(probe: *ReceiptLog, dir: Io.Dir, commit: f.Commit) !u64 {
            var end = commit.head.end;
            for (0..2) |_| {
                const bytes = (metadataFrame(probe, dir, commit.head.segment, end) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => break,
                }) orelse break;
                defer probe.allocator.free(bytes);
                const value = try f.decodeCommitSlot(probe.allocator, bytes);
                defer value.deinit(probe.allocator);
                try f.requireIdentity(value.store_id, value.node, .{ .store_id = commit.store_id, .node = commit.node });
                if (!f.sameBoundary(value.head, commit.head) or value.generation > commit.generation) break;
                if (value.generation == commit.generation and !std.meta.eql(value.index, commit.index)) return error.Corrupt;
                end += bytes.len;
                if (value.generation == commit.generation) return end;
            }
            return commit.head.end;
        }
        fn verifyMetadata(a: std.mem.Allocator, bytes: []const u8, identity: f.Format, boundary: f.Boundary, generation: u64) !void {
            const value = try f.decodeCommitSlot(a, bytes);
            defer value.deinit(a);
            try f.requireIdentity(value.store_id, value.node, identity);
            if (!f.sameBoundary(value.head, boundary) or value.generation > generation) return error.Corrupt;
        }
        /// Exhaustive offline/recovery inspection; never used by serving open.
        /// Extra bytes/rolls are reported without mutation. The returned full
        /// table belongs only to the inspector, never to a serving handle.
        pub fn inspect(a: std.mem.Allocator, io: Io, store: Io.Dir, identity: f.Format) !Snapshot {
            return inspectCandidate(a, io, store, identity, null);
        }
        fn inspectCandidate(a: std.mem.Allocator, io: Io, store: Io.Dir, identity: f.Format, candidate: ?f.Commit) !Snapshot {
            try validateNode(identity.node);
            const marker_bytes = try publication.read(a, io, store, "FORMAT");
            defer a.free(marker_bytes);
            const marker = try f.decodeMarker(a, marker_bytes);
            defer marker.deinit(a);
            if (!std.mem.eql(u8, &marker.store_id, &identity.store_id)) return error.IdentityMismatch;
            const log = store.openDir(io, "log", .{ .follow_symlinks = false }) catch return error.Corrupt;
            defer log.close(io);
            const dir = log.openDir(io, identity.node, .{ .iterate = true, .follow_symlinks = false }) catch return error.Corrupt;
            defer dir.close(io);
            const commit = if (candidate) |value| blk: {
                var copy = value;
                copy.node = try a.dupe(u8, value.node);
                break :blk copy;
            } else try publication.load(a, io, dir, identity);
            errdefer commit.deinit(a);
            if (commit.head.seq > std.math.maxInt(u32)) return error.Corrupt;
            // A well-formed slot can claim more rows than the physical
            // history contains. Validate the numeric bound, then grow only
            // as real frames pass sequence, address and chain validation.
            const claimed = try allocationCount(usize, ix.Location, commit.head.seq);
            var verified: std.ArrayList(ix.Location) = .empty;
            defer verified.deinit(a);
            var probe: ReceiptLog = .{ .allocator = a, .io = io, .dir = dir, .options = .{ .chain_v1 = true }, .nodes = undefined, .keys = undefined };
            const physical_end = try physicalEnd(&probe, dir, commit);
            var seq: u64 = 0;
            var hash = genesis;
            var receipt_boundary: f.Boundary = .{};
            var tail = false;
            for (1..@as(usize, commit.head.segment) + 1) |n| {
                const segment: u32 = @intCast(n);
                var name: [14]u8 = undefined;
                const stat = dir.statFile(io, try segmentName(&name, segment), .{ .follow_symlinks = false }) catch |err| {
                    if (commit.head.seq == 0 and segment == 1 and err == error.FileNotFound) break;
                    return error.Corrupt;
                };
                if (stat.kind != .file) return error.Corrupt;
                const end = if (segment == commit.head.segment) physical_end else stat.size;
                if (stat.size < end or (end == 0 and commit.head.seq != 0)) return error.Corrupt;
                // Any segment present at genesis is unacknowledged, even an empty one (matches
                // loadState; recovery removes it, RS-01).
                if (stat.size > end or commit.head.seq == 0) tail = true;
                var offset: u64 = 0;
                while (offset < end) {
                    const bytes = try physicalFrame(&probe, dir, segment, offset);
                    defer a.free(bytes);
                    if (bytes.len > end - offset) return error.Corrupt;
                    if (isCommitFrame(bytes)) {
                        if (!std.mem.eql(u8, marker.node, identity.node)) return error.Corrupt;
                        try verifyMetadata(a, bytes, identity, receipt_boundary, commit.generation);
                        offset += bytes.len;
                        continue;
                    }
                    if (seq >= claimed) return error.Corrupt;
                    const framed = codec.decode(bytes, probe.options.max_payload) catch return error.Corrupt;
                    const decoded = decode(framed.frame.payload) catch return error.Corrupt;
                    const r = decoded.receipt;
                    if (framed.frame.kind != .transaction or framed.frame.sequence != r.seq or decoded.consumed != framed.frame.payload.len or !v1.verifyNext(identity.node, seq, hash, r)) return error.Corrupt;
                    if (verified.items.len == verified.capacity) {
                        const next = @min(claimed, @max(16, verified.capacity *| 2));
                        try verified.ensureTotalCapacityPrecise(a, next);
                    }
                    const row: ix.Location = .{ .seq = r.seq, .receipt_hash = r.hash, .segment = segment, .offset = offset, .frame_len = @intCast(bytes.len) };
                    receipt_boundary = try row.boundary();
                    verified.appendAssumeCapacity(row);
                    seq = r.seq;
                    hash = r.hash;
                    offset += bytes.len;
                }
            }
            if (seq != commit.head.seq or verified.items.len != claimed or !std.mem.eql(u8, &hash, &commit.head.hash)) return error.Corrupt;
            const rows = verified.items;
            if (seq != 0 and !f.sameBoundary(try rows[rows.len - 1].boundary(), commit.head)) return error.Corrupt;
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                if (!std.mem.startsWith(u8, entry.name, "seg-")) continue;
                if (entry.kind != .file or entry.name.len != 14 or !std.mem.endsWith(u8, entry.name, ".log")) return error.Corrupt;
                const segment = std.fmt.parseInt(u32, entry.name[4..10], 10) catch return error.Corrupt;
                if (segment == 0) return error.Corrupt;
                if (segment > commit.head.segment) tail = true;
            }
            if (commit.index.boundary.seq != 0 and !f.sameBoundary(commit.index.boundary, try rows[@intCast(commit.index.boundary.seq - 1)].boundary())) return error.Corrupt;
            var fs = try ix.Filesystem.init(io, store, identity);
            var index = try ix.Index.init(a, fs.reader(), identity, commit.index, f.index_page_bytes * 4);
            defer index.deinit();
            for (0..@intCast(commit.index.boundary.seq)) |i| {
                const row = index.lookup(i + 1) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => return error.Corrupt,
                };
                if (!std.meta.eql(row, rows[i])) return error.Corrupt;
            }
            if (commit.head.seq - commit.index.boundary.seq > f.suffix_receipts) return error.Corrupt;
            var suffix_bytes: u64 = 0;
            for (rows[@intCast(commit.index.boundary.seq)..]) |row| suffix_bytes = std.math.add(u64, suffix_bytes, row.frame_len) catch return error.Corrupt;
            if (suffix_bytes > f.suffix_bytes) return error.Corrupt;
            return .{ .commit = commit, .rows = try verified.toOwnedSlice(a), .unacknowledged_tail = tail, .physical_end = physical_end };
        }
        fn serving(self: *Self) !void {
            if (self.base.poisoned) return error.AppendOutcomeUnknown;
            if (!self.recovery_only) {
                if (self.recovery_observed) return error.RecoveryRequired;
                requireNoRecovery(f, self.base.allocator, self.base.io, self.store, self.identity) catch |err| {
                    if (err == error.RecoveryRequired) self.recovery_observed = true;
                    return err;
                };
            }
        }
        fn verifyPlanHistory(self: *Self, plan: f.RepairPlan) !void {
            for (plan.entries) |entry| {
                try f.requireIdentity(entry.intent.store_id, entry.intent.local_node, self.identity);
                const rs = try self.readLocked(self.base.allocator, self.identity.node, entry.intent.audit_seq, 1);
                defer freeReceipts(self.base.allocator, rs);
                if (rs.len != 1) return error.Corrupt;
                const text = try v1.receiptText(self.base.allocator, self.identity.node, rs[0]);
                defer self.base.allocator.free(text);
                if (!std.mem.eql(u8, text, entry.intent.receipt) or !std.mem.eql(u8, &rs[0].prev, &entry.intent.predecessor.hash)) return error.Corrupt;
            }
        }
        fn verifySettlement(self: *Self) !void {
            const bytes = publication.read(self.base.allocator, self.base.io, self.store, "recovery/plan.intent") catch |err| switch (err) {
                error.Corrupt => {
                    _ = self.store.statFile(self.base.io, "recovery/plan.intent", .{ .follow_symlinks = false }) catch |stat_err| switch (stat_err) {
                        error.FileNotFound => return,
                        else => return stat_err,
                    };
                    return error.Corrupt;
                },
                else => return err,
            };
            defer self.base.allocator.free(bytes);
            const plan = try f.decodeRepairPlan(self.base.allocator, bytes);
            defer plan.deinit(self.base.allocator);
            if (!plan.entries[0].intent.settled) return error.RecoveryRequired;
            try self.verifyPlanHistory(plan);
        }
        pub const ProofPage = struct {
            rows: []f.ScanRow,
            more: bool,
            pub fn deinit(self: ProofPage, a: std.mem.Allocator) void {
                for (self.rows) |row| row.deinit(a);
                a.free(self.rows);
            }
        };
        /// Exclusive sequence cursor; reads one bounded sparse page range,
        /// then verifies each value against its committed local chain location.
        pub fn recoveryProofs(self: *Self, a: std.mem.Allocator, after: u64, limit: u32) !ProofPage {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            try self.serving();
            if (limit == 0 or limit > 1024) return error.InvalidScan;
            const locations = try a.alloc(ix.Location, @as(usize, limit) + 1);
            defer a.free(locations);
            var proofs = @import("grove_recovery.zig").ProofIndex(f){ .a = a, .io = self.base.io, .store = self.store, .identity = self.identity };
            const count = try proofs.range(after, locations);
            const rows = try a.alloc(f.ScanRow, @min(count, limit));
            var done: usize = 0;
            errdefer {
                for (rows[0..done]) |row| row.deinit(a);
                a.free(rows);
            }
            for (rows, locations[0..rows.len]) |*row, loc| {
                const value = try proofs.readProof(loc.seq);
                errdefer a.free(value);
                const proof = try f.decodeRecoveryProof(a, value);
                defer proof.deinit(a);
                const plan = try proofs.readPlan(loc.seq);
                defer plan.deinit(a);
                var anchored = false;
                for (plan.entries) |entry| {
                    try f.requireIdentity(entry.intent.store_id, entry.intent.local_node, self.identity);
                    if (entry.intent.audit_seq != loc.seq) continue;
                    if (!std.mem.eql(u8, &proof.event_id, &entry.intent.event.id) or !std.mem.eql(u8, &proof.predecessor, &entry.intent.predecessor.hash) or !std.mem.eql(u8, proof.receipt, entry.intent.receipt) or !f.sameBoundary(try loc.boundary(), entry.target)) return error.Corrupt;
                    const damaged = entry.intent.event;
                    const snap = try self.state(damaged.node) orelse return error.Corrupt;
                    var fs = try ix.Filesystem.init(self.base.io, self.store, .{ .store_id = self.identity.store_id, .node = damaged.node });
                    var index = try ix.Index.init(a, fs.reader(), .{ .store_id = self.identity.store_id, .node = damaged.node }, snap.commit.index, 0);
                    defer index.deinit();
                    const boundary: f.Boundary = if (damaged.last_good.seq == 0) .{} else try (try location(snap, &index, damaged.last_good.seq)).boundary();
                    if (!f.sameBoundary(boundary, damaged.last_good)) return error.Corrupt;
                    anchored = true;
                }
                if (!anchored) return error.Corrupt;
                const rs = try self.readLocked(a, self.identity.node, loc.seq, 1);
                defer freeReceipts(a, rs);
                if (rs.len != 1 or !std.mem.eql(u8, &rs[0].hash, &loc.receipt_hash) or !std.mem.eql(u8, &rs[0].prev, &proof.predecessor)) return error.Corrupt;
                const text = try v1.receiptText(a, self.identity.node, rs[0]);
                defer a.free(text);
                if (!std.mem.eql(u8, text, proof.receipt)) return error.Corrupt;
                row.* = .{ .key = try a.dupe(u8, &(try f.proofScanKey(loc.seq))), .value = value };
                done += 1;
            }
            return .{ .rows = rows, .more = count > limit };
        }
        fn accountIndex(self: *Self, index: *const ix.Index) void {
            self.counters.index_page_reads += index.counters.index_page_reads;
            self.counters.peak_cache_bytes = @max(self.counters.peak_cache_bytes, index.counters.peak_cache_bytes);
        }
        fn indexed(index: *ix.Index, seq: u64) !ix.Location {
            return index.lookup(seq) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return error.Corrupt,
            };
        }
        fn location(snap: *const Snapshot, index: *ix.Index, seq: u64) !ix.Location {
            if (seq <= snap.commit.index.boundary.seq) return indexed(index, seq);
            if (seq > snap.commit.head.seq) return error.Corrupt;
            return snap.rows[@intCast(seq - snap.commit.index.boundary.seq - 1)];
        }
        fn frame(self: *Self, dir: Io.Dir, segment: u32, offset: u64) ![]u8 {
            const bytes = self.base.frameAt(dir, segment, offset) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return error.Corrupt,
            };
            self.counters.frame_reads += 1;
            self.counters.frame_bytes += bytes.len;
            return bytes;
        }
        fn verifyFrame(node: []const u8, bytes: []const u8, row: ix.Location, prev: Hash) !void {
            const framed = codec.decode(bytes, (Options{}).max_payload) catch return error.Corrupt;
            const decoded = decode(framed.frame.payload) catch return error.Corrupt;
            if (bytes.len != row.frame_len or framed.frame.kind != .transaction or framed.frame.sequence != row.seq or decoded.consumed != framed.frame.payload.len or !std.mem.eql(u8, &decoded.receipt.hash, &row.receipt_hash) or !v1.verifyNext(node, row.seq - 1, prev, decoded.receipt)) return error.Corrupt;
        }
        /// Only the checkpoint's right spine and its bounded suffix are read.
        /// Segment names are contiguous by the writer/recovery protocol, so a
        /// single next-roll probe detects pending rolls without listing history.
        fn loadState(self: *Self, node: []const u8) !Snapshot {
            const a = self.base.allocator;
            const io = self.base.io;
            const dir = self.base.dir.openDir(io, node, .{ .follow_symlinks = false }) catch return error.Corrupt;
            defer dir.close(io);
            const identity = f.Format{ .store_id = self.identity.store_id, .node = node };
            const selected = try publication.select(a, io, dir, identity) orelse return error.Corrupt;
            const commit = selected.value;
            errdefer commit.deinit(a);
            const count = commit.head.seq - commit.index.boundary.seq;
            if (count > f.suffix_receipts) return error.Corrupt;
            const rows = try a.alloc(ix.Location, @intCast(count));
            errdefer a.free(rows);
            var fs = try ix.Filesystem.init(io, self.store, identity);
            var index = try ix.Index.init(a, fs.reader(), identity, commit.index, self.config.index_cache_bytes);
            defer index.deinit();
            defer self.accountIndex(&index);
            var boundary = commit.index.boundary;
            if (boundary.seq != 0) {
                const row = try indexed(&index, boundary.seq);
                if (!f.sameBoundary(try row.boundary(), boundary)) return error.Corrupt;
                const prev = if (row.seq == 1) genesis else (try indexed(&index, row.seq - 1)).receipt_hash;
                const bytes = try self.frame(dir, row.segment, row.offset);
                defer a.free(bytes);
                try verifyFrame(node, bytes, row, prev);
            }
            var suffix_bytes: u64 = 0;
            for (rows) |*row| {
                var name: [14]u8 = undefined;
                const stat = dir.statFile(io, try segmentName(&name, boundary.segment), .{ .follow_symlinks = false }) catch return error.Corrupt;
                if (stat.kind != .file or stat.size < boundary.end) return error.Corrupt;
                var segment = boundary.segment;
                var offset = boundary.end;
                if (stat.size == offset) {
                    segment = std.math.add(u32, segment, 1) catch return error.Corrupt;
                    offset = 0;
                }
                // A pristine empty stream starts in segment 1, not segment 2.
                if (boundary.seq == 0) {
                    segment = 1;
                    offset = 0;
                }
                if (segment > commit.head.segment) return error.Corrupt;
                var metadata_count: usize = 0;
                while (true) {
                    const metadata = try metadataFrame(&self.base, dir, segment, offset) orelse break;
                    defer a.free(metadata);
                    self.counters.frame_reads += 1;
                    self.counters.frame_bytes += metadata.len;
                    if (!std.mem.eql(u8, node, self.identity.node) or metadata_count == 2) return error.Corrupt;
                    try verifyMetadata(a, metadata, identity, boundary, commit.generation);
                    metadata_count += 1;
                    offset += metadata.len;
                    if (offset == stat.size) {
                        segment += 1;
                        offset = 0;
                    }
                }
                const bytes = try self.frame(dir, segment, offset);
                defer a.free(bytes);
                suffix_bytes = std.math.add(u64, suffix_bytes, bytes.len) catch return error.Corrupt;
                if (suffix_bytes > f.suffix_bytes) return error.Corrupt;
                const framed = codec.decode(bytes, self.base.options.max_payload) catch return error.Corrupt;
                const decoded = decode(framed.frame.payload) catch return error.Corrupt;
                row.* = .{ .seq = boundary.seq + 1, .receipt_hash = decoded.receipt.hash, .segment = segment, .offset = offset, .frame_len = @intCast(bytes.len) };
                try verifyFrame(node, bytes, row.*, boundary.hash);
                boundary = try row.boundary();
            }
            if (!f.sameBoundary(boundary, commit.head)) return error.Corrupt;
            const physical_end = try physicalEnd(&self.base, dir, commit);
            var name: [14]u8 = undefined;
            var tail = false;
            const head_stat = dir.statFile(io, try segmentName(&name, commit.head.segment), .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => if (commit.head.seq == 0) null else return error.Corrupt,
                else => return err,
            };
            if (head_stat) |stat| {
                if (stat.kind != .file or stat.size < commit.head.end) return error.Corrupt;
                tail = stat.size > physical_end or commit.head.seq == 0;
            }
            if (commit.head.segment < 999999) {
                if (dir.statFile(io, try segmentName(&name, commit.head.segment + 1), .{ .follow_symlinks = false })) |_| {
                    tail = true;
                } else |err| if (err != error.FileNotFound) return err;
            }
            if (!tail and !self.recovery_only) try publication.confirm(io, dir, selected);
            return .{ .commit = commit, .rows = rows, .unacknowledged_tail = tail, .physical_end = physical_end };
        }
        /// The pointer is good until `states` changes: copy the snapshot before anything that may
        /// add a node or grow the map.
        fn state(self: *Self, node: []const u8) !?*Snapshot {
            try self.serving();
            try validateNode(node);
            if (self.states.getPtr(node)) |s| return s;
            // The first flight of a node is making its directory now: nothing is durable yet, and
            // half a directory must not be read as a damaged one.
            if (self.flight) |flight| if (std.mem.eql(u8, flight.node, node)) return null;
            const stat = self.base.dir.statFile(self.base.io, node, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return null,
                else => return err,
            };
            if (stat.kind != .directory) return error.Corrupt;
            const snap = try self.loadState(node);
            errdefer snap.deinit(self.base.allocator);
            if (snap.unacknowledged_tail) return error.RecoveryRequired;
            // One place more than needed: a flight has reserved it and must not fail after its sync.
            try self.states.ensureUnusedCapacity(2);
            self.states.putAssumeCapacity(snap.commit.node, snap);
            return self.states.getPtr(node).?;
        }
        pub fn head(self: *Self, node: []const u8) !u64 {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            return if (try self.state(node)) |s| s.commit.head.seq else 0;
        }
        pub fn getKey(self: *Self, key: []const u8) !?Hash {
            try self.serving();
            return self.base.getKey(key);
        }
        /// Read-only admission/fail-stop check for operational helpers whose
        /// data live outside the log (for example the Arena inventory).
        pub fn requireServing(self: *Self) !void {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            try self.serving();
        }
        pub fn scanCas(self: *Self, a: std.mem.Allocator, after: []const u8, limit: u32) !EnumerationPage {
            try self.serving();
            return self.base.scanCas(a, after, limit);
        }
        /// All admitted durable node identities, including an empty committed
        /// local node and imported peers. Never relies on the lazy read cache.
        pub fn scanNodes(self: *Self, a: std.mem.Allocator, after: []const u8, limit: u32) !EnumerationPage {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            try self.serving();
            var page = try Enumeration.init(a, after, limit);
            defer page.deinit();
            var it = self.states.keyIterator();
            while (it.next()) |node| page.offer(.{ .key = node.*, .value = "" });
            return page.finish();
        }
        // Kind-1 scan rows carry a UTF-8 key and a tagged SHA-256 or BLAKE3 value.
        fn validateCasWrite(key: []const u8, new: ?Hash) Error!void {
            try validateKey(key);
            if (!std.unicode.utf8ValidateSlice(key)) return error.InvalidKey;
            if (new) |hash| {
                if ((hash[0] != f.sha256_code and hash[0] != f.blake3_code) or hash[1] != f.digest_length) return error.InvalidRecord;
            }
        }
        pub fn cas(self: *Self, key: []const u8, expected: ?Hash, new: Hash) !CasResult {
            try self.serving();
            try validateCasWrite(key, new);
            try self.settleSoft();
            self.base.fault_parent = self.faults();
            return self.base.cas(key, expected, new);
        }
        pub fn casAll(self: *Self, ops: []const ReceiptLog.CasOp) !ReceiptLog.CasAllResult {
            try self.serving();
            try ReceiptLog.validateCasCount(ops.len);
            for (ops) |op| try validateCasWrite(op.key, op.new);
            try self.settleSoft();
            self.base.fault_parent = self.faults();
            return self.base.casAll(ops);
        }
        pub fn read(self: *Self, a: std.mem.Allocator, node: []const u8, from: u64, limit: u64) ![]Receipt {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            return self.readLocked(a, node, from, limit);
        }
        fn readLocked(self: *Self, a: std.mem.Allocator, node: []const u8, from: u64, limit: u64) ![]Receipt {
            if (self.base.poisoned) return error.AppendOutcomeUnknown;
            if (from == 0) return error.InvalidRecord;
            const snap = (try self.state(node)) orelse return a.alloc(Receipt, 0);
            const count = try readCount(usize, snap.commit.head.seq, from, limit);
            const result = try a.alloc(Receipt, count);
            var filled: usize = 0;
            errdefer a.free(result);
            errdefer {
                for (result[0..filled]) |r| freeReceipt(a, r);
            }
            const dir = try self.base.dir.openDir(self.base.io, node, .{});
            defer dir.close(self.base.io);
            var fs = try ix.Filesystem.init(self.base.io, self.store, .{ .store_id = self.identity.store_id, .node = node });
            var index = try ix.Index.init(self.base.allocator, fs.reader(), .{ .store_id = self.identity.store_id, .node = node }, snap.commit.index, self.config.index_cache_bytes);
            defer index.deinit();
            defer self.accountIndex(&index);
            for (result, 0..) |*r, i| {
                const row = try location(snap, &index, from + i);
                const bytes = try self.frame(dir, row.segment, row.offset);
                defer self.base.allocator.free(bytes);
                const framed = codec.decode(bytes, self.base.options.max_payload) catch return error.Corrupt;
                const decoded = decode(framed.frame.payload) catch return error.Corrupt;
                const prev = if (row.seq == 1) genesis else (try location(snap, &index, row.seq - 1)).receipt_hash;
                if (bytes.len != row.frame_len or framed.frame.kind != .transaction or framed.frame.sequence != row.seq or decoded.consumed != framed.frame.payload.len or !std.mem.eql(u8, &decoded.receipt.hash, &row.receipt_hash) or !v1.verifyNext(node, row.seq - 1, prev, decoded.receipt)) return error.Corrupt;
                r.* = try ownReceipt(a, decoded.receipt);
                filled += 1;
            }
            return result;
        }
        pub fn append(self: *Self, node: []const u8, kind: []const u8, at: []const u8, body: []const u8) !Receipt {
            return self.appendChecked(node, null, kind, at, body);
        }

        /// Publish a derived transition only against the exact durable cut it
        /// was prepared from. A queued soft row is already a competing writer.
        /// Compare inside the same writer fence as stage, after any flight.
        pub const Cut = struct { seq: u64 = 0, hash: Hash = genesis };
        pub fn appendAt(self: *Self, node: []const u8, expected: Cut, kind: []const u8, at: []const u8, body: []const u8) !Receipt {
            if (self.recovery_only) return error.Immutable;
            return self.appendChecked(node, expected, kind, at, body);
        }

        fn appendChecked(self: *Self, node: []const u8, expected: ?Cut, kind: []const u8, at: []const u8, body: []const u8) !Receipt {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            if (self.base.poisoned) return error.AppendOutcomeUnknown;
            try v1.validateFields(node, kind, at, body);
            try self.awaitLanding();
            if (self.pending(node)) {
                if (expected != null) return error.StaleCut;
                // Rows without a sync come first in the chain: join their group and wait.
                const joined = try self.softLocked(node, kind, at, body);
                errdefer freeReceipt(self.base.allocator, joined);
                try self.waitLocked(node, joined.seq);
                return joined;
            }
            const snap = try self.state(node);
            // ABI 1.8 G2: an imported (follower) log takes records only by importSegment. The
            // refusal happens before any allocation or write. An unreadable mark path fails closed.
            if (snap) |s| if (s.follower_marked) return error.FollowerNode;
            if (followerMarked(self.base.io, self.store, node) catch return error.FollowerMarkUnreadable) return error.FollowerNode;
            const seq = if (snap) |s| s.commit.head.seq else 0;
            const prev = if (snap) |s| s.commit.head.hash else genesis;
            if (expected) |cut| {
                if (seq != cut.seq or !std.mem.eql(u8, &prev, &cut.hash)) return error.StaleCut;
            }
            const next = std.math.add(u64, seq, 1) catch return error.LogLimitExceeded;
            if (next > f.max_json_integer) return error.LogLimitExceeded;
            const r = Receipt{ .seq = next, .prev = prev, .hash = try v1.chainHash(self.base.allocator, node, next, prev, kind, at, body), .kind = kind, .at = at, .body = body };
            const owned = try ownReceipt(self.base.allocator, r);
            errdefer freeReceipt(self.base.allocator, owned);
            _ = try self.stage(node, &.{r}, false, false);
            return owned;
        }
        // Group commit (formal/RuralDurableMark.tla). `appendSoft` numbers and chains a row and
        // returns; the row lives in memory. `wait` returns once the durable mark covers a number:
        // the first waiter becomes the leader, takes every row there, writes the frames, syncs
        // once and publishes one COMMIT; the others sleep. The mark is the COMMIT head, which is
        // also what recovery finds, so the format does not change: a group looks on disk like one
        // import of its rows. There is no timer: rows that arrive while a flight waits for the
        // disk make the next one.
        /// Append without a sync. The number in the receipt is NOT durable before `wait` said so;
        /// a crash may drop the row and give its number to another. At the bound of
        /// `Config.soft_*` the append first commits the rows already there.
        pub fn appendSoft(self: *Self, node: []const u8, kind: []const u8, at: []const u8, body: []const u8) !Receipt {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            if (self.base.poisoned) return error.AppendOutcomeUnknown;
            try v1.validateFields(node, kind, at, body);
            return self.softLocked(node, kind, at, body);
        }
        /// Returns when row `seq` of `node` and all before it are durable. After a failed sync
        /// every waiter gets AppendOutcomeUnknown, also for rows an earlier sync covered: the
        /// handle serves no more until it is opened again. A number never given out is refused.
        pub fn wait(self: *Self, node: []const u8, seq: u64) !void {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            return self.waitLocked(node, seq);
        }
        /// The durable mark of `node`: the newest number whose frames, COMMIT slot and directory
        /// entries are on disk. It only grows. `head` and `read` see no further either.
        pub fn durable(self: *Self, node: []const u8) !u64 {
            return self.head(node);
        }
        /// Make every row appended before this call durable, on all nodes.
        pub fn settleSoft(self: *Self) !void {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            return self.settleLocked();
        }
        fn settleLocked(self: *Self) !void {
            // Fix the goal first: rows that others append meanwhile are not part of it.
            const Goal = struct { node: []const u8, seq: u64 };
            const a = self.base.allocator;
            var goals: std.ArrayList(Goal) = .empty;
            defer goals.deinit(a);
            var it = self.soft.iterator();
            while (it.next()) |entry| {
                const items = entry.value_ptr.items.items;
                if (items.len != 0) try goals.append(a, .{ .node = entry.key_ptr.*, .seq = items[items.len - 1].seq });
            }
            try self.awaitLanding();
            for (goals.items) |goal| try self.waitLocked(goal.node, goal.seq);
        }
        fn pending(self: *Self, node: []const u8) bool {
            return if (self.soft.getPtr(node)) |soft| soft.items.items.len != 0 else false;
        }
        /// The last row of the chain, durable or not.
        fn tipOf(self: *Self, node: []const u8, snap: ?*const Snapshot) Tip {
            if (self.soft.getPtr(node)) |soft| if (soft.items.getLastOrNull()) |last| return .{ .seq = last.seq, .hash = last.hash };
            if (self.flight) |flight| if (std.mem.eql(u8, flight.node, node)) return flight.tip;
            return if (snap) |s| .{ .seq = s.commit.head.seq, .hash = s.commit.head.hash } else .{ .seq = 0, .hash = genesis };
        }
        /// Everything that writes the log outside a flight waits for the flight to end first.
        fn awaitLanding(self: *Self) !void {
            while (self.flight != null) try self.landed.wait(self.base.io, &self.base.mutex);
            if (self.base.poisoned) return error.AppendOutcomeUnknown;
        }
        fn freeItems(self: *Self, items: *std.ArrayList(Item)) void {
            for (items.items) |item| self.base.allocator.free(item.frame);
            items.deinit(self.base.allocator);
        }
        /// Caller holds the mutex and has validated the fields.
        fn softLocked(self: *Self, node: []const u8, kind: []const u8, at: []const u8, body: []const u8) !Receipt {
            const a = self.base.allocator;
            const most = @min(self.config.soft_receipts, @min(self.config.suffix_receipts, self.config.checkpoint_receipts));
            const most_bytes = @min(self.config.soft_bytes, @min(self.config.suffix_bytes, self.config.checkpoint_bytes));
            const size = codec.header_size + encodedLen(.{ .seq = 0, .prev = genesis, .hash = genesis, .kind = kind, .at = at, .body = body });
            while (true) {
                const soft = self.soft.getPtr(node) orelse break;
                const count = soft.items.items.len;
                if (count == 0 or (count < most and soft.bytes + size <= most_bytes)) break;
                if (self.flight == null) try self.launch(node) else try self.landed.wait(self.base.io, &self.base.mutex);
                if (self.base.poisoned) return error.AppendOutcomeUnknown;
            }
            const snap = try self.state(node);
            // ABI 1.8 G2, as in `append`.
            if (snap) |s| if (s.follower_marked) return error.FollowerNode;
            if (followerMarked(self.base.io, self.store, node) catch return error.FollowerMarkUnreadable) return error.FollowerNode;
            const last = self.tipOf(node, snap);
            const next = std.math.add(u64, last.seq, 1) catch return error.LogLimitExceeded;
            if (next > f.max_json_integer) return error.LogLimitExceeded;
            const r = Receipt{ .seq = next, .prev = last.hash, .hash = try v1.chainHash(a, node, next, last.hash, kind, at, body), .kind = kind, .at = at, .body = body };
            const owned = try ownReceipt(a, r);
            errdefer freeReceipt(a, owned);
            const bytes = try self.encodeFrame(r);
            errdefer a.free(bytes);
            if (!self.soft.contains(node)) {
                const key = try a.dupe(u8, node);
                errdefer a.free(key);
                try self.soft.put(a, key, .{});
            }
            const soft = self.soft.getPtr(node).?;
            try soft.items.append(a, .{ .seq = next, .hash = r.hash, .frame = bytes });
            soft.bytes += bytes.len;
            return owned;
        }
        inline fn testAck(self: *Self, point: WaitTestPoint, node: []const u8, seq: u64) bool {
            if (@import("builtin").is_test) {
                if (self.wait_test) |fixture| return fixture.ack(fixture.context, point, node, seq);
            }
            return false;
        }
        fn waitLocked(self: *Self, node: []const u8, seq: u64) !void {
            while (true) {
                if (self.base.poisoned) {
                    if (self.testAck(.poisoned, node, seq)) return;
                    return error.AppendOutcomeUnknown;
                }
                const snap = try self.state(node);
                if (seq <= if (snap) |s| s.commit.head.seq else 0) return;
                if (seq > self.tipOf(node, snap).seq) return error.InvalidRecord;
                // Woken or new, a writer looks at its own number again. The first one that finds
                // no flight leads the next.
                if (self.flight == null) {
                    try self.launch(node);
                } else {
                    if (self.testAck(.before_park, node, seq)) return;
                    try self.landed.wait(self.base.io, &self.base.mutex);
                    if (self.testAck(.after_wake, node, seq)) return;
                }
            }
        }
        /// Commit the waiting rows of `node` as one group. Caller holds the mutex, no flight is
        /// under way, and `node` stays valid during the call. The mutex is free during the disk
        /// waits. An error before the first write leaves the rows waiting.
        fn launch(self: *Self, node: []const u8) !void {
            const soft = self.soft.getPtr(node) orelse return;
            if (soft.items.items.len == 0) return;
            const old: ?Snapshot = if (try self.state(node)) |s| s.* else null;
            var taken = soft.*;
            const items = taken.items.items;
            soft.* = .{};
            self.flight = .{ .node = node, .tip = .{ .seq = items[items.len - 1].seq, .hash = items[items.len - 1].hash } };
            defer {
                self.flight = null;
                self.landed.broadcast(self.base.io);
            }
            _ = self.commitItems(node, old, items, false, false, true) catch |err| {
                // Not poisoned: nothing was written and the mutex was never free, so the list is
                // still empty and the map unchanged.
                if (!self.base.poisoned) soft.* = taken else self.freeItems(&taken.items);
                return err;
            };
            self.freeItems(&taken.items);
            self.group_commits += 1;
        }
        fn encodeFrame(self: *Self, r: Receipt) ![]u8 {
            const payload = try encode(self.base.allocator, r);
            defer self.base.allocator.free(payload);
            return codec.encode(self.base.allocator, .{ .kind = .transaction, .sequence = r.seq, .payload = payload }, self.base.options.max_payload);
        }
        /// Who says that the records are the node's (RU-07 section 9).
        const Source = union(enum) {
            /// Nobody. Enough in a store without a pin, never in a pinned one.
            unproven,
            /// A head statement the node signed. null = the closing head in the row of a retired node.
            head: ?[]const u8,
        };
        /// The import of ABI 1.8: whoever can compute SHA-256 can make these records. A pinned
        /// store answers `SourceNotProven`.
        pub fn importSegment(self: *Self, node: []const u8, receipts: []const Receipt) !u64 {
            return self.importFrom(node, receipts, .unproven);
        }
        /// RU-07: records that end exactly at a head which `node` signed (204 bytes), or, without
        /// a head, at the closing head of a retired node. The checks I1 to I8 run under the lock
        /// against the table on disk at that moment; a refusal writes nothing. After the commit
        /// the head is kept as HEAD-<node>. When that fails the records are in, and the handle is
        /// fenced; the same call after opening again finishes the work.
        /// A store without a pin has nothing to prove against: `NoPin`.
        pub fn importProven(self: *Self, node: []const u8, receipts: []const Receipt, head_statement: ?[]const u8) !u64 {
            return self.importFrom(node, receipts, .{ .head = head_statement });
        }
        /// True for a pinned store. FORMAT is read again until it says so: the store may have been
        /// pinned after this handle was opened, and from then on no unproven record comes in.
        fn requireSource(self: *Self, node: []const u8, source: Source) !bool {
            if (!self.identity.pinned) {
                const marker = try replica.Store(f).loadMarker(self.base.allocator, self.base.io, self.store, self.identity);
                defer marker.deinit(self.base.allocator);
                self.identity.pinned = marker.pinned;
            }
            if (!self.identity.pinned) return if (source == .head) error.NoPin else false;
            if (std.mem.eql(u8, node, self.identity.node)) return error.OwnLog;
            return if (source == .unproven) error.SourceNotProven else true;
        }
        /// I3 to I8 for `records`, sorted and without repeats. The state is read here and not kept:
        /// the table in force is the one on disk. True when the head given is what proved them. For
        /// a retired node that is the head in its row, and the given one counts for nothing.
        fn requireProof(self: *Self, node: []const u8, records: []const Receipt, head_statement: ?[]const u8) !bool {
            const a = self.base.allocator;
            var known = replica.Store(f).load(a, self.base.io, self.store, self.identity.store_id, .{ .fault = self.faults() }) catch |err| {
                // The sync before anybody relies on the table. After a failed one a second try may
                // be told "done" without a write (H-02), so this handle does not try again.
                if (err == error.InputOutput or err == error.NoSpaceLeft) self.base.poisoned = true;
                return err;
            };
            defer known.deinit();
            const name = try replica_codec.Name.init(node);
            const end: Tip = if (try self.state(node)) |s| .{ .seq = s.commit.head.seq, .hash = s.commit.head.hash } else .{ .seq = 0, .hash = genesis };
            var own: replica_check.OwnCopy = .{ .end = .{ .seq = end.seq, .hash = end.hash } };
            const first = if (records.len == 0) 0 else records[0].seq;
            const count: usize = @intCast(if (first == 0 or first > end.seq) 0 else @min(records.len, end.seq - first + 1));
            const overlap = try a.alloc(Hash, count);
            defer a.free(overlap);
            for (overlap, 0..) |*hash, i| hash.* = (try self.positionAt(node, first + i)).hash;
            own.overlap = overlap;
            const proof: replica_check.Proof = if (head_statement) |bytes| proof: {
                const claimed = try replica_codec.Head.decode(bytes);
                const same = claimed.node.eql(name);
                break :proof .{ .head = .{ .bytes = bytes, .known = .{
                    .kept = if (known.keptHead(claimed.node)) |kept| kept.head.at else null,
                    .own = if (same and claimed.at.seq != 0 and claimed.at.seq <= end.seq) try self.positionAt(node, claimed.at.seq) else null,
                } } };
            } else .none;
            const local = try replica_codec.Name.init(self.identity.node);
            _ = try replica_check.checkSlice(self.identity.store_id, local, name, known.table, proof, records, own);
            const row = known.table.?.find(name).?; // accepted, so both are there
            return head_statement != null and row.closing == null;
        }
        fn positionAt(self: *Self, node: []const u8, seq: u64) !replica_codec.Position {
            const stored = try self.readLocked(self.base.allocator, node, seq, 1);
            defer freeReceipts(self.base.allocator, stored);
            if (stored.len != 1) return error.Corrupt;
            return .{ .seq = seq, .hash = stored[0].hash };
        }
        /// The accepted head becomes HEAD-<node>. Its records are durable already.
        fn keepHead(self: *Self, node: []const u8, bytes: []const u8) !void {
            const at = (try replica_codec.Head.decode(bytes)).at;
            const own: ?replica_codec.Position = if (at.seq == 0) null else try self.positionAt(node, at.seq);
            _ = try replica.Store(f).putHead(self.base.allocator, self.base.io, self.store, self.identity.store_id, bytes, own, .{ .fault = self.faults() });
        }
        fn importFrom(self: *Self, node: []const u8, receipts: []const Receipt, source: Source) !u64 {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            if (self.base.poisoned) return error.AppendOutcomeUnknown;
            try validateNode(node);
            var pinned = try self.requireSource(node, source);
            const waits = self.flight != null or self.pending(node);
            try self.awaitLanding();
            while (self.pending(node)) {
                try self.waitLocked(node, self.tipOf(node, null).seq);
                try self.awaitLanding();
            }
            // The mutex was free: somebody may have pinned the store meanwhile.
            if (waits) pinned = try self.requireSource(node, source);
            const a = self.base.allocator;
            const sorted = try a.dupe(Receipt, receipts);
            defer a.free(sorted);
            std.mem.sort(Receipt, sorted, {}, struct {
                fn less(_: void, x: Receipt, y: Receipt) bool {
                    return x.seq < y.seq;
                }
            }.less);
            var count: usize = 0;
            for (sorted) |r| {
                if (count != 0 and sorted[count - 1].seq == r.seq) {
                    if (!equalReceipt(sorted[count - 1], r)) return error.ChainBroken;
                    continue;
                }
                sorted[count] = r;
                count += 1;
            }
            var by_head = false;
            if (pinned and broken != .check_after_commit) by_head = try self.requireProof(node, sorted[0..count], source.head);
            const snap = try self.state(node);
            var seq = if (snap) |s| s.commit.head.seq else 0;
            var hash = if (snap) |s| s.commit.head.hash else genesis;
            const head_seq = seq;
            var first: usize = 0;
            for (sorted[0..count]) |r| {
                try v1.validateFields(node, r.kind, r.at, r.body);
                if (r.seq <= head_seq) {
                    if (r.seq == 0) return error.ChainBroken;
                    const stored = try self.readLocked(a, node, r.seq, 1);
                    defer freeReceipts(a, stored);
                    if (stored.len != 1 or !equalReceipt(stored[0], r)) return error.ChainBroken;
                    first += 1;
                } else {
                    if (!v1.verifyNext(node, seq, hash, r)) return error.ChainBroken;
                    seq = r.seq;
                    hash = r.hash;
                }
            }
            // ABI 1.8 G1: only an import that adds at least one record marks the node.
            const reached = if (first == count) head_seq else try self.stage(node, sorted[first..count], false, true);
            if (pinned and broken == .check_after_commit) by_head = try self.requireProof(node, sorted[0..count], source.head);
            if (by_head) self.keepHead(node, source.head.?) catch {
                self.base.poisoned = true;
                return error.AppendOutcomeUnknown;
            };
            return reached;
        }
        /// ABI 1.8 G1/G5 write side: publish `.embedder/.rural/imported/<node>` and make it
        /// durable. Order: create the three directories (no symlink followed), write-temp
        /// `<node>.tmp`, fsync, rename, then fsync `imported/`, `.rural/`, `.embedder/` and the
        /// store root. The four directory syncs run on every first marking of a node per handle,
        /// also when the mark or a directory already exists: a call killed earlier may have left
        /// a name that only the page cache holds. Nothing is removed on failure (a leftover
        /// `<node>.tmp` is not a mark; the next marking replaces it).
        /// Returns error.FollowerMarkFailed. From the temp fsync on, a failure also poisons the
        /// handle: a failed sync or rename leaves the mark's durability unknown, so this handle
        /// must not commit an import over it.
        fn markFollower(self: *Self, node: []const u8) error{FollowerMarkFailed}!void {
            const io = self.base.io;
            var dirs: [follower_mark_dirs.len]Io.Dir = undefined;
            var opened: usize = 0;
            defer for (dirs[0..opened]) |d| d.close(io);
            const temp = self.markFollowerPrepare(node, &dirs, &opened) catch return error.FollowerMarkFailed;
            self.markFollowerPublish(node, temp, &dirs) catch {
                self.base.poisoned = true;
                return error.FollowerMarkFailed;
            };
        }
        /// Opens the mark directories (creating missing ones). Returns true when the mark file is
        /// absent and an empty `<node>.tmp` was created for it.
        fn markFollowerPrepare(self: *Self, node: []const u8, dirs: *[follower_mark_dirs.len]Io.Dir, opened: *usize) !bool {
            const io = self.base.io;
            var parent = self.store;
            for (follower_mark_dirs) |name| {
                try faultio.boundary(self.faults(), .parent_create);
                parent.createDir(io, name, .fromMode(0o700)) catch |err| switch (err) {
                    error.PathAlreadyExists => {},
                    else => return err,
                };
                dirs[opened.*] = try parent.openDir(io, name, .{ .follow_symlinks = false });
                parent = dirs[opened.*];
                opened.* += 1;
            }
            if (parent.statFile(io, node, .{ .follow_symlinks = false })) |stat| {
                if (stat.kind != .file) return error.Corrupt;
                return false;
            } else |err| if (err != error.FileNotFound) return err;
            var buffer: [36]u8 = undefined;
            const temp = std.fmt.bufPrint(&buffer, "{s}.tmp", .{node}) catch return error.InvalidNode;
            parent.deleteFile(io, temp) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
            try faultio.boundary(self.faults(), .parent_create);
            // Exclusive create never follows a symlink planted at the temp name.
            const file = try parent.createFile(io, temp, .{ .exclusive = true, .permissions = .fromMode(0o600) });
            file.close(io);
            return true;
        }
        fn markFollowerPublish(self: *Self, node: []const u8, temp: bool, dirs: *const [follower_mark_dirs.len]Io.Dir) !void {
            const io = self.base.io;
            const imported = dirs[2];
            if (temp) {
                var buffer: [36]u8 = undefined;
                const temp_name = std.fmt.bufPrint(&buffer, "{s}.tmp", .{node}) catch return error.InvalidNode;
                {
                    const file = try imported.openFile(io, temp_name, .{ .follow_symlinks = false });
                    defer file.close(io);
                    try faultio.sync(self.faults(), io, file, .metadata_sync);
                }
                try faultio.rename(self.faults(), io, imported, temp_name, node, false);
            }
            try faultio.syncDir(self.faults(), io, imported, .publication_sync);
            try faultio.syncDir(self.faults(), io, dirs[1], .parent_sync);
            try faultio.syncDir(self.faults(), io, dirs[0], .parent_sync);
            try faultio.syncDir(self.faults(), io, self.store, .parent_sync);
        }
        fn stage(self: *Self, node: []const u8, receipts: []const Receipt, force_checkpoint: bool, follower: bool) !u64 {
            const a = self.base.allocator;
            const old: ?Snapshot = if (try self.state(node)) |s| s.* else null;
            if (receipts.len == 0) {
                const s = old orelse return 0;
                if (s.commit.head.seq == s.commit.index.boundary.seq) return s.commit.head.seq;
            }
            // Every caller allocation and frame encoding is complete before
            // the first persistent write. R-04b reserves its sole scratch
            // allocation before page staging and uses bounded local scratch.
            try faultio.reserve(self.faults());
            const items = try a.alloc(Item, receipts.len);
            defer a.free(items);
            var encoded: usize = 0;
            defer for (items[0..encoded]) |item| a.free(item.frame);
            for (receipts, items) |r, *item| {
                item.* = .{ .seq = r.seq, .hash = r.hash, .frame = try self.encodeFrame(r) };
                encoded += 1;
            }
            return self.commitItems(node, old, items, force_checkpoint, follower, false);
        }
        /// Recovery treats every visible stream as authoritative. Build the
        /// first batch (including any index pages) in a private store-shaped
        /// tree, then publish log/<node> as one no-replace directory move.
        /// Interrupted stages are outside log/ and cannot authorize work.
        const FirstStream = struct {
            const prefix = "private-stream-";
            name: [prefix.len + 32]u8,
            parent: Io.Dir,
            embedder: Io.Dir,
            created_embedder: bool,
            created_rural: bool,
            store: Io.Dir,
            log: Io.Dir,

            fn ensure(io: Io, dir: Io.Dir, name: []const u8) !bool {
                dir.createDir(io, name, .fromMode(0o700)) catch |err| switch (err) {
                    error.PathAlreadyExists => return false,
                    else => return err,
                };
                return true;
            }

            fn begin(self: *Self) !FirstStream {
                const io = self.base.io;
                const fault = self.faults();
                try faultio.boundary(fault, .parent_create);
                const created_embedder = try ensure(io, self.store, ".embedder");
                errdefer if (created_embedder) self.store.deleteDir(io, ".embedder") catch {};
                const embedder = try self.store.openDir(io, ".embedder", .{ .follow_symlinks = false });
                errdefer embedder.close(io);
                const created_rural = try ensure(io, embedder, ".rural");
                errdefer if (created_rural) embedder.deleteDir(io, ".rural") catch {};
                const private = try embedder.openDir(io, ".rural", .{ .follow_symlinks = false });
                errdefer private.close(io);
                var nonce: [16]u8 = undefined;
                io.random(&nonce);
                const name = prefix ++ std.fmt.bytesToHex(nonce, .lower);
                try private.createDir(io, name, .fromMode(0o700));
                errdefer private.deleteDir(io, name) catch {};
                const root = try private.openDir(io, name, .{ .follow_symlinks = false });
                errdefer root.close(io);
                try root.createDir(io, "log", .fromMode(0o700));
                errdefer root.deleteDir(io, "log") catch {};
                const log = try root.openDir(io, "log", .{ .follow_symlinks = false });
                errdefer log.close(io);
                try faultio.syncDir(fault, io, root, .parent_sync);
                try faultio.syncDir(fault, io, private, .parent_sync);
                try faultio.syncDir(fault, io, embedder, .parent_sync);
                try faultio.syncDir(fault, io, self.store, .parent_sync);
                return .{
                    .name = name.*,
                    .parent = private,
                    .embedder = embedder,
                    .created_embedder = created_embedder,
                    .created_rural = created_rural,
                    .store = root,
                    .log = log,
                };
            }

            fn finish(stage_dir: FirstStream, self: *Self, node: []const u8) !void {
                const io = self.base.io;
                const fault = self.faults();
                switch (faultio.visit(fault, .metadata_rename)) {
                    .proceed => try @import("publish_directory.zig").install(io, stage_dir.log, node, self.base.dir, node),
                    .rename_failure => return error.AccessDenied,
                    .no_space => return error.NoSpaceLeft,
                    else => unreachable,
                }
                try faultio.syncDir(fault, io, self.base.dir, .publication_sync);
                try faultio.syncDir(fault, io, stage_dir.log, .parent_sync);
            }

            fn deinit(stage_dir: FirstStream, io: Io, store: Io.Dir) void {
                stage_dir.log.close(io);
                stage_dir.store.close(io);
                // Only this freshly created private tree, never log/<node>.
                stage_dir.parent.deleteTree(io, &stage_dir.name) catch {};
                stage_dir.parent.close(io);
                if (stage_dir.created_rural) stage_dir.embedder.deleteDir(io, ".rural") catch {};
                stage_dir.embedder.close(io);
                if (stage_dir.created_embedder) store.deleteDir(io, ".embedder") catch {};
            }
        };

        /// Write `items` behind the durable head and publish them with one COMMIT. `grouped`: one
        /// sync per segment file for all frames (not one per frame), and the mutex is free while
        /// the disk is written; the caller has set `flight`, which keeps every other writer out.
        /// `old` is a copy, never a pointer into `states`: the map moves when it grows, and up to
        /// root-2.5 a read through the old address ended the process. What the copy
        /// points to (rows, node name) lives until this call replaces the entry.
        fn commitItems(self: *Self, node: []const u8, old: ?Snapshot, items: []const Item, force_checkpoint: bool, follower: bool, grouped: bool) !u64 {
            const a = self.base.allocator;
            const io = self.base.io;
            const empty = f.Commit{ .store_id = self.identity.store_id, .node = node, .generation = 0, .head = .{}, .index = .{} };
            const prior = if (old) |s| s.commit else empty;
            const generation = std.math.add(u64, prior.generation, 1) catch return error.LogLimitExceeded;
            const total_count = std.math.add(u64, prior.head.seq, items.len) catch return error.LogLimitExceeded;
            if (total_count > f.max_json_integer) return error.LogLimitExceeded;
            var installed = false;
            const old_suffix: usize = @intCast(prior.head.seq - prior.index.boundary.seq);
            const row_count = std.math.add(usize, old_suffix, items.len) catch return error.LogLimitExceeded;
            const rows = try a.alloc(ix.Location, try allocationCount(usize, ix.Location, row_count));
            defer a.free(rows);
            if (old) |s| @memcpy(rows[0..old_suffix], s.rows);
            var segment = prior.head.segment;
            var end = if (self.durable_mode == .best_effort and old != null and std.mem.eql(u8, node, self.identity.node)) old.?.physical_end else prior.head.end;
            for (items, 0..) |item, i| {
                if (end != 0 and ((self.recovery_only and self.durable_mode == .best_effort) or (std.math.add(u64, end, item.frame.len) catch return error.LogLimitExceeded) > self.config.segment_bytes)) {
                    segment = std.math.add(u32, segment, 1) catch return error.LogLimitExceeded;
                    end = 0;
                }
                var name: [14]u8 = undefined;
                _ = try segmentName(&name, segment);
                rows[old_suffix + i] = .{ .seq = item.seq, .receipt_hash = item.hash, .segment = segment, .offset = end, .frame_len = @intCast(item.frame.len) };
                end = std.math.add(u64, end, item.frame.len) catch return error.LogLimitExceeded;
            }
            const owned_node = try a.dupe(u8, node);
            errdefer if (!installed) a.free(owned_node);
            const was_marked = if (old) |s| s.follower_marked else false;
            try self.states.ensureUnusedCapacity(1); // may move the map; `old` is a copy
            var root = prior.index;
            var suffix_bytes: u64 = 0;
            for (rows) |row| suffix_bytes = std.math.add(u64, suffix_bytes, row.frame_len) catch return error.LogLimitExceeded;
            const advance = force_checkpoint or rows.len > @min(self.config.suffix_receipts, self.config.checkpoint_receipts) or suffix_bytes > @min(self.config.suffix_bytes, self.config.checkpoint_bytes);
            const retained = try a.alloc(ix.Location, if (advance) 0 else rows.len);
            errdefer if (!installed) a.free(retained);
            if (!advance) @memcpy(retained, rows);
            try publication.cut(self.hook, .reserve);
            // ABI 1.8 G1/G5: the follower mark is durable before the first persistent write of
            // the import, so before its COMMIT. Crash states: (nothing imported, not marked),
            // (nothing imported, marked), (imported, marked); never (imported, not marked).
            const follower_marked = follower or was_marked;
            if (follower and !was_marked) try self.markFollower(node);
            const first = if (old == null) FirstStream.begin(self) catch {
                self.base.poisoned = true;
                return error.AppendOutcomeUnknown;
            } else null;
            defer if (first) |staging| staging.deinit(io, self.store);
            // Candidate pages are accelerators; publish/sync before frames is
            // safe. No COMMIT references them until every data sync completes.
            var fs = try ix.Filesystem.init(io, if (first) |staging| staging.store else self.store, .{ .store_id = self.identity.store_id, .node = node });
            fs.fault = self.faults();
            if (advance) {
                root = ix.extend(a, &fs, .{ .store_id = self.identity.store_id, .node = node }, root, rows) catch |err| {
                    if (err == error.OutOfMemory and fs.counters.pages_written == 0) return err;
                    self.base.poisoned = true;
                    return error.AppendOutcomeUnknown;
                };
            }
            var scratch: [2048]u8 = undefined;
            var fixed = std.heap.FixedBufferAllocator.init(&scratch);
            const next = f.Commit{ .store_id = self.identity.store_id, .node = owned_node, .generation = generation, .head = try rows[rows.len - 1].boundary(), .index = root };
            const commit_bytes = try f.encodeCommitSlot(fixed.allocator(), next);
            // From the first directory mutation on, every error poisons the
            // handle; neither disk nor the process can guess acknowledgement.
            // A checkpoint (at most once per suffix) keeps the mutex: it has just written pages.
            const apart = grouped and !advance;
            if (apart) self.base.mutex.unlock(io);
            const persisted = self.persistBatch(first, node, prior, rows[old_suffix..], items, commit_bytes, grouped);
            if (apart) self.base.mutex.lockUncancelable(io);
            persisted catch {
                self.base.poisoned = true;
                return error.AppendOutcomeUnknown;
            };
            // A head swap may have failed while the mutex was free: then nobody is told "durable".
            if (self.base.poisoned) return error.AppendOutcomeUnknown;
            faultio.observe(self.faults(), .memory_publish);
            if (self.states.fetchRemove(node)) |removed| removed.value.deinit(a);
            self.states.putAssumeCapacity(owned_node, .{ .commit = next, .rows = retained, .unacknowledged_tail = false, .follower_marked = follower_marked, .physical_end = end + (if (self.durable_mode == .best_effort and std.mem.eql(u8, node, self.identity.node)) commit_bytes.len else @as(usize, 0)) });
            installed = true;
            publication.cut(self.hook, .memory) catch {
                self.base.poisoned = true;
                return error.AppendOutcomeUnknown;
            };
            publication.cut(self.hook, .ack) catch {
                self.base.poisoned = true;
                return error.AppendOutcomeUnknown;
            };
            faultio.observe(self.faults(), .acknowledge);
            self.acknowledgements += 1;
            return next.head.seq;
        }
        pub fn checkpoint(self: *Self) !void {
            try self.base.mutex.lock(self.base.io);
            defer self.base.mutex.unlock(self.base.io);
            try self.serving();
            try self.settleLocked();
            try self.awaitLanding();
            const a = self.base.allocator;
            var names: std.ArrayList([]u8) = .empty;
            defer {
                for (names.items) |name| a.free(name);
                names.deinit(a);
            }
            var it = self.states.keyIterator();
            while (it.next()) |name| {
                const owned = try a.dupe(u8, name.*);
                errdefer a.free(owned);
                try names.append(a, owned);
            }
            for (names.items) |name| _ = try self.stage(name, &.{}, true, false);
        }
        fn persistBatch(self: *Self, first: ?FirstStream, node: []const u8, prior: f.Commit, rows: []const ix.Location, items: []const Item, commit_bytes: []const u8, grouped: bool) !void {
            const io = self.base.io;
            const parent = if (first) |staging| staging.log else self.base.dir;
            try faultio.boundary(self.faults(), .parent_create);
            parent.createDir(io, node, .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return err,
            };
            try faultio.syncDir(self.faults(), io, parent, .directory_sync);
            const dir = try parent.openDir(io, node, .{ .follow_symlinks = false });
            defer dir.close(io);
            try publication.cut(self.hook, .parents);
            // Re-read immediately before staging under the writer mutex. A
            // checkpoint built from a stale generation/head must never win.
            if (prior.generation != 0) {
                var buffer: [2048]u8 = undefined;
                var fixed = std.heap.FixedBufferAllocator.init(&buffer);
                const current = try publication.load(fixed.allocator(), io, dir, .{ .store_id = self.identity.store_id, .node = node });
                defer current.deinit(fixed.allocator());
                if (!f.checkpointMatches(prior, current) or !std.meta.eql(prior.index, current.index)) return error.StaleCheckpoint;
            }
            var entries = false; // this file is new: its directory entry needs a sync too
            for (rows, items, 1..) |row, item, following| {
                var name: [14]u8 = undefined;
                const file = try dir.createFile(io, try segmentName(&name, row.segment), .{ .truncate = false, .permissions = .fromMode(0o600) });
                defer file.close(io);
                if (row.offset == 0) {
                    entries = true;
                    // An empty roll is a real durable cut too. Recovery must
                    // refuse it even when no frame bytes were written yet.
                    try faultio.sync(self.faults(), io, file, .file_sync);
                    try faultio.syncDir(self.faults(), io, dir, .directory_sync);
                    try publication.cut(self.hook, .parents);
                }
                try faultio.write(self.faults(), io, file, .frame_write, item.frame, row.offset);
                self.frame_writes += 1;
                try publication.cut(self.hook, .data_write);
                // One sync covers every frame of the group in this file.
                if (grouped and following < rows.len and rows[following].segment == row.segment) continue;
                try faultio.sync(self.faults(), io, file, .file_sync);
                try publication.cut(self.hook, .data_sync);
                if (entries) {
                    entries = false;
                    try faultio.syncDir(self.faults(), io, dir, .directory_sync);
                    try faultio.syncDir(self.faults(), io, parent, .directory_sync);
                    try publication.cut(self.hook, .entries_sync);
                }
            }
            if (self.durable_mode == .best_effort and std.mem.eql(u8, node, self.identity.node)) {
                var memory: [512]u8 = undefined;
                var fixed = std.heap.FixedBufferAllocator.init(&memory);
                const next = try f.decodeCommitSlot(fixed.allocator(), commit_bytes);
                defer next.deinit(fixed.allocator());
                const offset = if (rows.len != 0) next.head.end else self.states.get(node).?.physical_end;
                var name: [14]u8 = undefined;
                const file = try dir.createFile(io, try segmentName(&name, next.head.segment), .{ .truncate = false, .permissions = .fromMode(0o600) });
                defer file.close(io);
                try faultio.write(self.faults(), io, file, .frame_write, commit_bytes, offset);
                self.commit_frame_writes += 1;
                try publication.cut(self.hook, .data_write);
                try faultio.sync(self.faults(), io, file, .file_sync);
                try publication.cut(self.hook, .data_sync);
                try faultio.syncDir(self.faults(), io, dir, .directory_sync);
            }
            // Publication helpers reserve nothing from the caller allocator.
            try publication.stageSlot(io, dir, commit_bytes, self.hook, self.faults());
            if (first) |staging| try staging.finish(self, node);
            try publication.cut(self.hook, .commit_directory_sync);
            self.commit_replacements += 1;
        }
    };
}

/// Shared by the commit tests and the standalone receipt-log tests.
/// Kept here so publisher-only tests cannot qualify receipt integration.
pub fn commitIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{ .segment_bytes = 200, .suffix_receipts = 1 });
    defer log.close();
    var rs: [3]Receipt = undefined;
    var prev = genesis;
    for (&rs, 0..) |*r, i| {
        r.* = .{ .seq = i + 1, .prev = prev, .hash = try v1.chainHash(a, "local", i + 1, prev, "t", timestamp, "{}"), .kind = "t", .at = timestamp, .body = "{}" };
        prev = r.hash;
    }
    try t.expectEqual(@as(u64, 3), try log.importSegment("local", &rs));
    try t.expectEqual(@as(u64, 1), log.commit_replacements);
    try t.expectEqual(@as(u64, 1), log.acknowledgements);
    const snap = try S.inspect(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" });
    defer snap.deinit(a);
    try t.expectEqual(@as(u32, 3), snap.commit.head.segment);
    try t.expectEqual(@as(u64, 3), snap.commit.index.boundary.seq);
    const got = try log.read(a, "local", 1, 10);
    defer freeReceipts(a, got);
    try t.expectEqualDeep(rs[0..], got);
    var reopened = try S.open(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{});
    defer reopened.close();
    try t.expectEqual(@as(u64, 3), try reopened.head("local"));
    const r = try reopened.append("local", "t", timestamp, "{}");
    defer freeReceipt(a, r);
    try t.expectEqual(@as(u64, 4), r.seq);
}
pub fn conditionalAppendTest(comptime f: type) !void {
    const t = std.testing;
    const S = Format2(f);
    const identity = f.Format{ .store_id = @splat(1), .node = "local" };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var last: Hash = undefined;
    {
        var log = try S.open(t.allocator, t.io, tmp.dir, identity, .{});
        defer log.close();
        const first = try log.appendAt("local", .{}, "t", timestamp, "{}");
        defer freeReceipt(t.allocator, first);
        const cut = S.Cut{ .seq = first.seq, .hash = first.hash };
        try t.expectError(error.StaleCut, log.appendAt("local", .{}, "t", timestamp, "{}"));
        try t.expectError(error.StaleCut, log.appendAt("local", .{ .seq = 1 }, "t", timestamp, "{}"));
        const pending = try log.appendSoft("local", "t", timestamp, "{}");
        defer freeReceipt(t.allocator, pending);
        try t.expectError(error.StaleCut, log.appendAt("local", cut, "t", timestamp, "{}"));
        try t.expectEqual(@as(u64, 1), try log.durable("local"));
        try log.wait("local", pending.seq);
        try t.expectError(error.StaleCut, log.appendAt("local", cut, "t", timestamp, "{}"));
        const Race = struct {
            result: ?anyerror = null,
            hash: Hash = undefined,
            fn run(self: *@This(), writer: *S, base: S.Cut, body: []const u8) void {
                const row = writer.appendAt("local", base, "t", timestamp, body) catch |err| {
                    self.result = err;
                    return;
                };
                defer freeReceipt(t.allocator, row);
                self.hash = row.hash;
            }
        };
        var a = Race{};
        var b = Race{};
        const expected = S.Cut{ .seq = pending.seq, .hash = pending.hash };
        const worker = try std.Thread.spawn(.{}, Race.run, .{ &a, &log, expected, "{\"x\":1}" });
        b.run(&log, expected, "{\"x\":2}");
        worker.join();
        try t.expect((a.result == null) != (b.result == null));
        try t.expectEqual(error.StaleCut, (a.result orelse b.result.?));
        last = if (a.result == null) a.hash else b.hash;
    }
    var reader = try S.openReadOnly(t.allocator, t.io, tmp.dir, identity);
    defer reader.close();
    try t.expectEqual(@as(u64, 3), try reader.head("local"));
    const rows = try reader.read(t.allocator, "local", 3, 1);
    defer freeReceipts(t.allocator, rows);
    try t.expectEqualSlices(u8, &last, &rows[0].hash);
    try t.expectError(error.Immutable, reader.appendAt("local", .{ .seq = 3, .hash = last }, "t", timestamp, "{}"));
}

fn commitFixture(comptime f: type, dir: Io.Dir) !void {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const marker = try f.encodeFormat(a, .{ .store_id = .{1} ** 16, .node = "local" });
    defer a.free(marker);
    try commitWrite(io, dir, "FORMAT", marker);
    try dir.createDir(io, "log", .default_dir);
    try commitWrite(io, dir, "log/heads.bin", &f.legacyRefusalSentinel());
    try dir.createDir(io, "log/local", .default_dir);
    const bytes = try f.encodeCommitSlot(a, .{ .store_id = .{1} ** 16, .node = "local", .generation = 1, .head = .{}, .index = .{} });
    defer a.free(bytes);
    try commitWrite(io, dir, "log/local/COMMIT.A", bytes);
}
fn commitWrite(io: Io, dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn commitChain(comptime f: type, node: []const u8, out: []Receipt) !void {
    _ = f;
    var prev = genesis;
    for (out, 0..) |*r, i| {
        r.* = .{ .seq = i + 1, .prev = prev, .hash = try v1.chainHash(std.testing.allocator, node, i + 1, prev, "t", timestamp, "{}"), .kind = "t", .at = timestamp, .body = "{}" };
        prev = r.hash;
    }
}
/// An independent oracle checks observed disk heads and acknowledgement
/// ordering at every real publication cut, including repeated segment rolls.
fn CommitOracle(comptime f: type) type {
    return struct {
        const Self = @This();
        const S = Format2(f);
        store: Io.Dir,
        log: *S,
        old_head: u64,
        new_head: u64,
        fail_at: ?usize = null,
        visits: usize = 0,
        trace: [64]f.PublicationStep = undefined,
        final_sync: bool = false,
        early_ack_control: bool = false,
        rejected_early_ack: bool = false,
        seen: [11]bool = .{false} ** 11,
        fn observe(self: *Self, step: f.PublicationStep, head: u64) !void {
            if (head != self.old_head and head != self.new_head) return error.IntermediateHead;
            if (@intFromEnum(step) < @intFromEnum(f.PublicationStep.commit_write) and head != self.old_head) return error.EarlyPublication;
            if (@intFromEnum(step) >= @intFromEnum(f.PublicationStep.commit_directory_sync) and head != self.new_head) return error.LostAcknowledgedReceipt;
            if (step == .commit_directory_sync) self.final_sync = true;
            if ((step == .memory or step == .ack) and !self.final_sync) return error.EarlyAcknowledgement;
        }
        fn visit(ctx: *anyopaque, step: f.PublicationStep) !void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            const snap = try S.inspect(std.testing.allocator, std.testing.io, self.store, .{ .store_id = .{1} ** 16, .node = "local" });
            defer snap.deinit(std.testing.allocator);
            try self.observe(step, snap.commit.head.seq);
            if (self.early_ack_control and step == .commit_rename) {
                self.observe(.ack, snap.commit.head.seq) catch |err| {
                    self.rejected_early_ack = true;
                    return err;
                };
            }
            const cached = self.log.states.get("local").?.commit.head.seq;
            if (@intFromEnum(step) < @intFromEnum(f.PublicationStep.memory)) try std.testing.expectEqual(self.old_head, cached) else try std.testing.expectEqual(self.new_head, cached);
            self.trace[self.visits] = step;
            self.seen[@intFromEnum(step)] = true;
            const ordinal = self.visits;
            self.visits += 1;
            if (self.fail_at == ordinal) return error.InjectedFailure;
        }
    };
}
pub fn commitFaultIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const O = CommitOracle(f);
    var rs: [4]Receipt = undefined;
    try commitChain(f, "local", &rs);
    // One acknowledged predecessor is present at every fault. The operation
    // imports THREE receipts, rolls twice, and checkpoints its entire suffix.
    const expected_trace = [_]f.PublicationStep{ .reserve, .parents, .parents, .data_write, .data_sync, .entries_sync, .parents, .data_write, .data_sync, .entries_sync, .parents, .data_write, .data_sync, .entries_sync, .commit_write, .commit_sync, .commit_rename, .commit_directory_sync, .memory, .ack };
    for (0..expected_trace.len + 1) |fault| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var log = try S.open(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{ .segment_bytes = 200, .suffix_receipts = 1 });
        defer log.close();
        try t.expectEqual(@as(u64, 1), try log.importSegment("local", rs[0..1]));
        var oracle = O{ .store = tmp.dir, .log = &log, .old_head = 1, .new_head = 4, .fail_at = if (fault < expected_trace.len) fault else null };
        log.hook = .{ .context = &oracle, .visit = O.visit };
        const outcome = log.importSegment("local", rs[1..]);
        if (fault < expected_trace.len) {
            if (fault == 0) {
                try t.expectError(error.InjectedFailure, outcome);
                try t.expect(!log.base.poisoned);
            } else {
                try t.expectError(error.AppendOutcomeUnknown, outcome);
                try t.expect(log.base.poisoned);
                try t.expectError(error.AppendOutcomeUnknown, log.head("local"));
                try t.expectError(error.AppendOutcomeUnknown, log.read(a, "local", 1, 1));
                try t.expectError(error.AppendOutcomeUnknown, log.append("local", "t", timestamp, "{}"));
                try t.expectError(error.AppendOutcomeUnknown, log.importSegment("local", &.{}));
                try t.expectError(error.AppendOutcomeUnknown, log.getKey("key"));
                try t.expectError(error.AppendOutcomeUnknown, log.cas("key", null, genesis));
                try t.expectError(error.AppendOutcomeUnknown, log.casAll(&.{.{ .key = "key", .expected = null, .new = genesis }}));
            }
            try t.expectEqual(fault + 1, oracle.visits);
        } else {
            try t.expectEqual(@as(u64, 4), try outcome);
            try t.expectEqual(@as(u64, 2), log.commit_replacements);
            try t.expectEqual(@as(u64, 2), log.acknowledgements);
            try t.expectEqualSlices(f.PublicationStep, &expected_trace, oracle.trace[0..oracle.visits]);
            for (oracle.seen) |seen| try t.expect(seen);
        }
        const snap = try S.inspect(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" });
        defer snap.deinit(a);
        const visible: u64 = if (fault >= 14) 4 else 1;
        try t.expectEqual(visible, snap.commit.head.seq);
        // The predecessor is never lost, and every exposed receipt matches.
        for (snap.rows, 0..) |row, i| try t.expectEqualDeep(rs[i].hash, row.receipt_hash);
        const admitted = S.open(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{});
        if (snap.unacknowledged_tail) {
            try t.expectError(error.RecoveryRequired, admitted);
        } else {
            var reopened = try admitted;
            defer reopened.close();
            try t.expectEqual(visible, try reopened.head("local"));
        }
        std.debug.print("R-02b import cut {d}/20: {s}, visible={d}, tail={}, ack={d}\n", .{ fault, if (fault < expected_trace.len) @tagName(expected_trace[fault]) else "success", visible, snap.unacknowledged_tail, log.acknowledgements });
    }
    // Deliberately broken publishers are fed to the SAME disk/ack oracle.
    // One exposes an import prefix; the other acknowledges without final sync.
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{});
    defer log.close();
    var broken = O{ .store = tmp.dir, .log = &log, .old_head = 0, .new_head = 3 };
    _ = try log.importSegment("local", rs[0..1]);
    const prefix = try S.inspect(a, io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" });
    defer prefix.deinit(a);
    try t.expectError(error.IntermediateHead, broken.observe(.commit_rename, prefix.commit.head.seq));
    var early = O{ .store = tmp.dir, .log = &log, .old_head = 1, .new_head = 3, .early_ack_control = true };
    log.hook = .{ .context = &early, .visit = O.visit };
    try t.expectError(error.AppendOutcomeUnknown, log.importSegment("local", rs[1..3]));
    try t.expect(early.rejected_early_ack);
    std.debug.print("R-02b oracle: cuts=20/20, omissions=0, negative controls=2/2 rejected\n", .{});
}

// Hash names, kinds and file bytes of the entire small test store. XOR makes
// this independent of filesystem enumeration order; offsets are also hashed.
fn commitDiskDigest(dir: Io.Dir) ![32]u8 {
    const io = std.testing.io;
    const scan = try dir.openDir(io, ".", .{ .iterate = true });
    defer scan.close(io);
    var result: [32]u8 = .{0} ** 32;
    var it = scan.iterate();
    while (try it.next(io)) |entry| {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(entry.name);
        if (entry.kind == .directory) {
            const child = try scan.openDir(io, entry.name, .{});
            defer child.close(io);
            hasher.update("directory");
            hasher.update(&try commitDiskDigest(child));
        } else if (entry.kind == .sym_link) {
            var target: [4096]u8 = undefined;
            hasher.update("symlink");
            hasher.update(target[0..try scan.readLink(io, entry.name, &target)]);
        } else {
            const file = try scan.openFile(io, entry.name, .{});
            defer file.close(io);
            hasher.update("file");
            var offset: u64 = 0;
            var bytes: [4096]u8 = undefined;
            while (true) {
                const count = try file.readPositionalAll(io, &bytes, offset);
                hasher.update(bytes[0..count]);
                offset += count;
                if (count < bytes.len) break;
            }
        }
        const hash = hasher.finalResult();
        for (&result, hash) |*x, y| x.* ^= y;
    }
    return result;
}
pub fn commitAllocationIntegration(comptime f: type) !void {
    const Check = struct {
        var failures: usize = 0;
        fn operation(a: std.mem.Allocator, dir: Io.Dir, rs: []const Receipt) !void {
            const S = Format2(f);
            var log = try S.open(a, std.testing.io, dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{ .segment_bytes = 200, .suffix_receipts = 1 });
            defer log.close();
            try std.testing.expectEqual(@as(u64, 3), try log.importSegment("local", rs));
            try std.testing.expectEqual(@as(u64, 1), log.commit_replacements);
        }
        fn run(a: std.mem.Allocator) !void {
            const t = std.testing;
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            var rs: [3]Receipt = undefined;
            try commitChain(f, "local", &rs);
            const before = try commitDiskDigest(tmp.dir);
            operation(a, tmp.dir, &rs) catch |err| {
                try t.expectEqual(error.OutOfMemory, err);
                failures += 1;
                try t.expectEqualDeep(before, try commitDiskDigest(tmp.dir));
                return err;
            };
        }
    };
    Check.failures = 0;
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
    std.debug.print("R-02b allocation: {d} exhaustive pre-staging failures, zero writes\n", .{Check.failures});
}
pub fn commitInvalidIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const S = Format2(f);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(a, t.io, tmp.dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{});
    defer log.close();
    var rs: [3]Receipt = undefined;
    try commitChain(f, "local", &rs);
    const before = try commitDiskDigest(tmp.dir);
    try t.expectError(error.ChainBroken, log.importSegment("local", rs[1..]));
    var forged = rs[0];
    forged.body = "{\"forged\":true}";
    try t.expectError(error.ChainBroken, log.importSegment("local", &.{forged}));
    try t.expectError(error.ChainBroken, log.importSegment("local", &.{ rs[0], forged }));
    var invalid = rs[0];
    invalid.kind = "Invalid";
    try t.expectError(error.InvalidRecord, log.importSegment("local", &.{invalid}));
    try t.expectError(error.InvalidNode, log.importSegment("a/b", &rs));
    invalid = rs[0];
    invalid.seq = 0;
    try t.expectError(error.ChainBroken, log.importSegment("local", &.{invalid}));
    try t.expectEqual(@as(u64, 0), try log.importSegment("local", &.{}));
    try t.expectEqualDeep(before, try commitDiskDigest(tmp.dir));
    try t.expectEqual(@as(u64, 0), log.frame_writes);
    try t.expectEqual(@as(u64, 0), log.commit_replacements);
    try t.expect(!log.base.poisoned);
    // Sorting/duplicate collapse and already-imported validation still publish
    // exactly once, and an idempotent repeat makes no COMMIT replacement.
    try t.expectEqual(@as(u64, 3), try log.importSegment("local", &.{ rs[2], rs[0], rs[1], rs[1] }));
    const imported = try commitDiskDigest(tmp.dir);
    try t.expectEqual(@as(u64, 3), try log.importSegment("local", &rs));
    try t.expectEqualDeep(imported, try commitDiskDigest(tmp.dir));
    try t.expectEqual(@as(u64, 1), log.commit_replacements);
    std.debug.print("R-02b invalid: 6 refused imports + empty/idempotent operations, zero writes\n", .{});
}
pub fn commitCorruptionIntegration(comptime f: type) !void {
    const t = std.testing;
    const io = t.io;
    const a = t.allocator;
    const S = Format2(f);
    const ix = @import("grove_receipt_index.zig").Codec(f);
    const c = @import("grove_commit.zig").Codec(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    for (0..11) |case| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        {
            var log = try S.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200, .suffix_receipts = 1 });
            defer log.close();
            var rs: [3]Receipt = undefined;
            try commitChain(f, "local", &rs);
            _ = try log.importSegment("local", &rs);
        }
        const original = try S.inspect(a, io, tmp.dir, identity);
        defer original.deinit(a);
        var fs = try ix.Filesystem.init(io, tmp.dir, identity);
        var pathbuf: [112]u8 = undefined;
        const page = try fs.pagePath(original.commit.index.digest, &pathbuf);
        switch (case) {
            0 => {
                try tmp.dir.deleteFile(io, "log/local/COMMIT.A");
                try tmp.dir.deleteFile(io, "log/local/COMMIT.B");
            },
            1 => {
                try commitWrite(io, tmp.dir, "log/local/COMMIT.A", "");
                try commitWrite(io, tmp.dir, "log/local/COMMIT.B", "");
            },
            2 => {
                const bytes = try c.read(a, io, tmp.dir, "log/local/COMMIT.A");
                defer a.free(bytes);
                bytes[bytes.len - 1] ^= 1;
                try commitWrite(io, tmp.dir, "log/local/COMMIT.B", bytes);
                try commitWrite(io, tmp.dir, "log/local/COMMIT.A", bytes);
            },
            3 => try tmp.dir.deleteFile(io, page),
            4 => try commitWrite(io, tmp.dir, page, "corrupt-page"),
            5 => {
                const file = try tmp.dir.openFile(io, "log/local/seg-000003.log", .{ .mode = .read_write });
                defer file.close(io);
                var byte: [1]u8 = undefined;
                _ = try file.readPositionalAll(io, &byte, original.commit.head.end - 1);
                byte[0] ^= 1;
                try file.writePositionalAll(io, &byte, original.commit.head.end - 1);
            },
            6 => {
                const file = try tmp.dir.openFile(io, "log/local/seg-000003.log", .{ .mode = .read_write });
                defer file.close(io);
                try file.setLength(io, original.commit.head.end - 1);
            },
            7 => try tmp.dir.deleteFile(io, "log/local/seg-000002.log"),
            8 => try commitWrite(io, tmp.dir, "log/local/seg-000004.log", ""),
            9 => {
                const file = try tmp.dir.openFile(io, "log/local/seg-000003.log", .{ .mode = .read_write });
                defer file.close(io);
                try file.writePositionalAll(io, "unacknowledged", original.commit.head.end);
            },
            10 => {
                var bad = original.commit;
                bad.index.boundary.hash[2] ^= 1;
                // Change head too to keep envelope structurally consistent;
                // committed frame/chain checks must still catch the lie.
                bad.head.hash = bad.index.boundary.hash;
                const bytes = try f.encodeCommitSlot(a, bad);
                defer a.free(bytes);
                try commitWrite(io, tmp.dir, "log/local/COMMIT.B", bytes);
            },
            else => unreachable,
        }
        const damaged = try commitDiskDigest(tmp.dir);
        if (case == 8 or case == 9) {
            const tail = try S.inspect(a, io, tmp.dir, identity);
            defer tail.deinit(a);
            try t.expect(tail.unacknowledged_tail);
            try t.expectEqual(@as(u64, 3), tail.commit.head.seq);
            try t.expectError(error.RecoveryRequired, S.open(a, io, tmp.dir, identity, .{}));
        } else {
            try t.expectError(error.Corrupt, S.inspect(a, io, tmp.dir, identity));
            if (case == 7) {
                var reopened = try S.open(a, io, tmp.dir, identity, .{});
                defer reopened.close();
                try t.expectError(error.Corrupt, reopened.read(a, "local", 2, 1));
            } else try t.expectError(error.Corrupt, S.open(a, io, tmp.dir, identity, .{}));
        }
        try t.expectEqualDeep(damaged, try commitDiskDigest(tmp.dir));
    }
    std.debug.print("R-02b corruption: 9 committed metadata/frame refusals + 2 pending-tail refusals; truncations=0, fallback reads=0\n", .{});
}
pub fn commitAdmissionIntegration(comptime f: type) !void {
    const t = std.testing;
    const S = Format2(f);
    const a = t.allocator;
    const io = t.io;
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    for (0..9) |case| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        switch (case) {
            0 => try tmp.dir.deleteFile(io, "FORMAT"),
            1 => try commitWrite(io, tmp.dir, "FORMAT", ""),
            2 => {
                const bytes = try f.encodeFormat(a, .{ .store_id = .{2} ** 16, .node = "local" });
                defer a.free(bytes);
                try commitWrite(io, tmp.dir, "FORMAT", bytes);
            },
            3 => {
                const bytes = try f.encodeFormat(a, .{ .store_id = .{1} ** 16, .node = "peer" });
                defer a.free(bytes);
                try commitWrite(io, tmp.dir, "FORMAT", bytes);
            },
            4 => {
                try tmp.dir.deleteFile(io, "log/heads.bin");
                try commitWrite(io, tmp.dir, "log/heads", "");
            },
            5 => try commitWrite(io, tmp.dir, "log/heads.bin", ""),
            // A version that nobody knows, and (RU-07) the version of a pinned store without its checksum.
            6, 8 => {
                const bytes = try f.encodeFormat(a, identity);
                defer a.free(bytes);
                std.mem.writeInt(u16, bytes[8..10], if (case == 6) f.pinned_version + 1 else f.pinned_version, .little);
                try commitWrite(io, tmp.dir, "FORMAT", bytes);
            },
            7 => {
                try tmp.dir.deleteFile(io, "log/heads.bin");
                try tmp.dir.createDir(io, "log/heads.bin", .default_dir);
            },
            else => unreachable,
        }
        const before = try commitDiskDigest(tmp.dir);
        if (case == 2 or case == 3) {
            try t.expectError(error.IdentityMismatch, S.open(a, io, tmp.dir, identity, .{}));
        } else if (case == 6) {
            try t.expectError(error.UnsupportedVersion, S.open(a, io, tmp.dir, identity, .{}));
        } else try t.expectError(error.Corrupt, S.open(a, io, tmp.dir, identity, .{}));
        try t.expectEqualDeep(before, try commitDiskDigest(tmp.dir));
    }
    std.debug.print("R-02b admission: 9 FORMAT/identity/legacy/type refusals, zero mutations\n", .{});
}

pub fn commitThresholdIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    // The actual default operation-count limit, including exact equality.
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var log = try S.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        const rs = try a.alloc(Receipt, 4097);
        defer a.free(rs);
        try commitChain(f, "local", rs);
        _ = try log.importSegment("local", rs[0..4096]);
        try t.expectEqual(@as(u64, 0), log.states.get("local").?.commit.index.boundary.seq);
        _ = try log.importSegment("local", rs[4096..]);
        try t.expectEqual(@as(u64, 4097), log.states.get("local").?.commit.index.boundary.seq);
        try t.expectEqual(@as(u64, 2), log.commit_replacements);
        var reopened = try S.open(a, io, tmp.dir, identity, .{});
        defer reopened.close();
        try t.expectEqual(@as(u64, 4097), try reopened.head("local"));
    }
    // The actual default 16 MiB byte limit in one large import, with fewer
    // than 4096 receipts. The index must be advanced by that single COMMIT.
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var log = try S.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        const body = "{\"x\":\"" ++ "a" ** 16376 ++ "\"}";
        const frame_len = 88 + 1 + timestamp.len + body.len + codec.header_size;
        const count = f.suffix_bytes / frame_len + 1;
        const rs = try a.alloc(Receipt, count);
        defer a.free(rs);
        var prev = genesis;
        for (rs, 0..) |*r, i| {
            r.* = .{ .seq = i + 1, .prev = prev, .hash = try v1.chainHash(a, "local", i + 1, prev, "t", timestamp, body), .kind = "t", .at = timestamp, .body = body };
            prev = r.hash;
        }
        _ = try log.importSegment("local", rs);
        try t.expect(count < f.suffix_receipts);
        try t.expect(count * frame_len > f.suffix_bytes);
        try t.expectEqual(@as(u64, count), log.states.get("local").?.commit.index.boundary.seq);
        try t.expectEqual(@as(u64, 1), log.commit_replacements);
        const snap = try S.inspect(a, io, tmp.dir, identity);
        defer snap.deinit(a);
        try t.expectEqual(@as(u64, count), snap.commit.head.seq);
        std.debug.print("R-02b thresholds: 4096 -> 4097 receipts; {d} bytes/{d} receipts in one import; COMMIT replacements=1\n", .{ count * frame_len, count });
    }
}
pub fn commitStaleIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    _ = try log.head("local");
    // Simulate a checkpoint published after a candidate captured its base.
    const bytes = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 2, .head = .{}, .index = .{} });
    defer a.free(bytes);
    try commitWrite(io, tmp.dir, "log/local/COMMIT.B", bytes);
    const before = try commitDiskDigest(tmp.dir);
    try t.expectError(error.AppendOutcomeUnknown, log.append("local", "t", timestamp, "{}"));
    try t.expect(log.base.poisoned);
    try t.expectEqual(@as(u64, 0), log.frame_writes);
    try t.expectEqual(@as(u64, 0), log.commit_replacements);
    try t.expectEqualDeep(before, try commitDiskDigest(tmp.dir));
    std.debug.print("R-02b stale generation: refused, zero frame/COMMIT writes\n", .{});
}

pub fn commitAppendFaultIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const O = CommitOracle(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    const expected = [_]f.PublicationStep{ .reserve, .parents, .parents, .data_write, .data_sync, .entries_sync, .commit_write, .commit_sync, .commit_rename, .commit_directory_sync, .memory, .ack };
    for (0..expected.len + 1) |fault| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var log = try S.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200 });
        defer log.close();
        const first = try log.append("local", "t", timestamp, "{}");
        defer freeReceipt(a, first);
        var oracle = O{ .store = tmp.dir, .log = &log, .old_head = 1, .new_head = 2, .fail_at = if (fault < expected.len) fault else null };
        log.hook = .{ .context = &oracle, .visit = O.visit };
        const outcome = log.append("local", "t", timestamp, "{}");
        if (fault == expected.len) {
            const second = try outcome;
            defer freeReceipt(a, second);
            try t.expectEqual(@as(u64, 2), second.seq);
            try t.expectEqual(@as(u64, 2), log.commit_replacements);
            try t.expectEqual(@as(u64, 2), log.acknowledgements);
            try t.expectEqualSlices(f.PublicationStep, &expected, oracle.trace[0..oracle.visits]);
        } else {
            try t.expectError(if (fault == 0) error.InjectedFailure else error.AppendOutcomeUnknown, outcome);
            try t.expectEqual(fault + 1, oracle.visits);
            if (fault != 0) try t.expectError(error.AppendOutcomeUnknown, log.head("local"));
        }
        const snap = try S.inspect(a, io, tmp.dir, identity);
        defer snap.deinit(a);
        try t.expectEqual(@as(u64, if (fault >= 6) 2 else 1), snap.commit.head.seq);
        try t.expectEqualDeep(first.hash, snap.rows[0].receipt_hash);
        std.debug.print("R-02b append cut {d}/12: {s}, visible={d}, tail={}\n", .{ fault, if (fault < expected.len) @tagName(expected[fault]) else "success", snap.commit.head.seq, snap.unacknowledged_tail });
    }
    std.debug.print("R-02b append oracle: cuts=12/12, omissions=0\n", .{});
}
pub fn commitPeerIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(a, io, tmp.dir, identity, .{ .suffix_receipts = 0 });
    defer log.close();
    var rs: [3]Receipt = undefined;
    try commitChain(f, "peer", &rs);
    try t.expectEqual(@as(u64, 3), try log.importSegment("peer", &rs));
    try t.expectEqual(@as(u64, 1), log.commit_replacements);
    try t.expectEqual(@as(u64, 0), try log.head("local"));
    try t.expectEqual(@as(u64, 0), try log.head("missing"));
    var reopened = try S.open(a, io, tmp.dir, identity, .{});
    defer reopened.close();
    try t.expectEqual(@as(u64, 3), try reopened.head("peer"));
    const got = try reopened.read(a, "peer", 1, 10);
    defer freeReceipts(a, got);
    try t.expectEqualDeep(rs[0..], got);
    // Suffix location tables stay bound to their peer node; local hashes
    // cannot be replayed under a different envelope node.
    try t.expectError(error.ChainBroken, log.importSegment("other", &rs));
    const key_hash = rs[0].hash;
    try t.expectEqual(CasResult.swapped, try log.cas("views/a", null, key_hash));
    const file = try log.base.dir.openFile(io, "heads.bin", .{});
    defer file.close(io);
    const bytes = try a.alloc(u8, @intCast((try file.stat(io)).size));
    _ = try file.readPositionalAll(io, bytes, 0);
    var heads = decodeHeads(a, bytes) catch |err| {
        a.free(bytes);
        return err;
    };
    a.free(bytes);
    defer heads.deinit();
    try t.expectEqualDeep(key_hash, heads.keys.get("views/a").?);
}

/// Recovery-only capability. The explicit fence argument records a caller
/// obligation, not a native substitute for grove's externally held TxLog fence.
/// A fresh instance is required after any uncertain mutation outcome.
pub fn Recovery2(comptime f: type) type {
    const S = Format2(f);
    const pubio = @import("grove_commit.zig").Codec(f);
    return struct {
        const Self = @This();
        pub const Fence = enum { writer_and_txlog_held };
        pub const Status = enum { clean, recovery_required };
        pub const Step = union(enum) { repair: RepairStep, commit: f.PublicationStep };
        pub const RepairStep = enum { reserve, parent_create, parent_sync, intent_write, intent_sync, intent_rename, intent_directory_sync, truncate, truncate_sync, roll_remove, roll_directory_sync, repair_file_sync, repair_directory_sync, audit_commit };
        pub const Hook = struct { context: *anyopaque, visit: *const fn (*anyopaque, Step) anyerror!void };
        /// Chapter 05 §5.4: callback must durably record owner-only signed
        /// rebuild_confirm@1 with these observations before returning success.
        /// Law receipt signing/storage belongs to the caller; never inferred
        /// from possession of the writer/TxLog fence or from a checksum.
        pub const Confirmation = struct {
            context: *anyopaque,
            record: *const fn (*anyopaque, f.Format, [2]?[32]u8, f.Commit) anyerror!void,
        };
        const NodeView = struct { name: []const u8, snapshot: S.Snapshot };
        const Tail = struct { node: []const u8, segment: u32, size: u64 };
        a: std.mem.Allocator,
        io: Io,
        store: Io.Dir,
        expected: f.Format,
        config: S.Config = .{},
        fence: Fence,
        hook: ?Hook = null,
        fault: faultio.State = .{},
        poisoned: bool = false,
        mutations: u64 = 0,
        truncations: u64 = 0,
        removals: u64 = 0,
        audit_commits: u64 = 0,
        completion_hook: ?@import("grove_recovery.zig").ProofIndex(f).Hook = null,
        rebuild_confirmation: ?Confirmation = null,

        /// Finish repair, publish exact committed proofs, then settle. A
        /// failure poisons this driver; restart with a fresh fenced instance.
        pub fn settle(self: *Self) !void {
            const status = try self.run();
            if (status == .clean) return;
            var arena = std.heap.ArenaAllocator.init(self.a);
            defer arena.deinit();
            const a = arena.allocator();
            var log = try S.openForRecovery(a, self.io, self.store, self.expected, self.config, true);
            defer log.close();
            log.fault_parent = faultio.link(&self.fault);
            const bytes = try pubio.read(a, self.io, self.store, "recovery/plan.intent");
            const plan = try f.decodeRepairPlan(a, bytes);
            try log.verifyPlanHistory(plan);
            const snapshot = try S.inspect(a, self.io, self.store, self.expected);
            if (snapshot.unacknowledged_tail) return error.RecoveryRequired;
            for (plan.entries) |entry| {
                if (!f.sameBoundary(try boundaryAt(snapshot, entry.intent.audit_seq), entry.target)) return error.Corrupt;
            }
            var proofs = @import("grove_recovery.zig").ProofIndex(f){ .a = a, .io = self.io, .store = self.store, .identity = self.expected, .hook = self.completion_hook, .fault = faultio.link(&self.fault) };
            errdefer self.poisoned = true;
            try proofs.prepare();
            for (plan.entries) |entry| {
                const row = snapshot.rows[@intCast(entry.intent.audit_seq - 1)];
                try proofs.putPlan(row.seq, plan);
                try proofs.put(row, .{ .event_id = entry.intent.event.id, .predecessor = entry.intent.predecessor.hash, .receipt = entry.intent.receipt });
            }
            try proofs.requirePlan(plan);
            const settled_entries = try a.dupe(f.PlannedRepair, plan.entries);
            for (settled_entries) |*entry| entry.intent.settled = true;
            const settled = try f.encodeRepairPlan(a, .{ .entries = settled_entries });
            const dir = try self.store.openDir(self.io, "recovery", .{ .follow_symlinks = false });
            defer dir.close(self.io);
            dir.deleteFile(self.io, "plan.intent.next") catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
            const file = try dir.createFile(self.io, "plan.intent.next", .{ .exclusive = true, .permissions = .fromMode(0o600) });
            defer file.close(self.io);
            try faultio.write(faultio.link(&self.fault), self.io, file, .settled_write, settled, 0);
            try proofs.cut(.settled_write);
            try faultio.sync(faultio.link(&self.fault), self.io, file, .settled_sync);
            try proofs.cut(.settled_sync);
            try faultio.rename(faultio.link(&self.fault), self.io, dir, "plan.intent.next", "plan.intent", false);
            try proofs.cut(.settled_rename);
            try faultio.syncDir(faultio.link(&self.fault), self.io, dir, .settled_directory_sync);
            try proofs.cut(.settled_directory_sync);
        }
        /// Recovery-aware serving admission for the ABI owner. Never exposes
        /// the recovery-only handle; all proof/settlement barriers finish first.
        pub fn recoverAndOpen(self: *Self) !S {
            try self.settle();
            return S.open(self.a, self.io, self.store, self.expected, self.config);
        }

        fn cut(self: *Self, step: RepairStep) !void {
            if (self.hook) |h| try h.visit(h.context, .{ .repair = step });
        }
        fn commitCut(ctx: *anyopaque, step: f.PublicationStep) !void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            if (self.hook) |h| try h.visit(h.context, .{ .commit = step });
        }
        fn nodeDir(self: *Self, log: *S, node: []const u8) !Io.Dir {
            return log.base.dir.openDir(self.io, node, .{ .iterate = true, .follow_symlinks = false });
        }
        fn boundaryAt(snapshot: S.Snapshot, seq: u64) !f.Boundary {
            if (seq > snapshot.commit.head.seq) return error.Corrupt;
            return if (seq == 0) .{} else try snapshot.rows[@intCast(seq - 1)].boundary();
        }
        fn receiptAt(a: std.mem.Allocator, log: *S, node: []const u8, snapshot: S.Snapshot, seq: u64) !Receipt {
            if (seq == 0 or seq > snapshot.commit.head.seq) return error.Corrupt;
            const row = snapshot.rows[@intCast(seq - 1)];
            const dir = try log.base.dir.openDir(log.base.io, node, .{ .follow_symlinks = false });
            defer dir.close(log.base.io);
            const bytes = try log.base.frameAt(dir, row.segment, row.offset);
            defer a.free(bytes);
            return ownReceipt(a, (try decode((try codec.decode(bytes, log.base.options.max_payload)).frame.payload)).receipt);
        }
        fn frame(a: std.mem.Allocator, intent: f.RepairIntent) ![]u8 {
            const body = try std.fmt.allocPrint(a, "{{\"bytes_dropped\":{d},\"segment\":\"log/{s}/seg-{d:0>6}.log\",\"seq\":{d}}}", .{ intent.event.bytes_dropped, intent.event.node, intent.event.segment, intent.event.last_good.seq });
            defer a.free(body);
            const r = Receipt{ .seq = intent.audit_seq, .prev = intent.predecessor.hash, .hash = intent.audit_hash, .kind = "torn_tail", .at = &intent.at, .body = body };
            const text = try v1.receiptText(a, intent.local_node, r);
            defer a.free(text);
            if (!v1.verifyNext(intent.local_node, intent.predecessor.seq, intent.predecessor.hash, r) or !std.mem.eql(u8, text, intent.receipt)) return error.Corrupt;
            const payload = try encode(a, r);
            defer a.free(payload);
            return codec.encode(a, .{ .kind = .transaction, .sequence = r.seq, .payload = payload }, 3 << 20);
        }
        fn rebuildSlots(self: *Self) !void {
            const stamp = self.config.probe_stamp orelse return;
            if (try @import("substrate_probe.zig").readStamp(stamp) != .best_effort) return;
            const marker = try @import("replica_store.zig").Store(f).loadMarker(self.a, self.io, self.store, self.expected);
            defer marker.deinit(self.a);
            const log = try self.store.openDir(self.io, "log", .{ .follow_symlinks = false });
            defer log.close(self.io);
            const dir = log.openDir(self.io, self.expected.node, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return,
                else => return err,
            };
            defer dir.close(self.io);
            if (pubio.select(self.a, self.io, dir, self.expected)) |current| {
                if (current) |value| {
                    value.value.deinit(self.a);
                    return;
                }
            } else |err| if (err != error.Corrupt) return err;
            // Never turn equal valid generations or a legacy COMMIT into a
            // destroyed-pair recovery. Unknown versions likewise fail closed.
            if (dir.statFile(self.io, "COMMIT", .{ .follow_symlinks = false })) |_| return error.Corrupt else |err| if (err != error.FileNotFound) return err;
            var observed: [2]?[32]u8 = .{ null, null };
            for (pubio.slots, 0..) |name, i| {
                const bytes = pubio.read(self.a, self.io, dir, name) catch |err| switch (err) {
                    error.FileNotFound, error.Corrupt => continue,
                    else => return err,
                };
                defer self.a.free(bytes);
                var digest: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
                observed[i] = digest;
                const valid = f.decodeCommitSlot(self.a, bytes) catch |err| switch (err) {
                    error.UnsupportedVersion, error.OutOfMemory => return err,
                    else => continue,
                };
                valid.deinit(self.a);
                return error.Corrupt;
            }
            var candidate: ?f.Commit = pubio.rebuildFromFrames(self.a, self.io, dir, self.expected) catch |err| switch (err) {
                error.Corrupt => null,
                else => return err,
            };
            defer if (candidate) |value| value.deinit(self.a);
            var proofs = @import("grove_recovery.zig").ProofIndex(f){ .a = self.a, .io = self.io, .store = self.store, .identity = self.expected, .fault = faultio.link(&self.fault) };
            if (try proofs.preservedCommit()) |saved| {
                var retained = false;
                defer if (!retained) saved.deinit(self.a);
                if (candidate == null or saved.generation > candidate.?.generation) {
                    // The copy is authority only alongside its actual retained
                    // repair plan and exact original local predecessor.
                    const bytes = try pubio.read(self.a, self.io, self.store, "recovery/plan.intent");
                    defer self.a.free(bytes);
                    const plan = try f.decodeRepairPlan(self.a, bytes);
                    defer plan.deinit(self.a);
                    const first = plan.entries[0].intent;
                    try f.requireIdentity(first.store_id, first.local_node, self.expected);
                    if (!f.sameBoundary(saved.head, first.predecessor)) return error.Corrupt;
                    if (candidate) |old| old.deinit(self.a);
                    candidate = saved;
                    retained = true;
                } else if (saved.generation == candidate.?.generation and
                    (!f.checkpointMatches(saved, candidate.?) or !std.meta.eql(saved.index, candidate.?.index))) return error.Corrupt;
            }
            const chosen = candidate orelse return error.Corrupt;
            const checked = try S.inspectCandidate(self.a, self.io, self.store, self.expected, chosen);
            defer checked.deinit(self.a);
            const confirmation = self.rebuild_confirmation orelse return error.RebuildConfirmationRequired;
            try confirmation.record(confirmation.context, self.expected, observed, chosen);
            errdefer self.poisoned = true;
            // A process crash can leave complete cached bytes before the
            // original frame sync returned. Establish their durability now,
            // before making this candidate authoritative or admitting users.
            for (1..@as(usize, chosen.head.segment) + 1) |segment| {
                var name: [14]u8 = undefined;
                const file = try dir.openFile(self.io, try segmentName(&name, @intCast(segment)), .{ .follow_symlinks = false });
                defer file.close(self.io);
                try faultio.sync(faultio.link(&self.fault), self.io, file, .file_sync);
                try self.cut(.repair_file_sync);
            }
            try faultio.syncDir(faultio.link(&self.fault), self.io, dir, .directory_sync);
            try self.cut(.repair_directory_sync);
            try pubio.restoreSlotFault(self.a, self.io, dir, chosen, faultio.link(&self.fault));
            self.mutations += 1;
        }
        /// Read/validate/reserve the complete pass before the first mutation.
        /// A plan checksum is never substituted for actual history anchors.
        pub fn run(self: *Self) !Status {
            try faultio.reserve(faultio.link(&self.fault));
            if (self.poisoned) return error.RecoveryOutcomeUnknown;
            _ = self.fence;
            try self.rebuildSlots();
            var arena = std.heap.ArenaAllocator.init(self.a);
            defer arena.deinit();
            const a = arena.allocator();
            var log = try S.openForRecovery(a, self.io, self.store, self.expected, self.config, true);
            defer log.close();
            log.fault_parent = faultio.link(&self.fault);
            var nodes: std.ArrayList(NodeView) = .empty;
            var iter = log.base.dir.iterate();
            while (try iter.next(self.io)) |entry| {
                if (std.mem.eql(u8, entry.name, "heads.bin")) continue;
                // A CAS process cut can leave its unpublished staging file.
                if (entry.kind == .file and std.mem.eql(u8, entry.name, "heads.bin.tmp")) continue;
                // K2: the live key journal, and the staging file of a cut journal start.
                if (entry.kind == .file and (std.mem.eql(u8, entry.name, hj.journal_name) or std.mem.eql(u8, entry.name, hj.journal_tmp_name))) continue;
                if (entry.kind != .directory) return error.Corrupt;
                try f.validateNode(entry.name);
                const name = try a.dupe(u8, entry.name);
                try nodes.append(a, .{ .name = name, .snapshot = try S.inspect(a, self.io, self.store, .{ .store_id = self.expected.store_id, .node = name }) });
            }
            std.mem.sort(NodeView, nodes.items, {}, struct {
                fn less(_: void, x: NodeView, y: NodeView) bool {
                    return std.mem.order(u8, x.name, y.name) == .lt;
                }
            }.less);
            var local: ?S.Snapshot = null;
            for (nodes.items) |n| if (std.mem.eql(u8, n.name, self.expected.node)) {
                local = n.snapshot;
            };
            const local_snap = local orelse return error.Corrupt;
            var recovery_dir: ?Io.Dir = self.store.openDir(self.io, "recovery", .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => null,
                else => return error.Corrupt,
            };
            defer if (recovery_dir) |dir| dir.close(self.io);
            var existing: ?f.RepairPlan = null;
            if (recovery_dir) |dir| {
                var it = dir.iterate();
                while (try it.next(self.io)) |entry| {
                    if (entry.kind == .directory and std.mem.eql(u8, entry.name, "proof")) continue;
                    if (entry.kind != .file) return error.Corrupt;
                    if (std.mem.eql(u8, entry.name, "plan.intent")) {
                        existing = try f.decodeRepairPlan(a, try pubio.read(a, self.io, dir, entry.name));
                    } else if (entry.kind == .directory and std.mem.eql(u8, entry.name, "proof")) {
                        continue;
                    } else if (!std.mem.eql(u8, entry.name, "plan.intent.next")) {
                        // Do not overwrite retained singleton/other intents.
                        return error.RecoveryRequired;
                    }
                }
            }
            var tails: std.ArrayList(Tail) = .empty;
            for (nodes.items) |n| {
                const dir = try self.nodeDir(&log, n.name);
                defer dir.close(self.io);
                var it = dir.iterate();
                while (try it.next(self.io)) |entry| {
                    if (!std.mem.startsWith(u8, entry.name, "seg-")) continue;
                    if (entry.kind != .file or entry.name.len != 14 or !std.mem.endsWith(u8, entry.name, ".log")) return error.Corrupt;
                    const segment = std.fmt.parseInt(u32, entry.name[4..10], 10) catch return error.Corrupt;
                    var canonical: [14]u8 = undefined;
                    if (!std.mem.eql(u8, entry.name, try segmentName(&canonical, segment))) return error.Corrupt;
                    const size = (try dir.statFile(self.io, entry.name, .{ .follow_symlinks = false })).size;
                    // At genesis (head seq 0) any head segment is an unacknowledged tail, even an empty
                    // one left by a power cut between its create and first frame: inspect reports it
                    // (loadState) and the appender creates the segment exclusively (RS-01).
                    const genesis_head = n.snapshot.commit.head.seq == 0 and segment == n.snapshot.commit.head.segment;
                    if (segment > n.snapshot.commit.head.segment or genesis_head or (segment == n.snapshot.commit.head.segment and size > n.snapshot.physical_end)) try tails.append(a, .{ .node = n.name, .segment = segment, .size = size });
                }
            }
            std.mem.sort(Tail, tails.items, {}, struct {
                fn less(_: void, x: Tail, y: Tail) bool {
                    return switch (std.mem.order(u8, x.node, y.node)) {
                        .lt => true,
                        .gt => false,
                        .eq => x.segment < y.segment,
                    };
                }
            }.less);
            if (existing) |plan| if (plan.entries[0].intent.settled) {
                var proofs = @import("grove_recovery.zig").ProofIndex(f){ .a = a, .io = self.io, .store = self.store, .identity = self.expected, .fault = faultio.link(&self.fault) };
                try proofs.requirePlan(plan);
                try log.verifyPlanHistory(plan);
                if (tails.items.len == 0) return .recovery_required;
                // Preserve prior evidence before replacing the bounded active
                // intent. The archived plan is immutable and never deleted.
                var path: [64]u8 = undefined;
                const name = try std.fmt.bufPrint(&path, "proof/{x:0>16}.settled", .{plan.entries[plan.entries.len - 1].intent.audit_seq});
                const rd = recovery_dir.?;
                errdefer self.poisoned = true;
                try faultio.rename(faultio.link(&self.fault), self.io, rd, "plan.intent", name, false);
                const pd = try rd.openDir(self.io, "proof", .{ .follow_symlinks = false });
                defer pd.close(self.io);
                try faultio.syncDir(faultio.link(&self.fault), self.io, pd, .directory_sync);
                try faultio.syncDir(faultio.link(&self.fault), self.io, rd, .directory_sync);
                return self.run();
            };
            if (existing == null and tails.items.len == 0) return .clean;
            var predecessor = local_snap.commit.head;
            var at: [20]u8 = "1970-01-01T00:00:00Z".*;
            if (existing) |plan| predecessor = try boundaryAt(local_snap, plan.entries[0].intent.predecessor.seq);
            if (predecessor.seq != 0) at = (try receiptAt(a, &log, self.expected.node, local_snap, predecessor.seq)).at[0..20].*;
            var entries: std.ArrayList(f.PlannedRepair) = .empty;
            if (existing) |plan| {
                try entries.appendSlice(a, plan.entries);
            } else {
                if (tails.items.len > f.max_repair_events) return error.Corrupt;
                for (tails.items) |tail| {
                    var good: f.Boundary = undefined;
                    for (nodes.items) |n| if (std.mem.eql(u8, n.name, tail.node)) {
                        good = n.snapshot.commit.head;
                    };
                    const keep = if (tail.segment == good.segment) good.end else 0;
                    var event = f.RecoveryEvent{ .id = undefined, .node = tail.node, .segment = tail.segment, .last_good = good, .bytes_dropped = tail.size - keep };
                    event.id = try f.eventId(self.expected.store_id, event, tail.size);
                    const audit = try f.makeAudit(a, event, self.expected.node, predecessor, at);
                    const intent = f.RepairIntent{ .store_id = self.expected.store_id, .event = event, .previous_end = tail.size, .local_node = self.expected.node, .predecessor = predecessor, .at = at, .audit_seq = predecessor.seq + 1, .audit_hash = audit.hash, .receipt = audit.receipt };
                    const unrolled = try f.auditTarget(intent, false);
                    const target = if (predecessor.end != 0 and (log.durable_mode == .best_effort or unrolled.end > self.config.segment_bytes)) try f.auditTarget(intent, true) else unrolled;
                    try entries.append(a, .{ .intent = intent, .target = target });
                    predecessor = target;
                }
            }
            const plan = f.RepairPlan{ .entries = entries.items };
            const first = plan.entries[0].intent;
            if (first.settled) return error.RecoveryRequired;
            const original_local = try boundaryAt(local_snap, first.predecessor.seq);
            var anchors: std.ArrayList(f.RepairAnchor) = .empty;
            for (nodes.items) |n| try anchors.append(a, .{ .node = n.name, .boundary = if (std.mem.eql(u8, n.name, self.expected.node)) original_local else n.snapshot.commit.head });
            try f.requireRepairPlanAnchors(a, plan, self.expected, original_local, at, anchors.items);
            // Current local history must be EXACTLY a prefix of reserved targets.
            if (local_snap.commit.head.seq < original_local.seq or local_snap.commit.head.seq - original_local.seq > entries.items.len) return error.Corrupt;
            const completed: usize = @intCast(local_snap.commit.head.seq - original_local.seq);
            const frames = try a.alloc([]u8, entries.items.len);
            for (entries.items, 0..) |entry, i| {
                frames[i] = try frame(a, entry.intent);
                const unrolled = try f.auditTarget(entry.intent, false);
                const expected_target = if (entry.intent.predecessor.end != 0 and (log.durable_mode == .best_effort or unrolled.end > self.config.segment_bytes)) try f.auditTarget(entry.intent, true) else unrolled;
                if (!f.sameBoundary(entry.target, expected_target)) return error.Corrupt;
                if (i < completed) {
                    if (!f.sameBoundary(try boundaryAt(local_snap, entry.intent.audit_seq), entry.target)) return error.Corrupt;
                    const actual = try receiptAt(a, &log, self.expected.node, local_snap, entry.intent.audit_seq);
                    if (!std.mem.eql(u8, try v1.receiptText(a, self.expected.node, actual), entry.intent.receipt)) return error.Corrupt;
                }
            }
            // Validate each observed suffix BEFORE any write, even when it is
            // merely an original roll or a torn retry of a planned audit.
            var retry_tail: ?Tail = null;
            for (tails.items) |tail| {
                var authorized = false;
                if (completed == 0 or !std.mem.eql(u8, tail.node, self.expected.node)) {
                    for (entries.items) |entry| {
                        const e = entry.intent.event;
                        if (tail.segment == e.segment and std.mem.eql(u8, tail.node, e.node) and tail.size == entry.intent.previous_end) {
                            if (completed != 0) return error.Corrupt; // all originals precede the first audit
                            authorized = true;
                        }
                    }
                }
                if (!authorized and std.mem.eql(u8, tail.node, self.expected.node) and completed < entries.items.len) {
                    const entry = entries.items[completed];
                    const start = entry.target.end - frames[completed].len;
                    // An interrupted best-effort audit can contain the entire
                    // exact receipt followed by a short kind-11 trailer. It is
                    // still beyond the authoritative slot and was never acked.
                    const candidate = if (log.durable_mode == .best_effort) try f.encodeCommitSlot(a, .{
                        .store_id = self.expected.store_id,
                        .node = self.expected.node,
                        .generation = std.math.add(u64, local_snap.commit.generation, 1) catch return error.Corrupt,
                        .head = entry.target,
                        .index = local_snap.commit.index,
                    }) else &.{};
                    const max_end = std.math.add(u64, entry.target.end, candidate.len) catch return error.Corrupt;
                    if (tail.segment == entry.target.segment and tail.size >= start and tail.size <= max_end) {
                        const dir = try self.nodeDir(&log, tail.node);
                        defer dir.close(self.io);
                        var name: [14]u8 = undefined;
                        const file = try dir.openFile(self.io, try segmentName(&name, tail.segment), .{ .follow_symlinks = false });
                        defer file.close(self.io);
                        const receipt_len: usize = @intCast(@min(tail.size - start, frames[completed].len));
                        const bytes = try a.alloc(u8, receipt_len);
                        if (try file.readPositionalAll(self.io, bytes, start) != bytes.len or !std.mem.eql(u8, bytes, frames[completed][0..bytes.len])) return error.Corrupt;
                        if (tail.size > entry.target.end) {
                            const trailer = try a.alloc(u8, @intCast(tail.size - entry.target.end));
                            if (try file.readPositionalAll(self.io, trailer, entry.target.end) != trailer.len) return error.Corrupt;
                            // Identity, generation and the exact reserved head
                            // precede the candidate index. A partial index is
                            // never trusted: discard this unacknowledged attempt
                            // and rebuild it from the retained plan. A complete
                            // candidate must also authenticate its index/history.
                            const prefix = @min(trailer.len, 16 + 18 + self.expected.node.len + 8 + 54);
                            if (!std.mem.eql(u8, trailer[0..prefix], candidate[0..prefix])) return error.Corrupt;
                            if (trailer.len == candidate.len) {
                                const value = try f.decodeCommitSlot(a, trailer);
                                const checked = try S.inspectCandidate(a, self.io, self.store, self.expected, value);
                                _ = checked; // allocations belong to this pass's arena
                            }
                        }
                        retry_tail = tail;
                        authorized = true;
                    }
                }
                if (!authorized) return error.Corrupt;
            }
            // Original events may be untouched, already cut, removed, or reused
            // by exact committed/planned audit bytes; nothing else is accepted.
            for (entries.items) |entry| {
                const e = entry.intent.event;
                const dir = try self.nodeDir(&log, e.node);
                defer dir.close(self.io);
                var name: [14]u8 = undefined;
                const stat = dir.statFile(self.io, try segmentName(&name, e.segment), .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound => {
                        if (e.segment <= e.last_good.segment) {
                            if (e.last_good.seq != 0 or e.last_good.end != 0) return error.Corrupt;
                        }
                        continue;
                    },
                    else => return err,
                };
                const keep = if (e.segment == e.last_good.segment) e.last_good.end else 0;
                if (stat.kind != .file or stat.size < keep) return error.Corrupt;
                if (stat.size != keep and stat.size != entry.intent.previous_end) {
                    // Only the local audit stream can reuse an original path.
                    if (!std.mem.eql(u8, e.node, self.expected.node)) return error.Corrupt;
                    var reused = false;
                    for (entries.items, 0..) |reserved, i| if (reserved.target.segment == e.segment and (i < completed or
                        (i == completed and (stat.size <= reserved.target.end or
                            (retry_tail != null and retry_tail.?.segment == e.segment and retry_tail.?.size == stat.size)))))
                    {
                        reused = true;
                    };
                    if (!reused) return error.Corrupt;
                }
            }
            _ = std.math.add(u64, local_snap.commit.generation, entries.items.len - completed) catch return error.LogLimitExceeded;
            const bytes = try f.encodeRepairPlan(a, plan);
            try self.cut(.reserve);
            var mutating = false;
            errdefer if (mutating) {
                self.poisoned = true;
            };
            mutating = true;
            // Re-sync an existing intent after process failure too: observing a
            // renamed name is not evidence its directory sync had completed.
            if (recovery_dir == null) {
                try faultio.boundary(faultio.link(&self.fault), .parent_create);
                try self.store.createDir(self.io, "recovery", .fromMode(0o700));
                self.mutations += 1;
                try self.cut(.parent_create);
                try faultio.syncDir(faultio.link(&self.fault), self.io, self.store, .directory_sync);
                try self.cut(.parent_sync);
                recovery_dir = try self.store.openDir(self.io, "recovery", .{ .iterate = true, .follow_symlinks = false });
            }
            const dir = recovery_dir.?;
            if (existing == null) {
                dir.deleteFile(self.io, "plan.intent.next") catch |err| switch (err) {
                    error.FileNotFound => {},
                    else => return err,
                };
                const file = try dir.createFile(self.io, "plan.intent.next", .{ .exclusive = true, .permissions = .fromMode(0o600) });
                defer file.close(self.io);
                self.mutations += 1;
                try faultio.write(faultio.link(&self.fault), self.io, file, .intent_write, bytes, 0);
                try self.cut(.intent_write);
                try faultio.sync(faultio.link(&self.fault), self.io, file, .intent_sync);
                try self.cut(.intent_sync);
                try faultio.rename(faultio.link(&self.fault), self.io, dir, "plan.intent.next", "plan.intent", false);
                try self.cut(.intent_rename);
            } else {
                const file = try dir.openFile(self.io, "plan.intent", .{ .follow_symlinks = false });
                defer file.close(self.io);
                try faultio.sync(faultio.link(&self.fault), self.io, file, .intent_sync);
                try self.cut(.intent_sync);
            }
            try faultio.syncDir(faultio.link(&self.fault), self.io, self.store, .directory_sync);
            try self.cut(.parent_sync);
            try faultio.syncDir(faultio.link(&self.fault), self.io, dir, .intent_directory_sync);
            try self.cut(.intent_directory_sync);
            if (log.durable_mode == .best_effort and completed == 0) {
                var proof = @import("grove_recovery.zig").ProofIndex(f){ .a = a, .io = self.io, .store = self.store, .identity = self.expected, .hook = self.completion_hook, .fault = faultio.link(&self.fault) };
                try proof.prepare();
                try proof.preserveCommit(local_snap.commit);
            }
            // Every original cut and torn-audit cut is complete and synced
            // before stage() is permitted to write a new local receipt.
            for (tails.items) |tail| {
                var current: f.Boundary = undefined;
                for (nodes.items) |n| if (std.mem.eql(u8, n.name, tail.node)) {
                    current = n.snapshot.commit.head;
                };
                const nd = try self.nodeDir(&log, tail.node);
                defer nd.close(self.io);
                var name: [14]u8 = undefined;
                _ = try segmentName(&name, tail.segment);
                // A genesis head segment is removed, not truncated to 0: an empty segment at
                // seq 0 is itself an unacknowledged tail and would never settle (RS-01).
                if (tail.segment == current.segment and current.seq != 0) {
                    const file = try nd.openFile(self.io, &name, .{ .mode = .read_write, .follow_symlinks = false });
                    defer file.close(self.io);
                    try faultio.boundary(faultio.link(&self.fault), .truncate);
                    try file.setLength(self.io, current.end);
                    self.truncations += 1;
                    self.mutations += 1;
                    try self.cut(.truncate);
                    try faultio.sync(faultio.link(&self.fault), self.io, file, .truncate_sync);
                    try self.cut(.truncate_sync);
                } else {
                    try faultio.boundary(faultio.link(&self.fault), .roll_remove);
                    try nd.deleteFile(self.io, &name);
                    self.removals += 1;
                    self.mutations += 1;
                    try self.cut(.roll_remove);
                }
                try faultio.syncDir(faultio.link(&self.fault), self.io, nd, .roll_directory_sync);
                try self.cut(.roll_directory_sync);
            }
            // A retry after truncate/remove but before its sync sees no tail.
            // Sync all retained files and affected directories again before audit.
            for (nodes.items) |n| {
                const nd = try self.nodeDir(&log, n.name);
                defer nd.close(self.io);
                var it = nd.iterate();
                while (try it.next(self.io)) |entry| {
                    if (!std.mem.startsWith(u8, entry.name, "seg-")) continue;
                    const file = try nd.openFile(self.io, entry.name, .{ .follow_symlinks = false });
                    defer file.close(self.io);
                    try faultio.sync(faultio.link(&self.fault), self.io, file, .file_sync);
                    try self.cut(.repair_file_sync);
                }
                try faultio.syncDir(faultio.link(&self.fault), self.io, nd, .directory_sync);
                try self.cut(.repair_directory_sync);
            }
            log.hook = .{ .context = self, .visit = commitCut };
            for (entries.items[completed..], completed..) |_, i| {
                // Frame bytes were already reserved and verified above. stage
                // uses the ordinary R-02b/R-04b COMMIT and index publication.
                const payload = (try codec.decode(frames[i], 3 << 20)).frame.payload;
                const r = (try decode(payload)).receipt;
                _ = try log.stage(self.expected.node, &.{r}, false, false);
                self.audit_commits += 1;
                try self.cut(.audit_commit);
            }
            return .recovery_required; // retained, settled=false; no user admission
        }
    };
}

// All fixtures hold a real exclusive store lock. Their sole synchronous writer
// represents the already-held grove TxLog fence; no production ABI is used.
fn recoveryLock(dir: Io.Dir) !Io.File {
    const file = try dir.createFile(std.testing.io, "LOCK", .{ .truncate = false });
    errdefer file.close(std.testing.io);
    if (!try file.tryLock(std.testing.io, .exclusive)) return error.LockUnavailable;
    return file;
}
fn RecoveryFixture(comptime f: type) type {
    return struct {
        const S = Format2(f);
        const D = Recovery2(f);
        const a = std.testing.allocator;
        const io = std.testing.io;
        const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
        const config = S.Config{ .segment_bytes = 500, .suffix_receipts = 1 };
        fn driver(dir: Io.Dir) D {
            return .{ .a = a, .io = io, .store = dir, .expected = identity, .config = config, .fence = .writer_and_txlog_held };
        }
        fn seed(dir: Io.Dir, empty: bool) !void {
            try commitFixture(f, dir);
            var log = try S.open(a, io, dir, identity, config);
            defer log.close();
            if (!empty) {
                const r = try log.append("local", "t", timestamp, "{}");
                defer freeReceipt(a, r);
            }
            var peer: [1]Receipt = undefined;
            try commitChain(f, "a", &peer);
            _ = try log.importSegment("a", &peer);
        }
        fn appendBytes(dir: Io.Dir, node: []const u8, segment: u32, bytes: []const u8) !void {
            var name: [100]u8 = undefined;
            const path = try std.fmt.bufPrint(&name, "log/{s}/seg-{d:0>6}.log", .{ node, segment });
            const file = try dir.createFile(io, path, .{ .truncate = false });
            defer file.close(io);
            const end = (try file.stat(io)).size;
            try file.writePositionalAll(io, bytes, end);
            try file.sync(io);
        }
        // Sorted events: peer tail, peer complete roll, peer empty roll,
        // local tail, local roll, local empty roll (audits themselves roll).
        fn damage(dir: Io.Dir) !void {
            try appendBytes(dir, "local", 1, "x");
            try appendBytes(dir, "a", 1, "x");
            try appendBytes(dir, "a", 2, "complete uncommitted bytes");
            try appendBytes(dir, "a", 3, "");
            try appendBytes(dir, "local", 2, "uncommitted");
            try appendBytes(dir, "local", 3, "");
            // Retained grove application evidence must survive every retry.
            try commitWrite(io, dir, "application.intent", "unknown-held: never rewrite");
        }
        fn loadPlan(dir: Io.Dir) !f.RepairPlan {
            const P = @import("grove_commit.zig").Codec(f);
            const bytes = try P.read(a, io, dir, "recovery/plan.intent");
            defer a.free(bytes);
            return f.decodeRepairPlan(a, bytes);
        }
        fn oracle(dir: Io.Dir, original: u64, drops: []const u64, paths: []const []const u8) !void {
            const t = std.testing;
            const plan = try loadPlan(dir);
            defer plan.deinit(a);
            try t.expectEqual(drops.len, plan.entries.len);
            const local = try S.inspect(a, io, dir, identity);
            defer local.deinit(a);
            try t.expectEqual(original + drops.len, local.commit.head.seq);
            try t.expect(!local.unacknowledged_tail);
            const peer = try S.inspect(a, io, dir, .{ .store_id = identity.store_id, .node = "a" });
            defer peer.deinit(a);
            try t.expectEqual(@as(u64, 1), peer.commit.head.seq);
            try t.expect(!peer.unacknowledged_tail);
            const peer_hash = try v1.chainHash(a, "a", 1, genesis, "t", timestamp, "{}");
            try t.expectEqualDeep(peer_hash, peer.rows[0].receipt_hash);
            if (original != 0) {
                const local_hash = try v1.chainHash(a, "local", 1, genesis, "t", timestamp, "{}");
                try t.expectEqualDeep(local_hash, local.rows[0].receipt_hash);
            }
            var probe = try S.openForRecovery(a, io, dir, identity, config, true);
            defer probe.close();
            for (plan.entries, drops, paths, 0..) |entry, drop, path, i| {
                try t.expect(!entry.intent.settled);
                try t.expectEqual(drop, entry.intent.event.bytes_dropped);
                try t.expectEqual(original + i + 1, entry.intent.audit_seq);
                const r = try D.receiptAt(a, &probe, "local", local, entry.intent.audit_seq);
                defer freeReceipt(a, r);
                const expected = try std.fmt.allocPrint(a, "{{\"bytes_dropped\":{d},\"segment\":\"{s}\",\"seq\":{d}}}", .{ drop, path, if (std.mem.startsWith(u8, path, "log/a/")) @as(u64, 1) else original });
                defer a.free(expected);
                try t.expectEqualStrings(expected, r.body);
                try t.expectEqualStrings(if (original == 0) "1970-01-01T00:00:00Z" else timestamp, r.at);
                try t.expectEqualStrings("torn_tail", r.kind);
                const text = try v1.receiptText(a, "local", r);
                defer a.free(text);
                try t.expectEqualStrings(entry.intent.receipt, text);
            }
            try t.expectError(error.RecoveryRequired, S.open(a, io, dir, identity, config));
            var retry = driver(dir);
            try t.expectEqual(D.Status.recovery_required, try retry.run());
            try t.expectEqual(@as(u64, 0), retry.audit_commits);
            try t.expectEqual(@as(u64, 0), retry.truncations);
            try t.expectEqual(@as(u64, 0), retry.removals);
        }
    };
}

pub fn recoveryByteIntegration(comptime f: type) !void {
    const t = std.testing;
    const F = RecoveryFixture(f);
    const D = Recovery2(f);
    const a = t.allocator;
    var rs: [2]Receipt = undefined;
    try commitChain(f, "local", &rs);
    const payload = try encode(a, rs[1]);
    defer a.free(payload);
    const bytes = try codec.encode(a, .{ .kind = .transaction, .sequence = 2, .payload = payload }, 3 << 20);
    defer a.free(bytes);
    for (0..bytes.len + 1) |cut| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(t.io);
        try F.seed(tmp.dir, false);
        try F.appendBytes(tmp.dir, "local", 1, bytes[0..cut]);
        var driver = F.driver(tmp.dir);
        if (cut == 0) {
            try t.expectEqual(D.Status.clean, try driver.run());
            try t.expectEqual(@as(u64, 0), driver.mutations);
        } else {
            try t.expectEqual(D.Status.recovery_required, try driver.run());
            try F.oracle(tmp.dir, 1, &.{cut}, &.{"log/local/seg-000001.log"});
            try t.expectEqual(@as(u64, 1), driver.audit_commits);
        }
    }
    std.debug.print("R-08a final-frame cuts={d}/{d}, omissions=0\n", .{ bytes.len + 1, bytes.len + 1 });
    // Real interrupted atomic import: five complete uncommitted frames span
    // the committed segment plus TWO later rolls. COMMIT remains at peer seq 1.
    {
        const S = Format2(f);
        const Stop = struct {
            writes: usize = 0,
            fn visit(ctx: *anyopaque, step: f.PublicationStep) !void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (step == .data_sync) self.writes += 1;
                if (step == .data_sync and self.writes == 5) return error.InterruptedImport;
            }
        };
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(t.io);
        try F.seed(tmp.dir, false);
        var imported: [6]Receipt = undefined;
        try commitChain(f, "a", &imported);
        var log = try S.open(a, t.io, tmp.dir, F.identity, F.config);
        defer log.close();
        var stop = Stop{};
        log.hook = .{ .context = &stop, .visit = Stop.visit };
        try t.expectError(error.AppendOutcomeUnknown, log.importSegment("a", imported[1..]));
        var driver = F.driver(tmp.dir);
        try t.expectEqual(D.Status.recovery_required, try driver.run());
        try F.oracle(tmp.dir, 1, &.{ 175, 350, 350 }, &.{ "log/a/seg-000001.log", "log/a/seg-000002.log", "log/a/seg-000003.log" });
        std.debug.print("R-08a real interrupted import: frames=5, later rolls=2, drops=175/350/350, audits=3, peer commits=0\n", .{});
    }
    for ([_]bool{ false, true }) |empty| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(t.io);
        try F.seed(tmp.dir, empty);
        try F.damage(tmp.dir);
        var driver = F.driver(tmp.dir);
        try t.expectEqual(D.Status.recovery_required, try driver.run());
        try F.oracle(tmp.dir, if (empty) 0 else 1, &.{ 1, 26, 0, 1, 11, 0 }, &.{ "log/a/seg-000001.log", "log/a/seg-000002.log", "log/a/seg-000003.log", "log/local/seg-000001.log", "log/local/seg-000002.log", "log/local/seg-000003.log" });
    }
}

fn RecoveryOracle(comptime f: type) type {
    const D = Recovery2(f);
    return struct {
        const Self = @This();
        store: Io.Dir,
        fail_at: ?usize = null,
        fail_data: bool = false,
        early_truncate: bool = false,
        synced: bool = false,
        visits: usize = 0,
        trace: [256]D.Step = undefined,
        fn observe(self: *Self, step: D.Step) !void {
            if (step == .repair) switch (step.repair) {
                .intent_directory_sync => self.synced = true,
                .truncate, .roll_remove => if (!self.synced) {
                    return error.TruncateBeforeIntent;
                },
                else => {},
            };
        }
        fn visit(ctx: *anyopaque, step: D.Step) !void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            try self.observe(step);
            if (self.early_truncate and step == .repair and step.repair == .intent_write) {
                const file = try self.store.openFile(std.testing.io, "log/local/seg-000001.log", .{ .mode = .read_write });
                defer file.close(std.testing.io);
                try file.setLength(std.testing.io, 175);
                try self.observe(.{ .repair = .truncate });
            }
            self.trace[self.visits] = step;
            const ordinal = self.visits;
            self.visits += 1;
            if (self.fail_at == ordinal or (self.fail_data and step == .commit and step.commit == .data_write)) return error.InjectedFailure;
        }
    };
}
pub fn recoveryFaultIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const F = RecoveryFixture(f);
    const D = Recovery2(f);
    const O = RecoveryOracle(f);
    var baseline = t.tmpDir(.{});
    defer baseline.cleanup();
    const baseline_lock = try recoveryLock(baseline.dir);
    defer baseline_lock.close(io);
    try F.seed(baseline.dir, false);
    try F.damage(baseline.dir);
    var success = F.driver(baseline.dir);
    var trace = O{ .store = baseline.dir };
    success.hook = .{ .context = &trace, .visit = O.visit };
    try t.expectEqual(D.Status.recovery_required, try success.run());
    const drops = &[_]u64{ 1, 26, 0, 1, 11, 0 };
    const paths = &[_][]const u8{ "log/a/seg-000001.log", "log/a/seg-000002.log", "log/a/seg-000003.log", "log/local/seg-000001.log", "log/local/seg-000002.log", "log/local/seg-000003.log" };
    try F.oracle(baseline.dir, 1, drops, paths);
    // Independent fixture schedule: 26 repair actions, followed by six
    // ordinary single-frame commits; audits 2, 4 and 6 create new rolls.
    var expected: std.ArrayList(D.Step) = .empty;
    defer expected.deinit(a);
    for ([_]D.RepairStep{ .reserve, .parent_create, .parent_sync, .intent_write, .intent_sync, .intent_rename, .parent_sync, .intent_directory_sync, .truncate, .truncate_sync, .roll_directory_sync, .roll_remove, .roll_directory_sync, .roll_remove, .roll_directory_sync, .truncate, .truncate_sync, .roll_directory_sync, .roll_remove, .roll_directory_sync, .roll_remove, .roll_directory_sync, .repair_file_sync, .repair_directory_sync, .repair_file_sync, .repair_directory_sync }) |step| try expected.append(a, .{ .repair = step });
    for ([_]bool{ false, true, false, true, false, true }) |roll| {
        try expected.append(a, .{ .commit = .reserve });
        try expected.append(a, .{ .commit = .parents });
        if (roll) try expected.append(a, .{ .commit = .parents });
        try expected.append(a, .{ .commit = .data_write });
        try expected.append(a, .{ .commit = .data_sync });
        if (roll) try expected.append(a, .{ .commit = .entries_sync });
        for ([_]f.PublicationStep{ .commit_write, .commit_sync, .commit_rename, .commit_directory_sync, .memory, .ack }) |step| try expected.append(a, .{ .commit = step });
        try expected.append(a, .{ .repair = .audit_commit });
    }
    try t.expectEqual(@as(usize, 98), expected.items.len);
    try t.expectEqual(expected.items.len, trace.visits);
    for (expected.items, trace.trace[0..trace.visits]) |wanted, actual| try t.expect(std.meta.eql(wanted, actual));
    var repair_seen = [_]bool{false} ** @typeInfo(D.RepairStep).@"enum".fields.len;
    var commit_seen = [_]bool{false} ** @typeInfo(f.PublicationStep).@"enum".fields.len;
    for (trace.trace[0..trace.visits], 0..) |step, i| {
        switch (step) {
            .repair => |s| {
                repair_seen[@intFromEnum(s)] = true;
                std.debug.print("R-08a trace {d}: repair.{s}\n", .{ i, @tagName(s) });
            },
            .commit => |s| {
                commit_seen[@intFromEnum(s)] = true;
                std.debug.print("R-08a trace {d}: commit.{s}\n", .{ i, @tagName(s) });
            },
        }
    }
    for (repair_seen) |seen| try t.expect(seen);
    for (commit_seen) |seen| try t.expect(seen);
    var second_failures: usize = 0;
    for (0..trace.visits) |fault| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(io);
        try F.seed(tmp.dir, false);
        try F.damage(tmp.dir);
        const app_before = try @import("grove_commit.zig").Codec(f).read(a, io, tmp.dir, "application.intent");
        defer a.free(app_before);
        var d = F.driver(tmp.dir);
        var oracle = O{ .store = tmp.dir, .fail_at = fault };
        d.hook = .{ .context = &oracle, .visit = O.visit };
        if (d.run()) |_| return error.MissedFault else |_| {}
        try t.expectEqual(fault + 1, oracle.visits);
        for (oracle.trace[0..oracle.visits], trace.trace[0..oracle.visits]) |actual, wanted| try t.expect(std.meta.eql(actual, wanted));
        if (fault == 0) {
            try t.expect(!d.poisoned);
            try t.expectEqual(@as(u64, 0), d.mutations);
        } else {
            try t.expect(d.poisoned);
            try t.expectError(error.RecoveryOutcomeUnknown, d.run());
        }
        // Re-crash at a real audit data-write boundary, reusing the SAME plan.
        var retry = F.driver(tmp.dir);
        var second = O{ .store = tmp.dir, .fail_data = true };
        retry.hook = .{ .context = &second, .visit = O.visit };
        if (retry.run()) |status| {
            try t.expectEqual(D.Status.recovery_required, status);
        } else |_| {
            second_failures += 1;
            try t.expect(retry.poisoned);
        }
        var final = F.driver(tmp.dir);
        try t.expectEqual(D.Status.recovery_required, try final.run());
        try F.oracle(tmp.dir, 1, drops, paths);
        const app_after = try @import("grove_commit.zig").Codec(f).read(a, io, tmp.dir, "application.intent");
        defer a.free(app_after);
        try t.expectEqualSlices(u8, app_before, app_after);
        std.debug.print("R-08a fault {d}/{d}: retry trace={d}, final audits={d}\n", .{ fault + 1, trace.visits, second.visits, final.audit_commits });
    }
    // Negative control 1 actually cuts a file before intent-directory sync.
    var early_tmp = t.tmpDir(.{});
    defer early_tmp.cleanup();
    const early_lock = try recoveryLock(early_tmp.dir);
    defer early_lock.close(io);
    try F.seed(early_tmp.dir, false);
    try F.damage(early_tmp.dir);
    var early = F.driver(early_tmp.dir);
    var early_oracle = O{ .store = early_tmp.dir, .early_truncate = true };
    early.hook = .{ .context = &early_oracle, .visit = O.visit };
    try t.expectError(error.TruncateBeforeIntent, early.run());
    // Negative control 2 bypasses recovery dedup to append a second audit after
    // restart. The SAME exact-count disk oracle must reject the extra receipt.
    var broken = try Format2(f).openForRecovery(a, io, baseline.dir, F.identity, F.config, true);
    defer broken.close();
    const duplicate = try broken.append("local", "torn_tail", timestamp, "{\"bytes_dropped\":1,\"segment\":\"log/a/seg-000001.log\",\"seq\":1}");
    defer freeReceipt(a, duplicate);
    try t.expectError(error.TestExpectedEqual, F.oracle(baseline.dir, 1, drops, paths));
    std.debug.print("R-08a recovery cuts={d}/{d}, repair kinds={d}/{d}, COMMIT kinds={d}/{d}, second failures={d}, omissions=0, negative controls=2/2 rejected\n", .{ trace.visits, trace.visits, repair_seen.len, repair_seen.len, commit_seen.len, commit_seen.len, second_failures });
}

pub fn recoveryInvalidIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const F = RecoveryFixture(f);
    const S = Format2(f);
    const D = Recovery2(f);
    const P = @import("grove_commit.zig").Codec(f);
    const Stop = struct {
        fn visit(_: *anyopaque, step: D.Step) !void {
            if (step == .repair and step.repair == .intent_directory_sync) return error.Prepared;
        }
    };
    const Case = enum { committed_first, committed_final, commit_missing, commit_bad, index_missing, index_bad, format_missing, heads_bad, forged_at, forged_local, forged_peer, forged_length, omitted_event, conflict, unexpected_tail, singleton, symlink_segment, symlink_recovery, changed_roll_limit };
    for (std.enums.values(Case)) |case| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(io);
        try F.seed(tmp.dir, false);
        // Force an actual published index; both first and final committed
        // frames and this index are checked before any repair can be authorized.
        {
            var log = try S.open(a, io, tmp.dir, F.identity, F.config);
            defer log.close();
            const r = try log.append("local", "t", timestamp, "{}");
            defer freeReceipt(a, r);
        }
        try F.damage(tmp.dir);
        switch (case) {
            .forged_at, .forged_local, .forged_peer, .forged_length, .omitted_event, .conflict, .unexpected_tail, .changed_roll_limit => {
                var prepare = F.driver(tmp.dir);
                prepare.hook = .{ .context = &prepare, .visit = Stop.visit };
                try t.expectError(error.Prepared, prepare.run());
            },
            else => {},
        }
        switch (case) {
            .committed_first, .committed_final => {
                const file = try tmp.dir.openFile(io, "log/local/seg-000001.log", .{ .mode = .read_write });
                defer file.close(io);
                try file.writePositionalAll(io, "!", if (case == .committed_first) 0 else 349);
            },
            .commit_missing => try tmp.dir.deleteFile(io, "log/a/COMMIT.A"),
            .commit_bad => {
                try commitWrite(io, tmp.dir, "log/local/COMMIT.A", "bad");
                try commitWrite(io, tmp.dir, "log/local/COMMIT.B", "bad");
            },
            .index_missing, .index_bad => {
                const snap = try S.inspect(a, io, tmp.dir, F.identity);
                defer snap.deinit(a);
                try t.expect(snap.commit.index.height != 0);
                var path_buf: [128]u8 = undefined;
                const path = try std.fmt.bufPrint(&path_buf, "log/local/index/{s}.page", .{std.fmt.bytesToHex(snap.commit.index.digest, .lower)});
                if (case == .index_missing) try tmp.dir.deleteFile(io, path) else try commitWrite(io, tmp.dir, path, "bad");
            },
            .format_missing => try tmp.dir.deleteFile(io, "FORMAT"),
            .heads_bad => try commitWrite(io, tmp.dir, "log/heads.bin", "bad"),
            .forged_at, .forged_local, .forged_peer, .forged_length, .omitted_event => {
                const plan = try F.loadPlan(tmp.dir);
                defer plan.deinit(a);
                var changed = try a.dupe(f.PlannedRepair, plan.entries);
                defer a.free(changed);
                // Re-sign a self-consistent forged plan, so the refusal must
                // come from independent history/length/completeness checks.
                var pred = plan.entries[0].intent.predecessor;
                var at = plan.entries[0].intent.at;
                if (case == .forged_at) at = "2026-01-01T00:00:00Z".*;
                if (case == .forged_local) {
                    pred = .{};
                    at = "1970-01-01T00:00:00Z".*;
                }
                const count = if (case == .omitted_event) changed.len - 1 else changed.len;
                var receipts: std.ArrayList([]const u8) = .empty;
                defer {
                    for (receipts.items) |r| a.free(r);
                    receipts.deinit(a);
                }
                for (changed[0..count]) |*entry| {
                    var v = &entry.intent;
                    v.predecessor = pred;
                    v.at = at;
                    v.audit_seq = pred.seq + 1;
                    if (case == .forged_local and std.mem.eql(u8, v.event.node, "local")) {
                        v.event.last_good = .{};
                        v.event.bytes_dropped = v.previous_end;
                    }
                    if (case == .forged_peer and std.mem.eql(u8, v.event.node, "a")) {
                        v.event.last_good = .{};
                        v.event.bytes_dropped = v.previous_end;
                    }
                    if (case == .forged_length) {
                        v.previous_end += 7;
                        v.event.bytes_dropped += 7;
                    }
                    v.event.id = try f.eventId(v.store_id, v.event, v.previous_end);
                    const audit = try f.makeAudit(a, v.event, "local", pred, at);
                    try receipts.append(a, audit.receipt);
                    v.receipt = audit.receipt;
                    v.audit_hash = audit.hash;
                    const unrolled = try f.auditTarget(v.*, false);
                    entry.target = if (pred.end != 0 and unrolled.end > F.config.segment_bytes) try f.auditTarget(v.*, true) else unrolled;
                    pred = entry.target;
                }
                const encoded = try f.encodeRepairPlan(a, .{ .entries = changed[0..count] });
                defer a.free(encoded);
                try commitWrite(io, tmp.dir, "recovery/plan.intent", encoded);
            },
            .conflict => {
                // Publish a valid but different receipt at the first reserved
                // audit sequence, leaving the peer/local tails untouched.
                const dir = try tmp.dir.openDir(io, "log/local", .{});
                defer dir.close(io);
                const old = try P.load(a, io, dir, F.identity);
                defer old.deinit(a);
                const r = Receipt{ .seq = old.head.seq + 1, .prev = old.head.hash, .hash = try v1.chainHash(a, "local", old.head.seq + 1, old.head.hash, "t", timestamp, "{}"), .kind = "t", .at = timestamp, .body = "{}" };
                const payload = try encode(a, r);
                defer a.free(payload);
                const framed = try codec.encode(a, .{ .kind = .transaction, .sequence = r.seq, .payload = payload }, 3 << 20);
                defer a.free(framed);
                const file = try dir.openFile(io, "seg-000001.log", .{ .mode = .read_write });
                defer file.close(io);
                try file.setLength(io, old.head.end);
                try file.writePositionalAll(io, framed, old.head.end);
                const bytes = try f.encodeCommitSlot(a, .{ .store_id = old.store_id, .node = old.node, .generation = old.generation + 1, .head = .{ .seq = r.seq, .hash = r.hash, .segment = 1, .end = old.head.end + framed.len }, .index = old.index });
                defer a.free(bytes);
                try P.publish(io, dir, bytes, null);
            },
            .unexpected_tail => try F.appendBytes(tmp.dir, "a", 4, "unreserved"),
            .singleton => {
                try tmp.dir.createDir(io, "recovery", .default_dir);
                try commitWrite(io, tmp.dir, "recovery/retained.intent", "do not overwrite");
            },
            .symlink_segment => {
                try tmp.dir.deleteFile(io, "log/a/seg-000002.log");
                try tmp.dir.symLink(io, "../../application.intent", "log/a/seg-000002.log", .{});
            },
            .symlink_recovery => try tmp.dir.symLink(io, "log", "recovery", .{ .is_directory = true }),
            .changed_roll_limit => {},
        }
        const before = try commitDiskDigest(tmp.dir);
        var driver = F.driver(tmp.dir);
        if (case == .changed_roll_limit) driver.config.segment_bytes = 200;
        if (driver.run()) |_| return error.AcceptedInvalidRecovery else |_| {}
        try t.expectEqual(@as(u64, 0), driver.mutations);
        try t.expectEqual(@as(u64, 0), driver.truncations);
        try t.expectEqual(@as(u64, 0), driver.removals);
        try t.expectEqual(@as(u64, 0), driver.audit_commits);
        try t.expectEqualSlices(u8, &before, &try commitDiskDigest(tmp.dir));
        std.debug.print("R-08a refusal {s}: mutations=0, manifest unchanged\n", .{@tagName(case)});
    }
}

pub fn recoveryAllocationIntegration(comptime f: type) !void {
    const t = std.testing;
    const F = RecoveryFixture(f);
    const D = Recovery2(f);
    const Stop = struct {
        fn visit(_: *anyopaque, step: D.Step) !void {
            if (step == .repair and step.repair == .reserve) return error.ReservationsComplete;
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const lock = try recoveryLock(tmp.dir);
    defer lock.close(t.io);
    try F.seed(tmp.dir, false);
    try F.damage(tmp.dir);
    const before = try commitDiskDigest(tmp.dir);
    var failures: usize = 0;
    for (0..512) |index| {
        var failing = t.FailingAllocator.init(t.allocator, .{ .fail_index = index });
        var driver = F.driver(tmp.dir);
        driver.a = failing.allocator();
        driver.hook = .{ .context = &driver, .visit = Stop.visit };
        const outcome = driver.run();
        try t.expectEqual(@as(u64, 0), driver.mutations);
        try t.expectEqualSlices(u8, &before, &try commitDiskDigest(tmp.dir));
        if (outcome) |_| return error.UnexpectedAdmission else |err| {
            if (err == error.ReservationsComplete) {
                try t.expect(!failing.has_induced_failure);
                try t.expectEqual(failing.allocated_bytes, failing.freed_bytes);
                std.debug.print("R-08a pre-intent allocation sweep={d} failures + 1 reserved success; mutations=0\n", .{failures});
                return;
            }
            try t.expectEqual(error.OutOfMemory, err);
            try t.expect(failing.has_induced_failure);
            try t.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            failures += 1;
        }
    }
    return error.AllocationSweepIncomplete;
}

pub fn recoveryTornAuditIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const F = RecoveryFixture(f);
    const D = Recovery2(f);
    const Cut = struct {
        store: Io.Dir,
        bytes: usize,
        fn visit(ctx: *anyopaque, step: D.Step) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (step != .commit or step.commit != .data_write) return;
            const plan = try F.loadPlan(self.store);
            defer plan.deinit(a);
            const entry = plan.entries[0];
            const frame = try D.frame(a, entry.intent);
            defer a.free(frame);
            const start = entry.target.end - frame.len;
            var path_buf: [100]u8 = undefined;
            const path = try std.fmt.bufPrint(&path_buf, "log/local/seg-{d:0>6}.log", .{entry.target.segment});
            const file = try self.store.openFile(io, path, .{ .mode = .read_write });
            defer file.close(io);
            try file.setLength(io, start + self.bytes);
            try file.sync(io);
            return error.TornAudit;
        }
    };
    // The exact binary audit frame length is independent of its hash value.
    const frame_len = 64 + 88 + "torn_tail".len + timestamp.len + "{\"bytes_dropped\":1,\"segment\":\"log/local/seg-000001.log\",\"seq\":1}".len;
    for (0..frame_len + 1) |cut| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(io);
        try F.seed(tmp.dir, false);
        try F.appendBytes(tmp.dir, "local", 1, "x");
        var driver = F.driver(tmp.dir);
        var hook = Cut{ .store = tmp.dir, .bytes = cut };
        driver.hook = .{ .context = &hook, .visit = Cut.visit };
        try t.expectError(error.AppendOutcomeUnknown, driver.run());
        try t.expect(driver.poisoned);
        const before = try F.loadPlan(tmp.dir);
        defer before.deinit(a);
        var retry = F.driver(tmp.dir);
        try t.expectEqual(D.Status.recovery_required, try retry.run());
        const after = try F.loadPlan(tmp.dir);
        defer after.deinit(a);
        try t.expectEqualStrings(before.entries[0].intent.receipt, after.entries[0].intent.receipt);
        try F.oracle(tmp.dir, 1, &.{1}, &.{"log/local/seg-000001.log"});
    }
    std.debug.print("R-08a torn-audit byte cuts={d}/{d}, omissions=0, audit-of-audit=0\n", .{ frame_len + 1, frame_len + 1 });
}

pub fn recoveryAdmissionIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const F = RecoveryFixture(f);
    const S = Format2(f);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const lock = try recoveryLock(tmp.dir);
    defer lock.close(io);
    try F.seed(tmp.dir, false);
    // Even a previously admitted native handle must close all user paths when
    // it observes a retained recovery plan; wrapper fencing remains required.
    var log = try S.open(a, io, tmp.dir, F.identity, F.config);
    defer log.close();
    try t.expectEqual(@as(u64, 1), try log.head("local"));
    try F.damage(tmp.dir);
    var driver = F.driver(tmp.dir);
    _ = try driver.run();
    try t.expectError(error.RecoveryRequired, log.head("local"));
    try t.expectError(error.RecoveryRequired, log.read(a, "local", 1, 1));
    try t.expectError(error.RecoveryRequired, log.append("local", "t", timestamp, "{}"));
    try t.expectError(error.RecoveryRequired, log.importSegment("local", &.{}));
    try t.expectError(error.RecoveryRequired, log.getKey("key"));
    try t.expectError(error.RecoveryRequired, log.cas("key", null, genesis));
    try t.expectError(error.RecoveryRequired, log.casAll(&.{.{ .key = "key", .expected = null, .new = genesis }}));
    std.debug.print("R-08a retained unsettled plan: 7/7 existing-handle user operations refused, new open refused\n", .{});
    try t.expectError(error.RecoveryRequired, S.open(a, io, tmp.dir, F.identity, F.config));
}

/// R-02c: byte-level slot faults use real overwrites and the same prefix oracle
/// as the R-01 publication cuts. Only the predecessor was acknowledged.
pub fn commitSlotIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const P = @import("grove_commit.zig").Codec(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    const Stop = struct {
        fn visit(_: *anyopaque, step: f.PublicationStep) !void {
            if (step == .commit_write) return error.InjectedFailure;
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    var rs: [4]Receipt = undefined;
    try commitChain(f, "local", &rs);
    _ = try log.importSegment("local", rs[0..1]);
    const dir = try tmp.dir.openDir(io, "log/local", .{});
    defer dir.close(io);
    const old_a = try P.read(a, io, dir, "COMMIT.A");
    defer a.free(old_a);
    const old_b = try P.read(a, io, dir, "COMMIT.B");
    defer a.free(old_b);
    log.hook = .{ .context = &log, .visit = Stop.visit };
    try t.expectError(error.AppendOutcomeUnknown, log.importSegment("local", rs[1..]));
    try t.expectEqual(@as(u64, 1), log.acknowledgements);
    const next = try P.read(a, io, dir, "COMMIT.A");
    defer a.free(next);
    var oracle = CommitOracle(f){ .store = tmp.dir, .log = &log, .old_head = 1, .new_head = 4 };
    for (0..next.len + 1) |prefix| {
        // Restore the previous inactive slot, then tear the new overwrite.
        try commitWrite(io, dir, "COMMIT.A", old_a);
        const file = try dir.openFile(io, "COMMIT.A", .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, next[0..prefix], 0);
        const snap = try S.inspect(a, io, tmp.dir, identity);
        defer snap.deinit(a);
        try oracle.observe(.commit_write, snap.commit.head.seq);
        try t.expectEqual(@as(u64, if (prefix == next.len) 4 else 1), snap.commit.head.seq);
        for (snap.rows, 0..) |row, i| try t.expectEqualDeep(rs[i].hash, row.receipt_hash);
        std.debug.print("R-02c torn inactive prefix={d}/{d} visible={d} tail={} ack=1\n", .{ prefix, next.len, snap.commit.head.seq, snap.unacknowledged_tail });
    }
    // Deliberately overwrite CURRENT B. Its torn bytes lose the acknowledged
    // receipt and select the empty older A. The SAME oracle must reject it.
    try commitWrite(io, dir, "COMMIT.A", old_a);
    {
        const file = try dir.openFile(io, "COMMIT.B", .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, next[0 .. next.len / 2], 0);
    }
    const lost = try S.inspect(a, io, tmp.dir, identity);
    defer lost.deinit(a);
    try t.expectError(error.IntermediateHead, oracle.observe(.commit_write, lost.commit.head.seq));
    try t.expectEqual(@as(u64, 0), lost.commit.head.seq);
    std.debug.print("R-02c CURRENT-slot negative control: prefix={d}, visible=0, acknowledged=1, oracle=IntermediateHead (rejected)\n", .{next.len / 2});
    // Reuse the staged complete batch for pair-selection cases.
    const cases = [_][]const u8{ "swapped", "both_corrupt", "equal_generations", "stale", "legacy", "uuid_discard", "uuid_none", "node_discard", "node_none", "one_absent", "both_absent", "kind2_refused" };
    for (cases, 0..) |name, case| {
        try commitWrite(io, dir, "COMMIT.A", next);
        try commitWrite(io, dir, "COMMIT.B", old_b);
        var corrupt = false;
        var expected: u64 = 4;
        switch (case) {
            0 => { // File names do not determine generation order.
                try commitWrite(io, dir, "COMMIT.A", old_b);
                try commitWrite(io, dir, "COMMIT.B", next);
            },
            1 => {
                try commitWrite(io, dir, "COMMIT.A", "bad");
                try commitWrite(io, dir, "COMMIT.B", "bad");
                corrupt = true;
            },
            2 => {
                try commitWrite(io, dir, "COMMIT.B", next);
                corrupt = true;
            },
            3 => try commitWrite(io, dir, "COMMIT.B", old_a),
            4 => {
                try commitWrite(io, dir, "COMMIT", "legacy bytes must never be read");
                corrupt = true;
            },
            5, 6, 7, 8 => {
                var changed = try f.decodeCommitSlot(a, next);
                defer changed.deinit(a);
                const original_node = changed.node;
                if (case == 5 or case == 6) changed.store_id = .{2} ** 16 else changed.node = "other";
                const bytes = try f.encodeCommitSlot(a, changed);
                changed.node = original_node;
                defer a.free(bytes);
                try commitWrite(io, dir, "COMMIT.A", bytes);
                if (case == 6 or case == 8) {
                    try commitWrite(io, dir, "COMMIT.B", bytes);
                    corrupt = true;
                } else expected = 1;
            },
            9 => try dir.deleteFile(io, "COMMIT.B"),
            10 => {
                try dir.deleteFile(io, "COMMIT.A");
                try dir.deleteFile(io, "COMMIT.B");
                corrupt = true;
            },
            11 => {
                const value = try f.decodeCommitSlot(a, next);
                defer value.deinit(a);
                const legacy = try f.encodeCommit(a, value);
                defer a.free(legacy);
                try commitWrite(io, dir, "COMMIT.A", legacy);
                try dir.deleteFile(io, "COMMIT.B");
                corrupt = true;
            },
            else => unreachable,
        }
        const before = try commitDiskDigest(tmp.dir);
        if (corrupt) {
            try t.expectError(error.Corrupt, S.inspect(a, io, tmp.dir, identity));
            try t.expectError(error.Corrupt, S.open(a, io, tmp.dir, identity, .{}));
        } else {
            const snap = try S.inspect(a, io, tmp.dir, identity);
            defer snap.deinit(a);
            try oracle.observe(.commit_write, snap.commit.head.seq);
            try t.expectEqual(expected, snap.commit.head.seq);
            for (snap.rows, 0..) |row, i| try t.expectEqualDeep(rs[i].hash, row.receipt_hash);
            // The next writer follows the selected file, even after swapping.
            const value = try P.load(a, io, dir, identity);
            defer value.deinit(a);
            try t.expectEqual(expected, value.head.seq);
        }
        try t.expectEqualDeep(before, try commitDiskDigest(tmp.dir));
        if (case == 4) try dir.deleteFile(io, "COMMIT");
        std.debug.print("R-02c pair {s}: {s} visible={d} mutations=0\n", .{ name, if (corrupt) "Corrupt" else "prefix", if (corrupt) 0 else expected });
    }
    std.debug.print("R-02c slots: torn prefixes={d}/{d}, pair cases={d}/{d}, omissions=0; CURRENT-slot control rejected; lost acknowledged receipts=0; intermediate heads=0\n", .{ next.len + 1, next.len + 1, cases.len, cases.len });
}

pub fn recoverySlotIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const F = RecoveryFixture(f);
    const S = Format2(f);
    const D = Recovery2(f);
    const P = @import("grove_commit.zig").Codec(f);
    const Stop = struct {
        fn visit(_: *anyopaque, step: f.PublicationStep) !void {
            if (step == .commit_write) return error.InjectedFailure;
        }
    };
    // Torn first creation of B, including an empty and almost-complete file.
    for ([_]usize{ 0, 108, 215 }) |prefix| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(io);
        try F.seed(tmp.dir, false);
        var log = try S.open(a, io, tmp.dir, F.identity, F.config);
        defer log.close();
        var rs: [6]Receipt = undefined;
        try commitChain(f, "a", &rs);
        log.hook = .{ .context = &log, .visit = Stop.visit };
        try t.expectError(error.AppendOutcomeUnknown, log.importSegment("a", rs[1..]));
        const bytes = try P.read(a, io, tmp.dir, "log/a/COMMIT.B");
        defer a.free(bytes);
        try t.expectEqual(@as(usize, 216), bytes.len);
        try commitWrite(io, tmp.dir, "log/a/COMMIT.B", bytes[0..prefix]);
        const peer = try S.inspect(a, io, tmp.dir, .{ .store_id = F.identity.store_id, .node = "a" });
        defer peer.deinit(a);
        try t.expectEqual(@as(u64, 1), peer.commit.head.seq);
        try t.expectEqualDeep(rs[0].hash, peer.commit.head.hash);
        try t.expect(peer.unacknowledged_tail);
        var driver = F.driver(tmp.dir);
        try t.expectEqual(D.Status.recovery_required, try driver.run());
        try F.oracle(tmp.dir, 1, &.{ 175, 350, 350 }, &.{ "log/a/seg-000001.log", "log/a/seg-000002.log", "log/a/seg-000003.log" });
        var retry = F.driver(tmp.dir);
        try t.expectEqual(D.Status.recovery_required, try retry.run());
        try t.expectEqual(@as(u64, 0), retry.audit_commits);
        std.debug.print("R-02c recovery torn B prefix={d}/216: peer=1, batch_frames_dropped=5, drops=175/350/350, audits=3, retry_audits=0\n", .{prefix});
    }
}

/// Stream a real synthetic fixture with bounded builder memory. Setup bypasses
/// per-receipt durability barriers; every frame/page is synced before the slot.
/// The serving measurement always runs after setup has closed its descriptors.
pub fn reopenFixture(comptime f: type, dir: Io.Dir, count: u64) !void {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const ix = @import("grove_receipt_index.zig").Codec(f);
    const c = @import("grove_commit.zig").Codec(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    try commitFixture(f, dir);
    var fs = try ix.Filesystem.init(io, dir, identity);
    var root = f.IndexRoot{};
    const file = try dir.createFile(io, "log/local/seg-000001.log", .{});
    defer file.close(io);
    var buffer: std.ArrayList(u8) = .empty;
    defer buffer.deinit(a);
    try buffer.ensureTotalCapacity(a, 1024 * 1024);
    const rows = try a.alloc(ix.Location, 4096);
    defer a.free(rows);
    var used: usize = 0;
    var offset: u64 = 0;
    var flushed: u64 = 0;
    var hash = genesis;
    var head = f.Boundary{};
    var seq: u64 = 1;
    while (seq <= count) : (seq += 1) {
        var scratch: [4096]u8 = undefined;
        var fixed = std.heap.FixedBufferAllocator.init(&scratch);
        const memory = fixed.allocator();
        const r = Receipt{ .seq = seq, .prev = hash, .hash = try v1.chainHash(memory, "local", seq, hash, "t", timestamp, "{}"), .kind = "t", .at = timestamp, .body = "{}" };
        const payload = try encode(memory, r);
        const bytes = try codec.encode(memory, .{ .kind = .transaction, .sequence = seq, .payload = payload }, 3 << 20);
        try buffer.appendSlice(a, bytes);
        const row = ix.Location{ .seq = seq, .segment = 1, .offset = offset, .frame_len = @intCast(bytes.len), .receipt_hash = r.hash };
        head = try row.boundary();
        offset = head.end;
        hash = r.hash;
        if (seq <= count - 7) {
            rows[used] = row;
            used += 1;
            if (used == rows.len or seq == count - 7) {
                root = try ix.extend(a, &fs, identity, root, rows[0..used]);
                used = 0;
            }
        }
        if (buffer.items.len >= 700 * 1024 or seq == count) {
            try file.writePositionalAll(io, buffer.items, flushed);
            flushed += buffer.items.len;
            buffer.clearRetainingCapacity();
        }
    }
    try file.sync(io);
    const node = try dir.openDir(io, "log/local", .{});
    defer node.close(io);
    try c.syncDir(io, node);
    const bytes = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 2, .head = head, .index = root });
    defer a.free(bytes);
    try c.publish(io, node, bytes, null);
}

pub fn reopenMeasure(comptime f: type, dir: Io.Dir, count: u64) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const started = Io.Clock.Timestamp.now(io, .awake);
    var log = try Format2(f).open(a, io, dir, .{ .store_id = .{1} ** 16, .node = "local" }, .{});
    defer log.close();
    try t.expectEqual(count, try log.head("local"));
    const got = try log.read(a, "local", 1, 1);
    defer freeReceipts(a, got);
    try t.expectEqual(@as(usize, 1), got.len);
    const elapsed = started.durationTo(Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    const snap = log.states.get("local").?;
    try t.expectEqual(@as(usize, 7), snap.rows.len);
    try t.expectEqual(@as(u64, 9), log.counters.frame_reads);
    try t.expectEqual(@as(u64, 9 * 175), log.counters.frame_bytes);
    try t.expect(log.counters.index_page_reads <= 3 * @as(u64, snap.commit.index.height));
    try t.expect(log.counters.peak_cache_bytes <= log.config.index_cache_bytes);
    std.debug.print("R-06b reopen count={d} suffix=7 height={d} frames={d} bytes={d} pages={d} cache={d} suffix_memory={d} elapsed_ns={d}\n", .{ count, snap.commit.index.height, log.counters.frame_reads, log.counters.frame_bytes, log.counters.index_page_reads, log.counters.peak_cache_bytes, snap.rows.len * @sizeOf(@TypeOf(snap.rows[0])), elapsed });
    // Historical and random accesses are separate from the open+first budget.
    for ([_]u64{ count, count / 2, 128, 129, count - 7 }) |seq| {
        const receipts = try log.read(a, "local", seq, 1);
        defer freeReceipts(a, receipts);
        try t.expectEqual(seq, receipts[0].seq);
    }
}

pub fn reopenCheckpointIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const c = @import("grove_commit.zig").Codec(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    // Equality does not advance; the very next receipt/byte does, before ack.
    for ([_]bool{ false, true }) |byte_limit| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var config = S.Config{ .segment_bytes = 200 };
        if (byte_limit) config.checkpoint_bytes = 2 * 175 else config.checkpoint_receipts = 2;
        var log = try S.open(a, io, tmp.dir, identity, config);
        defer log.close();
        var rs: [3]Receipt = undefined;
        try commitChain(f, "local", &rs);
        _ = try log.importSegment("local", rs[0..2]);
        try t.expectEqual(@as(u64, 0), log.states.get("local").?.commit.index.boundary.seq);
        _ = try log.importSegment("local", rs[2..]);
        try t.expectEqual(@as(u64, 3), log.states.get("local").?.commit.index.boundary.seq);
        try t.expectEqual(@as(usize, 0), log.states.get("local").?.rows.len);
        var reopened = try S.open(a, io, tmp.dir, identity, .{});
        defer reopened.close();
        const got = try reopened.read(a, "local", 1, 3);
        defer freeReceipts(a, got);
        try t.expectEqualDeep(&rs, got);
    }
    // A committed suffix crosses two rolls after an already published index.
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var rs: [5]Receipt = undefined;
        try commitChain(f, "local", &rs);
        {
            var log = try S.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200 });
            defer log.close();
            _ = try log.importSegment("local", rs[0..3]);
            try log.checkpoint();
            _ = try log.importSegment("local", rs[3..]);
        }
        var reopened = try S.open(a, io, tmp.dir, identity, .{});
        defer reopened.close();
        try t.expectEqual(@as(usize, 2), reopened.states.get("local").?.rows.len);
        try t.expectEqual(@as(u64, 3), reopened.counters.frame_reads);
        for ([_]u64{ 5, 1, 4, 3, 2 }) |seq| {
            const got = try reopened.read(a, "local", seq, 1);
            defer freeReceipts(a, got);
            try t.expectEqualDeep(rs[@intCast(seq - 1)], got[0]);
        }
    }
    // Checkpoint keeps the receipt boundary constant and publishes one new
    // index root; every cut reopens with the old or complete new root.
    for ([_]f.PublicationStep{ .reserve, .parents, .commit_write, .commit_sync, .commit_rename, .commit_directory_sync, .memory, .ack }) |step| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var log = try S.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200 });
        defer log.close();
        var rs: [6]Receipt = undefined;
        try commitChain(f, "local", &rs);
        _ = try log.importSegment("local", &rs);
        const Fault = struct {
            step: f.PublicationStep,
            fn visit(ctx: *anyopaque, current: f.PublicationStep) !void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (current == self.step) return error.InjectedFailure;
            }
        };
        var fault = Fault{ .step = step };
        log.hook = c.Hook{ .context = &fault, .visit = Fault.visit };
        if (step == .reserve) try t.expectError(error.InjectedFailure, log.checkpoint()) else try t.expectError(error.AppendOutcomeUnknown, log.checkpoint());
        var reopened = try S.open(a, io, tmp.dir, identity, .{});
        defer reopened.close();
        try t.expectEqual(@as(u64, 6), try reopened.head("local"));
        const boundary = reopened.states.get("local").?.commit.index.boundary.seq;
        try t.expect(boundary == 0 or boundary == 6);
        const got = try reopened.read(a, "local", 1, 6);
        defer freeReceipts(a, got);
        try t.expectEqualDeep(&rs, got);
        try reopened.checkpoint();
        try t.expectEqual(@as(usize, 0), reopened.states.get("local").?.rows.len);
        const publications = reopened.commit_replacements;
        try reopened.checkpoint();
        try t.expectEqual(publications, reopened.commit_replacements);
    }
    std.debug.print("R-06b checkpoint: 2 threshold equality/overflow cases; 8/8 cuts; no-op checkpoint writes=0\n", .{});
}

pub fn reopenDamageIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    {
        var log = try S.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200, .checkpoint_receipts = 0 });
        defer log.close();
        var rs: [6]Receipt = undefined;
        try commitChain(f, "local", &rs);
        _ = try log.importSegment("local", &rs);
    }
    const file = try tmp.dir.openFile(io, "log/local/seg-000002.log", .{ .mode = .read_write });
    defer file.close(io);
    var byte: [1]u8 = undefined;
    _ = try file.readPositionalAll(io, &byte, 100);
    byte[0] ^= 1;
    try file.writePositionalAll(io, &byte, 100);
    const before = try commitDiskDigest(tmp.dir);
    var log = try S.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    try t.expectEqual(@as(u64, 6), try log.head("local"));
    try t.expectEqual(@as(u64, 1), log.counters.frame_reads);
    try t.expectError(error.Corrupt, log.read(a, "local", 2, 1));
    try t.expectError(error.Corrupt, S.inspect(a, io, tmp.dir, identity));
    try t.expectEqualDeep(before, try commitDiskDigest(tmp.dir));
    // A torn suffix after a checkpoint refuses without hiding the old damage.
    try commitWrite(io, tmp.dir, "log/local/seg-000007.log", "torn");
    try t.expectError(error.RecoveryRequired, S.open(a, io, tmp.dir, identity, .{}));
    std.debug.print("R-06b historical mutation: skipped at open, Corrupt on access/fsck, zero writes; pending roll refuses\n", .{});
}

pub fn commitLimitFailureIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    // These are returned I/O failures at the actual data/slot barrier, not a
    // claim that the host filesystem physically ran out of space.
    for ([_]f.PublicationStep{ .data_write, .data_sync, .commit_write, .commit_sync }) |step| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try commitFixture(f, tmp.dir);
        var log = try S.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200 });
        defer log.close();
        const Fault = struct {
            step: f.PublicationStep,
            fn visit(ctx: *anyopaque, current: f.PublicationStep) !void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (current == self.step) {
                    if (current == .data_write or current == .commit_write) return error.NoSpaceLeft;
                    return error.InputOutput;
                }
            }
        };
        var fault = Fault{ .step = step };
        log.hook = .{ .context = &fault, .visit = Fault.visit };
        var rs: [3]Receipt = undefined;
        try commitChain(f, "local", &rs);
        try t.expectError(error.AppendOutcomeUnknown, log.importSegment("local", &rs));
        try t.expectEqual(@as(u64, 0), log.acknowledgements);
        try t.expectError(error.AppendOutcomeUnknown, log.head("local"));
        const snap = try S.inspect(a, io, tmp.dir, identity);
        defer snap.deinit(a);
        try t.expect(snap.commit.head.seq == 0 or snap.commit.head.seq == 3);
    }
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try commitFixture(f, tmp.dir);
    var log = try S.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    const before = try commitDiskDigest(tmp.dir);
    const state = log.states.getPtr("local").?;
    state.commit.head.seq = f.max_json_integer;
    try t.expectError(error.LogLimitExceeded, log.append("local", "t", timestamp, "{}"));
    state.commit.head.seq = 0;
    state.commit.generation = std.math.maxInt(u64);
    try t.expectError(error.LogLimitExceeded, log.append("local", "t", timestamp, "{}"));
    state.commit.generation = 1;
    state.commit.head.segment = 999999;
    state.commit.head.end = log.config.segment_bytes;
    try t.expectError(error.LogLimitExceeded, log.append("local", "t", timestamp, "{}"));
    state.commit.head = .{};
    try t.expectEqualDeep(before, try commitDiskDigest(tmp.dir));
    try t.expectEqual(@as(u64, 0), log.frame_writes);
    try t.expectEqual(@as(u64, 0), log.commit_replacements);
    std.debug.print("R-06b failures: 2 ENOSPC + 2 sync returned-error cuts, fail-stop; sequence/generation/roll limits write zero bytes\n", .{});
}

/// External parent prepares an acknowledged predecessor, kills this process at
/// each publication cut, then verifies through a fresh process. The parent owns
/// the acknowledgement ledger; an abrupt exit runs no Zig cleanup/defer code.
pub fn commitProcessIntegration(comptime f: type, path: []const u8, mode: []const u8, ordinal: usize) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    const dir = try Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    var rs: [4]Receipt = undefined;
    try commitChain(f, "local", &rs);
    if (std.mem.eql(u8, mode, "prepare")) {
        try commitFixture(f, dir);
        var log = try S.open(a, io, dir, identity, .{ .segment_bytes = 200, .checkpoint_receipts = 1 });
        defer log.close();
        _ = try log.importSegment("local", rs[0..1]);
        try t.expectEqual(@as(u64, 1), log.acknowledgements);
        return;
    }
    if (std.mem.eql(u8, mode, "import")) {
        var log = try S.open(a, io, dir, identity, .{ .segment_bytes = 200, .checkpoint_receipts = 1 });
        defer log.close();
        const Crash = struct {
            target: usize,
            visits: usize = 0,
            fn visit(ctx: *anyopaque, step: f.PublicationStep) !void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                const current = self.visits;
                self.visits += 1;
                if (current == self.target) {
                    std.debug.print("R-06b child abrupt cut={d} step={s}\n", .{ current, @tagName(step) });
                    std.process.exit(42);
                }
            }
        };
        var crash = Crash{ .target = ordinal };
        log.hook = .{ .context = &crash, .visit = Crash.visit };
        _ = try log.importSegment("local", rs[1..]);
        try t.expectEqual(@as(usize, 20), crash.visits);
        try t.expectEqual(@as(u64, 1), log.acknowledgements);
        return;
    }
    if (!std.mem.eql(u8, mode, "verify")) return error.InvalidRecord;
    const snap = try S.inspect(a, io, dir, identity);
    defer snap.deinit(a);
    try t.expect(snap.commit.head.seq == 1 or snap.commit.head.seq == 4);
    try t.expectEqualDeep(rs[0].hash, snap.rows[0].receipt_hash);
    for (snap.rows, 0..) |row, i| try t.expectEqualDeep(rs[i].hash, row.receipt_hash);
    std.debug.print("R-06b parent verification cut={d} visible={d} tail={} acknowledged_predecessor=1\n", .{ ordinal, snap.commit.head.seq, snap.unacknowledged_tail });
}

// Injected law-receipt recorder: tests cover the confirmation boundary, not
// owner keys/signatures (the production law layer is outside this file).
fn TestRebuildConfirmation(comptime f: type) type {
    return struct {
        fn record(ctx: *anyopaque, identity: f.Format, observed: [2]?[32]u8, candidate: f.Commit) !void {
            const called: *bool = @ptrCast(@alignCast(ctx));
            try f.requireIdentity(candidate.store_id, candidate.node, identity);
            try std.testing.expect(observed[0] != null and observed[1] != null);
            called.* = true;
        }
    };
}

/// Real writer coverage for stamped mode, physical metadata placement,
/// import isolation and destroyed-pair reconstruction.
pub fn bestEffortIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const D = Recovery2(f);
    const probe = @import("substrate_probe.zig");
    const stamp = try probe.encode(a, .{ .facts = .{ .fs = "vfat" } });
    defer a.free(stamp);
    try t.expectEqual(probe.Mode.best_effort, try probe.readStamp(stamp));
    try t.expectError(error.Corrupt, probe.readStamp(stamp[0..60]));
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    const config = S.Config{ .probe_stamp = stamp, .segment_bytes = 700, .suffix_receipts = 3 };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const lock = try recoveryLock(tmp.dir);
    defer lock.close(io);
    try commitFixture(f, tmp.dir);
    {
        var log = try S.open(a, io, tmp.dir, identity, config);
        defer log.close();
        for (0..3) |_| {
            const r = try log.append("local", "t", timestamp, "{}");
            freeReceipt(a, r);
        }
        try log.checkpoint();
        const frames = log.commit_frame_writes;
        try t.expectEqual(@as(u64, 4), frames); // three appends plus a real checkpoint
        var peer: [3]Receipt = undefined;
        try commitChain(f, "peer", &peer);
        _ = try log.importSegment("peer", &peer);
        try t.expectEqual(frames, log.commit_frame_writes);
        try t.expectEqual(@as(u64, 6), log.frame_writes);
        const rs = try log.read(a, "local", 1, 10);
        defer freeReceipts(a, rs);
        try t.expectEqual(@as(usize, 3), rs.len);
    }
    {
        var reopened = try S.open(a, io, tmp.dir, identity, config);
        defer reopened.close();
        try t.expectEqual(@as(u64, 3), try reopened.head("local"));
        const snapshot = try S.inspect(a, io, tmp.dir, identity);
        defer snapshot.deinit(a);
        try t.expect(!snapshot.unacknowledged_tail);
    }
    try commitWrite(io, tmp.dir, "log/local/COMMIT.A", "torn");
    try commitWrite(io, tmp.dir, "log/local/COMMIT.B", "destroyed");
    try t.expectError(error.Corrupt, S.open(a, io, tmp.dir, identity, config));
    var driver = D{ .a = a, .io = io, .store = tmp.dir, .expected = identity, .config = config, .fence = .writer_and_txlog_held };
    try t.expectError(error.RebuildConfirmationRequired, driver.recoverAndOpen());
    var confirmed = false;
    driver.rebuild_confirmation = .{ .context = &confirmed, .record = TestRebuildConfirmation(f).record };
    var recovered = try driver.recoverAndOpen();
    defer recovered.close();
    try t.expect(confirmed);
    try t.expectEqual(@as(u64, 3), try recovered.head("local"));
    try t.expectEqual(@as(u64, 3), try recovered.head("peer"));
    const r = try recovered.append("local", "t", timestamp, "{}");
    defer freeReceipt(a, r);
    try t.expectEqual(@as(u64, 4), r.seq);
    // Durable mode retains the original operation write and cut counts.
    var durable = t.tmpDir(.{});
    defer durable.cleanup();
    try commitFixture(f, durable.dir);
    var ordinary = try S.open(a, io, durable.dir, identity, .{});
    defer ordinary.close();
    const first = try ordinary.append("local", "t", timestamp, "{}");
    defer freeReceipt(a, first);
    try t.expectEqual(@as(u64, 1), ordinary.frame_writes);
    try t.expectEqual(@as(u64, 0), ordinary.commit_frame_writes);
    try t.expectEqual(@as(u64, 1), ordinary.commit_replacements);
    std.debug.print("R-08c stamped writer: local metadata survives rolls/checkpoint/reopen; peer frames=0; durable receipt writes=1 metadata writes=0; destroyed pair restored\n", .{});
}

pub fn bestEffortUnackedIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const S = Format2(f);
    const D = Recovery2(f);
    const probe = @import("substrate_probe.zig");
    const stamp = try probe.encode(a, .{ .facts = .{ .fs = "vfat" } });
    defer a.free(stamp);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    const config = S.Config{ .probe_stamp = stamp };
    const Stop = struct {
        syncs: usize = 0,
        fn visit(ctx: *anyopaque, step: f.PublicationStep) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (step == .data_sync) {
                self.syncs += 1;
                if (self.syncs == 2) return error.BeforeSlot;
            }
        }
    };
    for ([_]usize{ 0, 1, 16, 48, 200, 237, 238 }) |kept| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(io);
        try commitFixture(f, tmp.dir);
        var end: u64 = undefined;
        var length: usize = undefined;
        {
            var log = try S.open(a, io, tmp.dir, identity, config);
            defer log.close();
            const r = try log.append("local", "t", timestamp, "{}");
            defer freeReceipt(a, r);
            var stop = Stop{};
            log.hook = .{ .context = &stop, .visit = Stop.visit };
            try t.expectError(error.AppendOutcomeUnknown, log.append("local", "t", timestamp, "{}"));
            const file = try tmp.dir.openFile(io, "log/local/seg-000001.log", .{});
            defer file.close(io);
            end = (try file.stat(io)).size;
            const P = @import("grove_commit.zig").Codec(f);
            const bytes = try P.read(a, io, tmp.dir, "log/local/COMMIT.B");
            defer a.free(bytes);
            length = bytes.len;
        }
        const keep = @min(kept, length);
        const file = try tmp.dir.openFile(io, "log/local/seg-000001.log", .{ .mode = .read_write });
        defer file.close(io);
        try file.setLength(io, end - length + keep);
        try file.sync(io);
        try commitWrite(io, tmp.dir, "log/local/COMMIT.A", "x");
        try commitWrite(io, tmp.dir, "log/local/COMMIT.B", "x");
        var driver = D{ .a = a, .io = io, .store = tmp.dir, .expected = identity, .config = config, .fence = .writer_and_txlog_held };
        var confirmed = false;
        driver.rebuild_confirmation = .{ .context = &confirmed, .record = TestRebuildConfirmation(f).record };
        if (keep != length) {
            const StopRepair = struct {
                fn visit(_: *anyopaque, step: D.Step) !void {
                    if (step == .repair and step.repair == .truncate_sync) return error.SecondCrash;
                }
            };
            driver.hook = .{ .context = &confirmed, .visit = StopRepair.visit };
            try t.expectError(error.SecondCrash, driver.recoverAndOpen());
            try t.expect(driver.poisoned);
            try commitWrite(io, tmp.dir, "log/local/COMMIT.A", "x");
            try commitWrite(io, tmp.dir, "log/local/COMMIT.B", "x");
            driver = .{ .a = a, .io = io, .store = tmp.dir, .expected = identity, .config = config, .fence = .writer_and_txlog_held, .rebuild_confirmation = .{ .context = &confirmed, .record = TestRebuildConfirmation(f).record } };
        }
        var recovered = try driver.recoverAndOpen();
        defer recovered.close();
        try t.expect(confirmed);
        const rs = try recovered.read(a, "local", 1, 10);
        defer freeReceipts(a, rs);
        try t.expectEqual(@as(usize, 2), rs.len);
        try t.expectEqualStrings("t", rs[0].kind); // acknowledged N is retained
        try t.expectEqualStrings(if (keep == length) "t" else "torn_tail", rs[1].kind);
        if (keep != length) {
            const proofs = try recovered.recoveryProofs(a, 0, 10);
            defer proofs.deinit(a);
            try t.expectEqual(@as(usize, 1), proofs.rows.len);
        }
    }
    std.debug.print("R-08c frame candidates: 7 complete/torn cuts; acknowledged receipt retained; complete durable unacknowledged next generation allowed\n", .{});
}

pub fn recoverySettlementIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const F = RecoveryFixture(f);
    const S = Format2(f);
    const P = @import("grove_recovery.zig").ProofIndex(f);
    const Stop = struct {
        count: usize = 0,
        fail: ?usize = null,
        fn visit(ctx: *anyopaque, _: P.Step) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const ordinal = self.count;
            self.count += 1;
            if (self.fail == ordinal) return error.SettlementInterrupted;
        }
    };
    // All actual proof/value/root/settlement I/O cuts, including repeat retry.
    var cuts: usize = 0;
    var fault: usize = 0;
    while (fault == 0 or fault <= cuts) : (fault += 1) {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const lock = try recoveryLock(tmp.dir);
        defer lock.close(io);
        try F.seed(tmp.dir, false);
        try F.damage(tmp.dir);
        var driver = F.driver(tmp.dir);
        try t.expectEqual(@TypeOf(driver).Status.recovery_required, try driver.run());
        try t.expectError(error.RecoveryRequired, S.open(a, io, tmp.dir, F.identity, F.config));
        var stop = Stop{ .fail = if (fault == 0) null else fault - 1 };
        driver.completion_hook = .{ .context = &stop, .visit = Stop.visit };
        if (fault == 0) {
            try driver.settle();
            cuts = stop.count;
        } else {
            try t.expectError(error.SettlementInterrupted, driver.settle());
            try t.expect(driver.poisoned);
            try t.expectError(error.RecoveryOutcomeUnknown, driver.settle());
            // Before settled rename even a complete published proof is not
            // user admission. The remaining cuts already expose settled bytes.
            if (fault <= cuts - 2) try t.expectError(error.RecoveryRequired, S.open(a, io, tmp.dir, F.identity, F.config));
        }
        var retry = F.driver(tmp.dir);
        var admitted = try retry.recoverAndOpen();
        defer admitted.close();
        try t.expectEqual(@as(u64, 7), try admitted.head("local"));
        var after: u64 = 0;
        var total: usize = 0;
        while (true) {
            const page = try admitted.recoveryProofs(a, after, 2);
            defer page.deinit(a);
            for (page.rows) |row| {
                const seq = std.mem.readInt(u64, row.key[0..8], .big);
                try t.expect(seq > after);
                after = seq;
                total += 1;
            }
            if (!page.more) break;
        }
        try t.expectEqual(@as(usize, 6), total);
        const empty = try admitted.recoveryProofs(a, after, 2);
        defer empty.deinit(a);
        try t.expectEqual(@as(usize, 0), empty.rows.len);
        try t.expectEqual(@as(u64, 0), retry.audit_commits);
        if (fault == 0) {
            // A settled bit cannot turn a lost published proof root into an
            // empty enumeration or an adapter/not-found error.
            const C = @import("grove_commit.zig").Codec(f);
            const root = try C.read(a, io, tmp.dir, "recovery/proof/ROOT");
            defer a.free(root);
            try tmp.dir.deleteFile(io, "recovery/proof/ROOT");
            try t.expectError(error.Corrupt, S.open(a, io, tmp.dir, F.identity, F.config));
            try commitWrite(io, tmp.dir, "recovery/proof/ROOT", root);
        }
    }
    std.debug.print("R-08c proof/settlement fault cuts={d}/{d}; exact audits=6; paged exclusive seek; restart dedup; admission after settlement\n", .{ cuts, cuts });
}

pub fn recoveryProofIndexIntegration(comptime f: type) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const P = @import("grove_recovery.zig").ProofIndex(f);
    const ix = @import("grove_receipt_index.zig").Codec(f);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "recovery", .default_dir);
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    var index = P{ .a = a, .io = io, .store = tmp.dir, .identity = identity };
    try index.prepare();
    // Isolated sparse index fixtures exercise CoW splits; receipt authority is
    // tested separately through real recoveryProofs/settlement above.
    for (0..260) |i| {
        const predecessor = f.Boundary{ .seq = 2 * i + 1, .hash = .{ 0x12, 0x20 } ++ .{1} ** 32, .segment = 1, .end = 350 * (i + 1) };
        const event = f.RecoveryEvent{ .id = .{1} ** 32, .node = "peer", .segment = 1, .last_good = .{}, .bytes_dropped = 1 };
        const audit = try f.makeAudit(a, event, "local", predecessor, timestamp.*);
        defer audit.deinit(a);
        const row = ix.Location{ .seq = predecessor.seq + 1, .receipt_hash = audit.hash, .segment = 1, .offset = predecessor.end, .frame_len = 350 };
        try index.put(row, .{ .event_id = event.id, .predecessor = predecessor.hash, .receipt = audit.receipt });
    }
    const root = try index.root();
    try t.expectEqual(@as(u8, 2), root.height);
    var out: [3]ix.Location = undefined;
    index.page_reads = 0;
    try t.expectEqual(@as(usize, 3), try index.range(501, &out));
    try t.expectEqual(@as(u64, 502), out[0].seq);
    try t.expectEqual(@as(u64, 506), out[2].seq);
    try t.expect(index.page_reads <= 3);
    try t.expectEqual(@as(usize, 0), try index.range(520, &out));
    std.debug.print("R-08c proof index: 260 sparse rows, height=2; seek-after-501 yields 502/504/506 with <=3 page reads; no history enumeration\n", .{});
}

/// Owned-child process-failure seam; no production environment switch.
/// The supervisor must require SIGKILL at the final durable proof root and
/// verify admission in a fresh process before allowing settlement.
pub fn recoverySettlementProcessIntegration(comptime f: type, path: []const u8, mode: []const u8) !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const F = RecoveryFixture(f);
    const S = Format2(f);
    const P = @import("grove_recovery.zig").ProofIndex(f);
    const dir = try Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    const lock = try recoveryLock(dir);
    defer lock.close(io);
    if (std.mem.eql(u8, mode, "prepare")) {
        try F.seed(dir, false);
        try F.damage(dir);
        std.debug.print("R08C_STATE prepared acknowledged=1\n", .{});
    } else if (std.mem.eql(u8, mode, "audit")) {
        var driver = F.driver(dir);
        try t.expectEqual(@TypeOf(driver).Status.recovery_required, try driver.run());
        try t.expectEqual(@as(u64, 6), driver.audit_commits);
        try t.expectError(error.RecoveryRequired, S.open(a, io, dir, F.identity, F.config));
        std.debug.print("R08C_STATE audits=6 admitted=false\n", .{});
    } else if (std.mem.eql(u8, mode, "proof-cut")) {
        const Kill = struct {
            roots: usize = 0,
            fn visit(ctx: *anyopaque, step: P.Step) !void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (step != .root_directory_sync) return;
                self.roots += 1;
                if (self.roots != 6) return;
                std.debug.print("R08C_STATE durable_proofs=6 settled=false SIGKILL\n", .{});
                if (@import("builtin").os.tag != .linux) return error.UnsupportedPlatform;
                const linux = std.os.linux;
                if (linux.kill(linux.getpid(), linux.SIG.KILL) != 0) return error.KillFailed;
                unreachable;
            }
        };
        var kill = Kill{};
        var driver = F.driver(dir);
        driver.completion_hook = .{ .context = &kill, .visit = Kill.visit };
        try driver.settle();
        return error.MissedCrashCut;
    } else if (std.mem.eql(u8, mode, "verify-refused")) {
        try t.expectError(error.RecoveryRequired, S.open(a, io, dir, F.identity, F.config));
        const plan = try F.loadPlan(dir);
        defer plan.deinit(a);
        try t.expect(!plan.entries[0].intent.settled);
        var proofs = P{ .a = a, .io = io, .store = dir, .identity = F.identity };
        try proofs.requirePlan(plan);
        const snapshot = try S.inspect(a, io, dir, F.identity);
        defer snapshot.deinit(a);
        try t.expectEqual(@as(u64, 7), snapshot.commit.head.seq);
        std.debug.print("R08C_STATE durable_proofs=6 settled=false admitted=false head=7\n", .{});
    } else if (std.mem.eql(u8, mode, "settle")) {
        var driver = F.driver(dir);
        var admitted = try driver.recoverAndOpen();
        defer admitted.close();
        try t.expectEqual(@as(u64, 0), driver.audit_commits);
        try t.expectEqual(@as(u64, 7), try admitted.head("local"));
        const proofs = try admitted.recoveryProofs(a, 0, 10);
        defer proofs.deinit(a);
        try t.expectEqual(@as(usize, 6), proofs.rows.len);
        std.debug.print("R08C_STATE proofs=6 settled=true admitted=true head=7 new_audits=0\n", .{});
    } else return error.InvalidProcessMode;
}

const Rs02 = struct { max_call: u64, total_1000: u64, folds_1000: u64, journal_bytes: u64, image_bytes: u64 };
fn rs02Value(i: usize) Hash {
    var h: Hash = genesis;
    std.mem.writeInt(u64, h[2..10], @as(u64, i) + 1, .little);
    return h;
}
/// RS-02 check: fill `count` keys, then measure 1,000 single-key CAS calls by bytes.
fn rs02Measure(count: usize) !Rs02 {
    var checked: std.heap.DebugAllocator(.{ .stack_trace_frames = 0 }) = .init;
    defer if (checked.deinit() == .leak) @panic("CAS measurement leaked");
    const a = checked.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
    defer log.close();
    var names: [16][24]u8 = undefined;
    var i: usize = 0;
    while (i < count) {
        var ops: [16]ReceiptLog.CasOp = undefined;
        const n = @min(16, count - i);
        for (0..n) |j| ops[j] = .{ .key = try std.fmt.bufPrint(&names[j], "place/head/{d:0>8}", .{i + j}), .expected = null, .new = rs02Value(i + j) };
        try std.testing.expectEqualDeep(ReceiptLog.CasAllResult.swapped, try log.casAll(ops[0..n]));
        i += n;
    }
    // Bring the journal close to its fold bound so the measured window includes a fold.
    var warm: usize = 0;
    while (log.journal_end + 2_000 < hj.fold_bytes) : (warm += 1) {
        const key = try std.fmt.bufPrint(&names[0], "place/head/{d:0>8}", .{warm % count});
        _ = try log.cas(key, (try log.getKey(key)).?, rs02Value(warm + 2 * count));
    }
    var result: Rs02 = .{ .max_call = 0, .total_1000 = 0, .folds_1000 = 0, .journal_bytes = 0, .image_bytes = log.image_bytes };
    const folds = log.heads_folds;
    for (0..1000) |c| {
        const k = (c * 7919) % count;
        const key = try std.fmt.bufPrint(&names[0], "place/head/{d:0>8}", .{k});
        const expected = (try log.getKey(key)).?;
        const before = log.heads_bytes_written;
        const folds_before = log.heads_folds;
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas(key, expected, rs02Value(k + count + c)));
        const wrote = log.heads_bytes_written - before;
        result.total_1000 += wrote;
        // HJ-2 applies outside a fold.
        if (log.heads_folds == folds_before) {
            result.max_call = @max(result.max_call, wrote);
            try std.testing.expect(wrote <= 4096 + 2 * (key.len + 34));
        }
    }
    result.folds_1000 = log.heads_folds - folds;
    result.journal_bytes = log.journal_end;
    // Reopen sees exactly the in-memory state.
    var reopened = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
    defer reopened.close();
    try std.testing.expectEqual(log.keys.count(), reopened.keys.count());
    var it = log.keys.iterator();
    while (it.next()) |entry| try std.testing.expectEqual(entry.value_ptr.*, reopened.keys.get(entry.key_ptr.*).?);
    return result;
}

/// Test entry points for the deferred receipt-log qualification root.
pub const DeferredMetrics = if (@import("builtin").is_test) struct {
    pub const segmentStress = defaultSegmentStress;
    pub const casCost = rs02Measure;
} else struct {};

test "RS-02 heads.bin at the RHEADS03 maximum reopens after a fold (loadKeys cap)" {
    var checked: std.heap.DebugAllocator(.{ .stack_trace_frames = 0 }) = .init;
    defer if (checked.deinit() == .leak) @panic("heads fold test leaked");
    const a = checked.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        log.close();
    }
    // Records totalling exactly hj.max_records_bytes: 122461 * (2+512+34) + (2+200+34).
    const full: usize = hj.max_records_bytes / (2 + 512 + 34);
    const rest: usize = hj.max_records_bytes - full * (2 + 512 + 34) - 2 - 34;
    try std.testing.expectEqual(@as(usize, 200), rest);
    {
        // Release seed construction memory before loading a second copy of
        // the maximum-sized image through the production reopen and fold.
        var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var map = std.StringHashMap(Hash).init(arena);
        try map.ensureTotalCapacity(@intCast(full + 1));
        var i: usize = 0;
        while (i <= full) : (i += 1) {
            const key = try arena.alloc(u8, if (i < full) 512 else rest);
            @memset(key, 'k');
            _ = std.fmt.bufPrint(key, "{d:0>8}", .{i}) catch unreachable;
            var value: Hash = @splat(0);
            std.mem.writeInt(u64, value[0..8], i, .little);
            map.putAssumeCapacity(key, value);
        }
        const image = try hj.encodeImage(arena, &map, 1000);
        try std.testing.expectEqual(hj.max_base_bytes, image.len);
        try tmp.dir.writeFile(io, .{ .sub_path = "log/heads.bin", .data = image });
    }
    const probe_key = "00000007" ++ ("k" ** 504);
    var probe: Hash = @splat(0);
    std.mem.writeInt(u64, probe[0..8], 7, .little);
    const replaced: Hash = @splat(0xab);
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        defer log.close();
        try std.testing.expectEqual(@as(u32, @intCast(full + 1)), log.keys.count());
        // Same-size replacement keeps the image at the maximum; fold republishes it.
        const res = try log.casAll(&.{.{ .key = probe_key, .expected = probe, .new = replaced }});
        try std.testing.expect(res == .swapped);
        try log.foldHeads();
    }
    const stat = try tmp.dir.statFile(io, "log/heads.bin", .{});
    try std.testing.expectEqual(@as(u64, hj.max_base_bytes), stat.size);
    var reopened = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
    defer reopened.close();
    try std.testing.expectEqual(@as(u32, @intCast(full + 1)), reopened.keys.count());
    try std.testing.expectEqual(replaced, (try reopened.getKey(probe_key)).?);
}
test "RS-02 journal: RHEADS03 marker, torn tail truncation, stale journal after fold, checkpoint fold" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        defer log.close();
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("a", null, rs02Value(1)));
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("b", null, rs02Value(2)));
    }
    // The marker: an ABI 1.5 archive accepts only RHEADS02 bases.
    var magic: [8]u8 = undefined;
    {
        const f = try tmp.dir.openFile(io, "log/heads.bin", .{});
        defer f.close(io);
        _ = try f.readPositionalAll(io, &magic, 0);
    }
    try std.testing.expectEqualStrings("RHEADS03", &magic);
    // Unacknowledged torn tail: truncated on the next append, never surfaces.
    {
        const f = try tmp.dir.openFile(io, "log/heads.journal", .{ .mode = .read_write });
        defer f.close(io);
        const end = (try f.stat(io)).size;
        try f.writePositionalAll(io, "\x50\x00\x00\x00torn", end);
    }
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        defer log.close();
        try std.testing.expectEqual(@as(u64, 8), log.heads_journal_torn);
        try std.testing.expectEqual(rs02Value(2), (try log.getKey("b")).?);
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("b", rs02Value(2), rs02Value(3)));
        try log.foldHeads();
        try std.testing.expectEqual(@as(u64, hj.header_bytes), log.journal_end);
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("a", rs02Value(1), rs02Value(4)));
    }
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
        defer log.close();
        try std.testing.expectEqual(@as(u64, 0), log.heads_journal_torn);
        try std.testing.expectEqual(rs02Value(3), (try log.getKey("b")).?);
        try std.testing.expectEqual(rs02Value(4), (try log.getKey("a")).?);
        // Crash between fold base rename and new journal: the old journal is stale.
        const old = try hj.readOptional(a, io, log.dir, hj.journal_name, hj.max_journal_bytes);
        defer a.free(old.?);
        try log.foldHeads();
        const f = try log.dir.createFile(io, hj.journal_name, .{});
        defer f.close(io);
        try f.writePositionalAll(io, old.?, 0);
    }
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{});
    defer log.close();
    try std.testing.expect(!log.journal_live);
    try std.testing.expectEqual(rs02Value(4), (try log.getKey("a")).?);
    try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("a", rs02Value(4), rs02Value(5)));
    try std.testing.expect(log.journal_live);
}

/// Counts fault points without changing any outcome (heads_journal_sync_policy).
fn headsSyncProceed(_: *const anyopaque, _: faultio.Point, _: u64) faultio.Action {
    return .proceed;
}
/// metadata_sync and metadata_write calls made by `appends` journal appends (no fold).
fn headsJournalSyncCounts(sync: bool, appends: u8) ![2]u64 {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = sync });
    defer log.close();
    // The first swap folds (no base yet); fold publication is always synced and not counted.
    try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", null, rs02Value(0)));
    const folds = log.heads_folds;
    var anchor: u8 = 0;
    log.fault.context = &anchor;
    log.fault.callback = headsSyncProceed;
    var i: u8 = 0;
    while (i < appends) : (i += 1) {
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", rs02Value(i), rs02Value(i + 1)));
    }
    try std.testing.expectEqual(folds, log.heads_folds);
    return .{
        log.fault.ordinals[@intFromEnum(faultio.Point.metadata_sync)],
        log.fault.ordinals[@intFromEnum(faultio.Point.metadata_write)],
    };
}
test "heads_journal_sync_policy: with sync off a CAS journal append is not synced: heads are exactly as durable as the log (count)" {
    const appends = 8;
    const on = try headsJournalSyncCounts(true, appends);
    try std.testing.expectEqual(@as(u64, appends), on[1]);
    try std.testing.expectEqual(@as(u64, 1 * appends), on[0]);
    const off = try headsJournalSyncCounts(false, appends);
    try std.testing.expectEqual(@as(u64, appends), off[1]);
    try std.testing.expectEqual(@as(u64, 0), off[0]);
}
test "heads_journal_sync_policy: with sync off a CAS journal append is not synced: heads are exactly as durable as the log (crash cut)" {
    // Power loss after an unsynced append keeps any prefix of the appended record. Every
    // cut must reopen to the old head or, with the whole record, the new one: never torn.
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        defer log.close();
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", null, rs02Value(1)));
    }
    const before = (try hj.readOptional(a, io, tmp.dir, "log/" ++ hj.journal_name, hj.max_journal_bytes)).?;
    defer a.free(before);
    {
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        defer log.close();
        try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", rs02Value(1), rs02Value(2)));
        try std.testing.expectEqual(@as(u64, 0), log.heads_folds);
    }
    const after = (try hj.readOptional(a, io, tmp.dir, "log/" ++ hj.journal_name, hj.max_journal_bytes)).?;
    defer a.free(after);
    try std.testing.expect(after.len > before.len);
    try std.testing.expectEqualSlices(u8, before, after[0..before.len]);
    var cut = before.len;
    while (cut <= after.len) : (cut += 1) {
        try tmp.dir.writeFile(io, .{ .sub_path = "log/" ++ hj.journal_name, .data = after[0..cut] });
        var log = try ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
        defer log.close();
        const want = if (cut == after.len) rs02Value(2) else rs02Value(1);
        try std.testing.expectEqual(want, (try log.getKey("k")).?);
        try std.testing.expectEqual(@as(u64, if (cut == after.len) 0 else cut - before.len), log.heads_journal_torn);
    }
}

// Group commit: `appendSoft`, `wait`, the durable mark (formal/RuralDurableMark.tla).
// The format is a parameter here, as for the other integrations: tests/grove_next/commit.zig runs
// them. RURAL_SOFT_KILLS=<n> and RURAL_SOFT_ROWS=<n> raise the counts for a qualification run.
pub fn SoftTest(comptime f: type) type {
    return struct {
        const T = @This();
        const S = Format2(f);
        const t = std.testing;
        const linux = std.os.linux;
        const writers = 16;
        const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
        const f_slots = [_][]const u8{ "log/local/COMMIT.A", "log/local/COMMIT.B" };

        fn setting(name: []const u8, default: u64) !u64 {
            const text = std.testing.environ.getPosix(name) orelse return default;
            return std.fmt.parseInt(u64, text, 10);
        }
        fn pause(ns: u64) void {
            Io.sleep(t.io, .fromNanoseconds(ns), .awake) catch unreachable;
        }
        fn now() u64 {
            return @intCast(Io.Clock.awake.now(t.io).toNanoseconds());
        }
        fn recover(a: std.mem.Allocator, io: Io, dir: Io.Dir) !S {
            var driver = Recovery2(f){ .a = a, .io = io, .store = dir, .expected = identity, .fence = .writer_and_txlog_held };
            return driver.recoverAndOpen();
        }
        fn open(dir: Io.Dir, config: S.Config) !S {
            return S.open(t.allocator, t.io, dir, identity, config);
        }
        fn soft(log: *S, count: usize) !void {
            for (0..count) |_| freeReceipt(log.base.allocator, try log.appendSoft("local", "t", timestamp, "{}"));
        }

        /// Makes the disk slow, or lets one kind of sync fail, and counts syncs.
        const Disk = struct {
            delay: u64 = 0,
            fail: ?f.FaultPoint = null,
            file_syncs: u64 = 0,
            syncs: u64 = 0,
            frames: u64 = 0,
            early_slot: bool = false,
            unsynced: bool = false,
            fn hook(self: *Disk) f.FaultHook {
                return .{ .context = self, .visit = visit };
            }
            fn visit(raw: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
                const self: *Disk = @ptrCast(@alignCast(raw));
                switch (point) {
                    .frame_write => {
                        self.frames += 1;
                        self.unsynced = true;
                    },
                    .file_sync => {
                        self.file_syncs += 1;
                        self.syncs += 1;
                        self.unsynced = false;
                        if (self.delay != 0) pause(self.delay);
                    },
                    .directory_sync, .publication_sync, .metadata_sync => self.syncs += 1,
                    .metadata_write => if (self.unsynced) {
                        self.early_slot = true;
                    },
                    else => {},
                }
                return if (self.fail == point) .sync_failure else .proceed;
            }
        };

        const Ack = extern struct { key: u64, seq: u64, hash: [40]u8 };
        /// One writer of the child: every number that `wait` let through goes to the parent.
        const Writer = struct {
            log: *S,
            id: usize,
            pipe: i32,
            fn tell(self: Writer, key: bool, seq: u64, hash: Hash) void {
                var ack = Ack{ .key = @intFromBool(key), .seq = seq, .hash = @splat(0) };
                ack.hash[0..34].* = hash;
                // Shorter than PIPE_BUF: the kernel never splits or mixes it.
                if (linux.write(self.pipe, std.mem.asBytes(&ack), @sizeOf(Ack)) != @sizeOf(Ack)) linux.exit_group(94);
            }
            fn run(self: Writer) void {
                self.loop() catch |err| {
                    std.debug.print("soft writer {d}: {s}\n", .{ self.id, @errorName(err) });
                    linux.exit_group(91);
                };
            }
            fn loop(self: Writer) !void {
                const a = std.heap.smp_allocator;
                var body: [48]u8 = undefined;
                var round: usize = 0;
                while (true) : (round += 1) {
                    const text = try std.fmt.bufPrint(&body, "{{\"round\":{d},\"writer\":{d}}}", .{ round, self.id });
                    if (self.id == 0 and round % 4 == 3) {
                        const r = try self.log.append("local", "t", timestamp, text); // durable on return
                        self.tell(false, r.seq, r.hash);
                        freeReceipt(a, r);
                        continue;
                    }
                    const r = try self.log.appendSoft("local", "t", timestamp, text);
                    defer freeReceipt(a, r);
                    if (self.id == 1 and round % 2 == 0) {
                        // The swap names a row nobody waited for.
                        if (try self.log.cas("head", try self.log.getKey("head"), r.hash) != .swapped) linux.exit_group(95);
                        self.tell(true, r.seq, r.hash);
                        continue;
                    }
                    try self.log.wait("local", r.seq);
                    self.tell(false, r.seq, r.hash);
                }
            }
        };
        fn child(dir: Io.Dir, pipe: i32) !void {
            const a = std.heap.smp_allocator;
            var threaded: Io.Threaded = .init(a, .{});
            var log = try S.open(a, threaded.io(), dir, identity, .{ .soft_receipts = 12 });
            var disk = Disk{ .delay = 500 * std.time.ns_per_us };
            const hook = disk.hook();
            log.fault.attach(f, &hook);
            var threads: [writers]std.Thread = undefined;
            for (&threads, 0..) |*thread, id| thread.* = try std.Thread.spawn(.{}, Writer.run, .{Writer{ .log = &log, .id = id, .pipe = pipe }});
            for (threads) |thread| thread.join();
        }
        /// Fork a child with sixteen writers, let `count` rows be called durable (so a slow disk tests
        /// as much as a fast one), kill it `life` ns later and return all it was told.
        fn killed(dir: Io.Dir, count: usize, life: u64, acks: *std.ArrayList(Ack)) !void {
            var pipe: [2]i32 = undefined;
            try t.expectEqual(.SUCCESS, std.posix.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })));
            const pid = linux.fork();
            try t.expectEqual(.SUCCESS, std.posix.errno(pid));
            if (pid == 0) {
                _ = linux.close(pipe[0]);
                child(dir, pipe[1]) catch |err| std.debug.print("soft child: {s}\n", .{@errorName(err)});
                linux.exit_group(92);
            }
            _ = linux.close(pipe[1]);
            defer _ = linux.close(pipe[0]);
            var alive = true;
            while (alive and acks.items.len < count) alive = try hear(pipe[0], acks);
            // The pipe holds more than one life writes; the parent reads the rest after the kill.
            if (alive) pause(life);
            try t.expectEqual(.SUCCESS, std.posix.errno(linux.kill(@intCast(pid), linux.SIG.KILL)));
            var status: u32 = 0;
            while (true) {
                const waited = linux.waitpid(@intCast(pid), &status, 0);
                if (std.posix.errno(waited) == .INTR) continue;
                try t.expectEqual(pid, waited);
                break;
            }
            if (!linux.W.IFSIGNALED(status)) {
                std.debug.print("soft child ended by itself: {d}\n", .{linux.W.EXITSTATUS(status)});
                return error.TestUnexpectedResult;
            }
            while (try hear(pipe[0], acks)) {}
        }
        fn hear(pipe: i32, acks: *std.ArrayList(Ack)) !bool {
            var ack: Ack = undefined;
            const n = linux.read(pipe, std.mem.asBytes(&ack), @sizeOf(Ack));
            try t.expectEqual(.SUCCESS, std.posix.errno(n));
            if (n == 0) return false; // the child is gone
            try t.expectEqual(@as(usize, @sizeOf(Ack)), n);
            try acks.append(t.allocator, ack);
            return true;
        }

        const Waiter = struct {
            log: *S,
            rows: usize,
            gate: *std.atomic.Value(u32),
            delays: []u64,
            result: ?anyerror = null,
            hard: bool = false,
            fn run(self: *Waiter) void {
                self.loop() catch |err| {
                    self.result = err;
                };
            }
            fn loop(self: *Waiter) !void {
                const a = self.log.base.allocator;
                for (self.delays[0..self.rows]) |*delay| {
                    const begin = now();
                    const r = if (self.hard) try self.log.append("local", "t", timestamp, "{}") else try self.log.appendSoft("local", "t", timestamp, "{}");
                    defer freeReceipt(a, r);
                    // With a gate every writer has its row in before the first one waits.
                    if (self.gate.load(.acquire) != 0) {
                        _ = self.gate.fetchSub(1, .acq_rel);
                        while (self.gate.load(.acquire) != 0) std.atomic.spinLoopHint();
                    }
                    if (!self.hard) try self.log.wait("local", r.seq);
                    delay.* = now() - begin;
                }
            }
        };
        /// Sixteen writers at once; returns the delays in order, from small to large.
        fn together(log: *S, rows: usize, gated: bool, hard: bool, results: *[writers]?anyerror) ![]u64 {
            const a = t.allocator;
            const delays = try a.alloc(u64, writers * rows);
            errdefer a.free(delays);
            var gate = std.atomic.Value(u32).init(if (gated) writers else 0);
            var jobs: [writers]Waiter = undefined;
            var threads: [writers]std.Thread = undefined;
            for (&jobs, &threads, 0..) |*job, *thread, i| {
                job.* = .{ .log = log, .rows = rows, .gate = &gate, .delays = delays[i * rows ..][0..rows], .hard = hard };
                thread.* = try std.Thread.spawn(.{}, Waiter.run, .{job});
            }
            for (threads) |thread| thread.join();
            for (jobs, results) |job, *result| result.* = job.result;
            std.mem.sort(u64, delays, {}, std.sort.asc(u64));
            return delays;
        }
        fn readFile(dir: Io.Dir, name: []const u8) ![]u8 {
            return (try hj.readOptional(t.allocator, t.io, dir, name, 1 << 20)) orelse t.allocator.alloc(u8, 0);
        }

        /// Sixteen writers on a slow disk find every awaited row after a kill.
        pub fn killRuns() !void {
            if (@import("builtin").os.tag != .linux) return;
            const a = std.testing.allocator;
            const io = std.testing.io;
            const kills = try T.setting("RURAL_SOFT_KILLS", 8);
            var prng = std.Random.DefaultPrng.init(0x525503);
            var told: u64 = 0;
            var swaps: u64 = 0;
            var tails: u64 = 0;
            var kill: u64 = 0;
            while (kill < kills) {
                var tmp = std.testing.tmpDir(.{});
                defer tmp.cleanup();
                try commitFixture(f, tmp.dir);
                for (0..@min(8, kills - kill)) |_| {
                    kill += 1;
                    var acks: std.ArrayList(T.Ack) = .empty;
                    defer acks.deinit(a);
                    // One in eight while the store is young, the others up to several flights later.
                    try T.killed(tmp.dir, if (kill % 8 == 0) 0 else prng.random().intRangeAtMost(usize, 1, 64), prng.random().intRangeAtMost(u64, 0, 5_000) * std.time.ns_per_us, &acks);
                    var log = try T.recover(a, io, tmp.dir);
                    defer log.close();
                    const rows = try log.read(a, "local", 1, std.math.maxInt(u64));
                    defer freeReceipts(a, rows);
                    for (acks.items) |ack| {
                        if (ack.seq > rows.len or !std.mem.eql(u8, &rows[ack.seq - 1].hash, ack.hash[0..34])) {
                            std.debug.print("soft kill {d}: row {d} was called durable, the store has {d} rows\n", .{ kill, ack.seq, rows.len });
                            return error.AcknowledgedRowLost;
                        }
                        if (ack.key != 0) swaps += 1;
                    }
                    told += acks.items.len;
                    if (rows.len != 0 and std.mem.eql(u8, rows[rows.len - 1].kind, "torn_tail")) tails += 1;
                    // The head outlived the kill only with the row it names.
                    if (try log.getKey("head")) |hash| {
                        for (rows) |row| {
                            if (std.mem.eql(u8, &row.hash, &hash)) break;
                        } else return error.HeadNamesLostRow;
                    }
                }
            }
            try std.testing.expect(told != 0 and (swaps != 0 or kills < 100));
            std.debug.print("soft kills={d} told={d} swaps={d} torn={d} lost=0\n", .{ kills, told, swaps, tails });
        }

        /// One sync covers a group, and the mark moves only after it.
        pub fn oneSync() !void {
            const a = std.testing.allocator;
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            var log = try T.open(tmp.dir, .{});
            defer log.close();
            var disk = T.Disk{};
            const hook = disk.hook();
            log.fault.attach(f, &hook);
            try T.soft(&log, 5);
            try std.testing.expectEqual(@as(u64, 0), disk.frames);
            try std.testing.expectEqual(@as(u64, 0), try log.durable("local"));
            try std.testing.expectError(error.InvalidRecord, log.wait("local", 6)); // never given out
            try std.testing.expectError(error.InvalidRecord, log.wait("other", 1));
            try log.wait("local", 2);
            try std.testing.expectEqual(@as(u64, 5), try log.durable("local"));
            try std.testing.expectEqual(@as(u64, 5), disk.frames);
            try std.testing.expectEqual(@as(u64, 2), disk.file_syncs); // the new file, then all frames
            try std.testing.expectEqual(@as(u64, 1), log.commit_replacements);
            try T.soft(&log, 7);
            try log.wait("local", 12);
            try std.testing.expectEqual(@as(u64, 3), disk.file_syncs);
            try std.testing.expect(!disk.early_slot);
            // A default append behind waiting rows joins them and is durable on return.
            try T.soft(&log, 1);
            const r = try log.append("local", "t", timestamp, "{}");
            defer freeReceipt(a, r);
            try std.testing.expectEqual(@as(u64, 14), r.seq);
            try std.testing.expectEqual(@as(u64, 14), try log.durable("local"));
            const snap = try T.S.inspect(a, std.testing.io, tmp.dir, T.identity);
            defer snap.deinit(a);
            try std.testing.expectEqual(@as(u64, 14), snap.commit.head.seq);
        }

        /// A group over several files syncs each before the COMMIT.
        pub fn severalFiles() !void {
            const a = std.testing.allocator;
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            {
                var log = try T.open(tmp.dir, .{ .segment_bytes = 500 });
                defer log.close();
                var disk = T.Disk{};
                const hook = disk.hook();
                log.fault.attach(f, &hook);
                try T.soft(&log, 7);
                try log.settleSoft();
                try std.testing.expect(!disk.early_slot);
                const files = log.states.get("local").?.commit.head.segment;
                try std.testing.expect(files > 1);
                try std.testing.expectEqual(@as(u64, 2) * files, disk.file_syncs);
                try std.testing.expectEqual(@as(u64, 1), log.commit_replacements);
            }
            var log = try T.open(tmp.dir, .{});
            defer log.close();
            const rows = try log.read(a, "local", 1, 100);
            defer freeReceipts(a, rows);
            try std.testing.expectEqual(@as(usize, 7), rows.len);
        }

        /// At the bound the append syncs by itself, and a checkpoint settles.
        pub fn bound() !void {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            var log = try T.open(tmp.dir, .{ .soft_receipts = 4 });
            defer log.close();
            try T.soft(&log, 4);
            try std.testing.expectEqual(@as(u64, 0), try log.durable("local"));
            try T.soft(&log, 1);
            try std.testing.expectEqual(@as(u64, 4), try log.durable("local"));
            try log.checkpoint();
            try std.testing.expectEqual(@as(u64, 5), try log.durable("local"));
            try std.testing.expectEqual(@as(u64, 5), log.states.get("local").?.commit.index.boundary.seq);
            log.config.soft_bytes = 1; // below one row: every append commits the one before
            try T.soft(&log, 3);
            try std.testing.expectEqual(@as(u64, 7), try log.durable("local"));
        }

        /// A failed sync refuses every waiter and the handle.
        pub fn failedSync() !void {
            const a = std.testing.allocator;
            const io = std.testing.io;
            for ([_]f.FaultPoint{ .file_sync, .metadata_sync, .publication_sync }) |point| {
                var tmp = std.testing.tmpDir(.{});
                defer tmp.cleanup();
                try commitFixture(f, tmp.dir);
                {
                    var log = try T.open(tmp.dir, .{});
                    defer log.close();
                    freeReceipt(a, try log.append("local", "t", timestamp, "{}"));
                    var disk = T.Disk{ .delay = 2 * std.time.ns_per_ms, .fail = point };
                    const hook = disk.hook();
                    log.fault.attach(f, &hook);
                    var results: [T.writers]?anyerror = undefined;
                    const delays = try T.together(&log, 1, true, false, &results);
                    defer a.free(delays);
                    for (results) |result| try std.testing.expectEqual(@as(?anyerror, error.AppendOutcomeUnknown), result);
                    log.fault.callback = null; // a later sync would succeed: it proves nothing
                    try std.testing.expectError(error.AppendOutcomeUnknown, log.wait("local", 1));
                    try std.testing.expectError(error.AppendOutcomeUnknown, log.durable("local"));
                    try std.testing.expectError(error.AppendOutcomeUnknown, log.appendSoft("local", "t", timestamp, "{}"));
                    try std.testing.expectError(error.AppendOutcomeUnknown, log.append("local", "t", timestamp, "{}"));
                    try std.testing.expectError(error.AppendOutcomeUnknown, log.cas("k", null, genesis));
                    try std.testing.expectError(error.AppendOutcomeUnknown, log.settleSoft());
                }
                var log = try T.recover(a, io, tmp.dir);
                defer log.close();
                try std.testing.expect(try log.durable("local") >= 1);
                try T.soft(&log, 1);
                try log.settleSoft();
            }
        }

        /// A head swap waits for the rows it may depend on.
        pub fn swap() !void {
            const a = std.testing.allocator;
            const io = std.testing.io;
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            var row: Hash = undefined;
            {
                var log = try T.open(tmp.dir, .{});
                defer log.close();
                const first = try log.appendSoft("local", "t", timestamp, "{}");
                defer freeReceipt(a, first);
                try std.testing.expectEqualDeep(CasResult.swapped, try log.cas("k", null, first.hash));
                try std.testing.expectEqual(@as(u64, 1), try log.durable("local"));
                const second = try log.appendSoft("local", "t", timestamp, "{}");
                defer freeReceipt(a, second);
                row = first.hash;
                // The rows cannot be made durable: the head must not move.
                var disk = T.Disk{ .fail = .file_sync };
                const hook = disk.hook();
                log.fault.attach(f, &hook);
                try std.testing.expectError(error.AppendOutcomeUnknown, log.cas("k", first.hash, second.hash));
                try std.testing.expectError(error.AppendOutcomeUnknown, log.casAll(&.{.{ .key = "k", .expected = first.hash, .new = second.hash }}));
            }
            var log = try T.recover(a, io, tmp.dir);
            defer log.close();
            try std.testing.expectEqualDeep(@as(?Hash, row), try log.getKey("k"));
        }

        /// Recovery cuts at every byte above the mark and at none below it.
        pub fn everyByte() !void {
            const a = std.testing.allocator;
            const io = std.testing.io;
            const seg = "log/local/seg-000001.log";
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            var slots: [2][2][]u8 = undefined; // [before, after][A, B]
            var filled: usize = 0;
            defer for (0..filled) |i| a.free(slots[i / 2][i % 2]);
            var frames: [2][]u8 = undefined;
            {
                var log = try T.open(tmp.dir, .{});
                defer log.close();
                try T.soft(&log, 2);
                try log.settleSoft();
                for (T.f_slots) |name| {
                    slots[0][filled] = try T.readFile(tmp.dir, name);
                    filled += 1;
                }
                frames[0] = try T.readFile(tmp.dir, seg);
                errdefer a.free(frames[0]);
                try T.soft(&log, 2);
                try log.settleSoft();
                for (T.f_slots) |name| {
                    slots[1][filled - 2] = try T.readFile(tmp.dir, name);
                    filled += 1;
                }
                frames[1] = try T.readFile(tmp.dir, seg);
            }
            defer for (frames) |bytes| a.free(bytes);
            try std.testing.expectEqualSlices(u8, frames[0], frames[1][0..frames[0].len]);
            // committed = 0: the power went before the second COMMIT; 1: after it.
            for (0..2) |committed| {
                const mark = frames[committed].len;
                var cut: usize = if (committed == 0) mark -| 3 else mark -| 200;
                while (cut <= frames[1].len) : (cut += 1) {
                    var image = std.testing.tmpDir(.{});
                    defer image.cleanup();
                    try commitFixture(f, image.dir);
                    for (T.f_slots, slots[committed]) |name, bytes| if (bytes.len != 0) try image.dir.writeFile(io, .{ .sub_path = name, .data = bytes });
                    try image.dir.writeFile(io, .{ .sub_path = seg, .data = frames[1][0..cut] });
                    if (cut < mark) {
                        // A durable row is damaged: never cut, always refused.
                        try std.testing.expectError(error.Corrupt, T.recover(a, io, image.dir));
                        try std.testing.expectEqual(cut, (try image.dir.statFile(io, seg, .{})).size);
                        continue;
                    }
                    var log = try T.recover(a, io, image.dir);
                    defer log.close();
                    const rows = try log.read(a, "local", 1, 100);
                    defer freeReceipts(a, rows);
                    const kept: usize = if (committed == 0) 2 else 4;
                    try std.testing.expectEqual(kept + @intFromBool(cut > mark), rows.len);
                    for (rows[0..kept]) |r| try std.testing.expectEqualStrings("t", r.kind);
                    const after = try T.readFile(image.dir, seg);
                    defer a.free(after);
                    try std.testing.expectEqualSlices(u8, frames[1][0..mark], after[0..mark]);
                }
            }
        }

        /// A power cut at every step of a flight: what no finished sync covers is gone.
        const SoftPowerCut = struct {
            dir: Io.Dir,
            log: *T.S,
            before: u64, // rows durable before the flight
            group: u64,
            safe: u64, // bytes of the segment that a finished sync covers
            ending: ?f.FaultPoint = null, // the step that was under way at the last visit
            images: usize = 0,
            failure: ?anyerror = null,
            told: std.atomic.Value(bool) = .init(false), // some writer's wait has returned
            slots: [2][]u8, // the slots as the last finished slot sync left them
            const seg = "log/local/seg-000001.log";
            fn visit(raw: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
                const self: *SoftPowerCut = @ptrCast(@alignCast(raw));
                self.cut(point) catch |err| {
                    if (self.failure == null) self.failure = err;
                };
                return .proceed;
            }
            fn cut(self: *SoftPowerCut, point: f.FaultPoint) !void {
                const a = std.testing.allocator;
                const io = std.testing.io;
                const bytes = try T.readFile(self.dir, seg);
                defer a.free(bytes);
                if (self.ending == .file_sync) self.safe = bytes.len;
                if (self.ending == .metadata_sync) for (T.f_slots, &self.slots) |name, *old| {
                    const fresh = try T.readFile(self.dir, name);
                    a.free(old.*);
                    old.* = fresh;
                };
                self.ending = point;
                // Time for a writer that is wrongly let through to say so.
                T.pause(5 * std.time.ns_per_ms);
                const published = point == .memory_publish or point == .acknowledge or self.told.load(.acquire);
                for ([_]u64{ self.safe, (self.safe + bytes.len) / 2, bytes.len }) |keep| for ([_]bool{ false, true }) |newest| {
                    var image = std.testing.tmpDir(.{});
                    defer image.cleanup();
                    try commitFixture(f, image.dir);
                    for (T.f_slots, self.slots) |name, old| {
                        const shown = if (newest) try T.readFile(self.dir, name) else try a.dupe(u8, old);
                        defer a.free(shown);
                        if (shown.len != 0) try image.dir.writeFile(io, .{ .sub_path = name, .data = shown });
                    }
                    if (keep != 0) try image.dir.writeFile(io, .{ .sub_path = seg, .data = bytes[0..keep] });
                    var log = try T.recover(a, io, image.dir);
                    defer log.close();
                    const rows = try log.read(a, "local", 1, 100);
                    defer freeReceipts(a, rows);
                    var kept: u64 = 0;
                    for (rows) |r| kept += @intFromBool(std.mem.eql(u8, r.kind, "t"));
                    if (kept != self.before and kept != self.before + self.group) return error.HalfGroup;
                    if (published and kept != self.before + self.group) return error.MarkAboveDisk;
                    self.images += 1;
                };
            }
            fn waiter(self: *SoftPowerCut, seq: u64) void {
                self.log.wait("local", seq) catch return;
                self.told.store(true, .release);
            }
        };

        /// A power cut at every step keeps the mark's rows, and the group whole or not at all.
        pub fn powerCuts() !void {
            const a = std.testing.allocator;
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            var log = try T.open(tmp.dir, .{});
            defer log.close();
            try T.soft(&log, 2);
            try log.settleSoft();
            try T.soft(&log, 3);
            var power = SoftPowerCut{ .dir = tmp.dir, .log = &log, .before = 2, .group = 3, .safe = 0, .slots = undefined };
            for (T.f_slots, &power.slots) |name, *slot| slot.* = try T.readFile(tmp.dir, name);
            defer for (power.slots) |slot| a.free(slot);
            power.safe = (try tmp.dir.statFile(std.testing.io, SoftPowerCut.seg, .{})).size;
            const hook = f.FaultHook{ .context = &power, .visit = SoftPowerCut.visit };
            log.fault.attach(f, &hook);
            // One of the two leads, the other sleeps.
            const first = try std.Thread.spawn(.{}, SoftPowerCut.waiter, .{ &power, 3 });
            const second = try std.Thread.spawn(.{}, SoftPowerCut.waiter, .{ &power, 5 });
            first.join();
            second.join();
            try std.testing.expectEqual(@as(u64, 5), try log.durable("local"));
            log.fault.callback = null;
            if (power.failure) |err| return err;
            try std.testing.expect(power.images >= 50);
            std.debug.print("soft power cuts: images={d} lost=0\n", .{power.images});
        }

        /// A node is readable, and empty, while its first group is on the way.
        pub fn firstGroup() !void {
            const a = std.testing.allocator;
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            try commitFixture(f, tmp.dir);
            var log = try T.open(tmp.dir, .{});
            defer log.close();
            var disk = T.Disk{ .delay = 10 * std.time.ns_per_ms };
            const hook = disk.hook();
            log.fault.attach(f, &hook);
            freeReceipt(a, try log.appendSoft("peer", "t", timestamp, "{}"));
            const Job = struct {
                fn run(l: *T.S, done: *std.atomic.Value(bool)) void {
                    l.settleSoft() catch {};
                    done.store(true, .release);
                }
            };
            var done = std.atomic.Value(bool).init(false);
            var beside: usize = 0;
            const thread = try std.Thread.spawn(.{}, Job.run, .{ &log, &done });
            const outcome = while (!done.load(.acquire)) : (beside += 1) {
                const mark = log.durable("peer") catch |err| break err;
                if (mark > 1) break error.MarkTooHigh;
                T.pause(200 * std.time.ns_per_us);
            } else {};
            thread.join();
            try outcome;
            try std.testing.expect(beside > 10); // the mutex was free during the disk wait
            try std.testing.expectEqual(@as(u64, 1), try log.durable("peer"));
        }

        /// Sixteen writers share syncs; readers and swaps run beside a flight.
        pub fn measure() !void {
            if (@import("builtin").os.tag != .linux) return;
            const a = std.testing.allocator;
            const rows: usize = @intCast(try T.setting("RURAL_SOFT_ROWS", 12));
            for ([_]bool{ true, false }) |hard| {
                var tmp = std.testing.tmpDir(.{});
                defer tmp.cleanup();
                try commitFixture(f, tmp.dir);
                var log = try T.open(tmp.dir, .{});
                defer log.close();
                var disk = T.Disk{};
                const hook = disk.hook();
                log.fault.attach(f, &hook);
                const Beside = struct {
                    log: *T.S,
                    stop: std.atomic.Value(bool) = .init(false),
                    failure: ?anyerror = null,
                    reads: u64 = 0,
                    fn run(self: *@This()) void {
                        self.loop() catch |err| {
                            self.failure = err;
                        };
                    }
                    fn loop(self: *@This()) !void {
                        var mark: u64 = 0;
                        while (!self.stop.load(.acquire)) {
                            // Also while the first flight makes the node's directory.
                            const next = try self.log.durable("local");
                            if (next < mark) return error.MarkWentBack;
                            mark = next;
                            const seen = try self.log.read(std.testing.allocator, "local", @max(1, mark), 1);
                            defer freeReceipts(std.testing.allocator, seen);
                            if (mark != 0 and seen.len != 1) return error.MarkedRowMissing;
                            self.reads += 1;
                            T.pause(100 * std.time.ns_per_us);
                        }
                    }
                };
                var beside = Beside{ .log = &log };
                const reader = try std.Thread.spawn(.{}, Beside.run, .{&beside});
                var results: [T.writers]?anyerror = undefined;
                const begin = T.now();
                const delays = T.together(&log, rows, false, hard, &results);
                const took = T.now() - begin;
                beside.stop.store(true, .release);
                reader.join();
                const sorted = try delays;
                defer a.free(sorted);
                if (beside.failure) |err| return err;
                for (results) |result| try std.testing.expectEqual(@as(?anyerror, null), result);
                const total = T.writers * rows;
                try std.testing.expectEqual(@as(u64, total), try log.durable("local"));
                const all = try log.read(a, "local", 1, total);
                defer freeReceipts(a, all);
                var prev = genesis;
                for (all, 0..) |r, i| {
                    try std.testing.expect(v1.verifyNext("local", i, prev, r));
                    prev = r.hash;
                }
                if (!hard) try std.testing.expect(disk.syncs < 2 * total);
                std.debug.print("soft measure: mode={s} writers={d} rows={d} syncs={d} syncs_per_row={d:.3} commits={d} p50_us={d} p99_us={d} rows_per_s={d} reads={d}\n", .{ if (hard) "append" else "soft+wait", T.writers, total, disk.syncs, @as(f64, @floatFromInt(disk.syncs)) / @as(f64, @floatFromInt(total)), log.commit_replacements, sorted[total / 2] / 1000, sorted[total * 99 / 100] / 1000, total * std.time.ns_per_s / took, beside.reads });
            }
        }
    };
}
