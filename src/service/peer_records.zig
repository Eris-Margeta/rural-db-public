//! Opt-in v1 peer bodies for Have, Fetch, and Records. The enclosing peer
//! frame supplies the version and kind. All integers are unsigned LE.
//! Successful decoding proves encoding and chain consistency only. The host
//! still correlates requests and verifies enrollment, scope, credit, retention,
//! and the writer's signature before using a transfer.
const std = @import("std");
const t = @import("../storage/transaction_types.zig");
const codec = @import("../storage/replica_codec.zig");
const receipts = @import("../storage/receipt_log.zig");
const canonical = @import("../storage/receipt_canonical.zig");
const Reader = @import("../storage/store_payload.zig").Reader;

const row_limit = t.max_facts - 1;
pub const max_rows = row_limit;
const receipt_header_bytes = 88;
const min_receipt_bytes = receipt_header_bytes + 1 + 20 + 2;
const max_receipt_bytes = receipt_header_bytes + 32 + 20 + 16_384;
const log_bytes = 3 * @sizeOf(t.Id) + 33 + @sizeOf(u64);
pub const max_have_bytes = log_bytes + codec.head_len + @sizeOf(u64) + 1 + @sizeOf(t.Hash);
pub const fetch_bytes = log_bytes + @sizeOf(u64) + @sizeOf(t.Hash) + @sizeOf(u32) + @sizeOf(u64);
pub const records_header_bytes = 2 * @sizeOf(u64) + @sizeOf(t.Hash) + codec.head_len + @sizeOf(u32);
pub const min_framed_row_bytes = @sizeOf(u32) + min_receipt_bytes;
pub const max_records_bytes = records_header_bytes + max_rows * (@sizeOf(u32) + max_receipt_bytes);

pub const DecodeError = error{ Malformed, UnknownVersion };
pub const EncodeError = DecodeError || error{BufferTooSmall};

pub const Log = struct {
    scope: t.Scope,
    author: codec.Name,
    writer_epoch: u64,

    fn write(self: Log, w: *Writer) void {
        w.put(&self.scope.store_id);
        w.put(&self.scope.tenant_id);
        w.put(&self.scope.domain_id);
        w.put(&self.author.raw);
        w.int(u64, self.writer_epoch);
    }

    fn read(r: *Reader) DecodeError!Log {
        const scope: t.Scope = .{
            .store_id = (try r.id()).*,
            .tenant_id = (try r.id()).*,
            .domain_id = (try r.id()).*,
        };
        const author = try codec.Name.decode((try r.take(33))[0..33]);
        const writer_epoch = try r.int(u64);
        if (writer_epoch == 0) return error.Malformed;
        return .{ .scope = scope, .author = author, .writer_epoch = writer_epoch };
    }

    fn validate(self: Log) DecodeError!void {
        _ = try codec.Name.decode(&self.author.raw);
        if (self.writer_epoch == 0) return error.Malformed;
    }
};

pub const Have = struct {
    log: Log,
    proof: *const [codec.head_len]u8,
    lower: u64,
    snapshot: ?t.Hash,

    fn validate(self: Have) DecodeError!void {
        try self.log.validate();
        const head = try readHead(self.proof);
        if (!std.mem.eql(u8, &head.store_id, &self.log.scope.store_id) or !head.node.eql(self.log.author)) return error.Malformed;
        if (self.lower == 0 or self.lower > head.at.seq + 1) return error.Malformed;
        if (self.snapshot) |hash| {
            if ((hash[0] != 0x12 and hash[0] != 0x1e) or hash[1] != 0x20) return error.Malformed;
        }
    }

    pub fn encode(self: Have, out: []u8) EncodeError![]const u8 {
        try self.validate();
        const size: usize = if (self.snapshot == null) max_have_bytes - @sizeOf(t.Hash) else max_have_bytes;
        if (out.len < size) return error.BufferTooSmall;
        var w: Writer = .{ .rest = out[0..size] };
        self.log.write(&w);
        w.put(self.proof);
        w.int(u64, self.lower);
        if (self.snapshot) |hash| {
            w.int(u8, 1);
            w.put(&hash);
        } else {
            w.int(u8, 0);
        }
        return out[0..size];
    }

    /// The proof borrows bytes from the input buffer.
    pub fn decode(bytes: []const u8) DecodeError!Have {
        if (bytes.len > max_have_bytes) return error.Malformed;
        var r = Reader.init(bytes);
        const self: Have = .{
            .log = try Log.read(&r),
            .proof = (try r.take(codec.head_len))[0..codec.head_len],
            .lower = try r.int(u64),
            .snapshot = if (try r.boolean()) (try r.hash()).* else null,
        };
        try r.finish();
        try self.validate();
        return self;
    }
};

pub const Fetch = struct {
    log: Log,
    next: u64,
    prev: t.Hash,
    max_rows: u32,
    credit: u64,

    fn validate(self: Fetch) DecodeError!void {
        try self.log.validate();
        _ = try predecessor(self.next, self.prev);
        if (self.max_rows == 0 or self.max_rows > row_limit or self.credit == 0) return error.Malformed;
    }

    pub fn encode(self: Fetch, out: []u8) EncodeError![]const u8 {
        try self.validate();
        if (out.len < fetch_bytes) return error.BufferTooSmall;
        var w: Writer = .{ .rest = out[0..fetch_bytes] };
        self.log.write(&w);
        w.int(u64, self.next);
        w.put(&self.prev);
        w.int(u32, self.max_rows);
        w.int(u64, self.credit);
        return out[0..fetch_bytes];
    }

    pub fn decode(bytes: []const u8) DecodeError!Fetch {
        if (bytes.len != fetch_bytes) return error.Malformed;
        var r = Reader.init(bytes);
        const self: Fetch = .{
            .log = try Log.read(&r),
            .next = try r.int(u64),
            .prev = (try r.take(@sizeOf(t.Hash)))[0..@sizeOf(t.Hash)].*,
            .max_rows = try r.int(u32),
            .credit = try r.int(u64),
        };
        try self.validate();
        return self;
    }
};

pub const Records = struct {
    request: u64,
    first: u64,
    prev: t.Hash,
    proof: *const [codec.head_len]u8,
    rows: []const receipts.Receipt,

    fn checkedHead(self: Records) DecodeError!codec.Head {
        if (self.request == 0 or self.rows.len == 0 or self.rows.len > max_rows) return error.Malformed;
        const head = try readHead(self.proof);
        if (self.first == 0 or self.first > head.at.seq or head.at.seq - self.first + 1 != self.rows.len) return error.Malformed;
        return head;
    }

    pub fn encodedLen(self: Records) DecodeError!usize {
        const head = try self.checkedHead();
        var prev = try predecessor(self.first, self.prev);
        var len: usize = records_header_bytes;
        for (self.rows) |row| {
            prev = try checkRow(head.node, prev, row);
            len += @sizeOf(u32) + receipts.encodedLen(row);
        }
        if (!prev.eql(head.at)) return error.Malformed;
        return len;
    }

    pub fn encode(self: Records, out: []u8) EncodeError![]const u8 {
        const size = try self.encodedLen();
        if (out.len < size) return error.BufferTooSmall;
        var w: Writer = .{ .rest = out[0..size] };
        w.int(u64, self.request);
        w.int(u64, self.first);
        w.put(&self.prev);
        w.put(self.proof);
        w.int(u32, @intCast(self.rows.len));
        for (self.rows) |row| {
            const length = receipts.encodedLen(row);
            w.int(u32, @intCast(length));
            receipts.encodeInto(w.take(length), row);
        }
        return out[0..size];
    }

    /// The returned rows borrow caller scratch and their fields borrow bytes.
    /// A failed decode may overwrite scratch. No borrowed view escapes failure.
    pub fn decode(bytes: []const u8, scratch: *[max_rows]receipts.Receipt) DecodeError!Records {
        if (bytes.len > max_records_bytes) return error.Malformed;
        var r = Reader.init(bytes);
        const request = try r.int(u64);
        const first = try r.int(u64);
        const prev = (try r.take(@sizeOf(t.Hash)))[0..@sizeOf(t.Hash)].*;
        const proof = (try r.take(codec.head_len))[0..codec.head_len];
        const count = try r.int(u32);
        if (count > max_rows or count > r.remaining.len / min_framed_row_bytes) return error.Malformed;
        const self: Records = .{ .request = request, .first = first, .prev = prev, .proof = proof, .rows = scratch[0..count] };
        const head = try self.checkedHead();
        var before = try predecessor(first, prev);
        for (scratch[0..count]) |*row| {
            const raw = try r.limitedBytes(max_receipt_bytes);
            const parsed = receipts.decode(raw) catch return error.Malformed;
            if (parsed.consumed != raw.len) return error.Malformed;
            before = try checkRow(head.node, before, parsed.receipt);
            row.* = parsed.receipt;
        }
        try r.finish();
        if (!before.eql(head.at)) return error.Malformed;
        return self;
    }
};

fn readHead(proof: *const [codec.head_len]u8) DecodeError!codec.Head {
    const head = try codec.Head.decode(proof);
    if (head.key[0] != 2 and head.key[0] != 3) return error.Malformed;
    return head;
}

fn predecessor(next: u64, hash: t.Hash) DecodeError!codec.Position {
    if (next == 0) return error.Malformed;
    const at: codec.Position = .{ .seq = next - 1, .hash = hash };
    _ = try at.encode();
    return at;
}

fn checkRow(author: codec.Name, prev: codec.Position, row: receipts.Receipt) DecodeError!codec.Position {
    canonical.validate(row.body) catch return error.Malformed;
    if (std.mem.eql(u8, &row.hash, &receipts.genesis) or !receipts.v1.verifyNext(author.slice(), prev.seq, prev.hash, row)) return error.Malformed;
    return .{ .seq = row.seq, .hash = row.hash };
}

const Writer = struct {
    rest: []u8,

    fn take(w: *Writer, size: usize) []u8 {
        const bytes = w.rest[0..size];
        w.rest = w.rest[size..];
        return bytes;
    }

    fn put(w: *Writer, bytes: []const u8) void {
        @memcpy(w.take(bytes.len), bytes);
    }

    fn int(w: *Writer, comptime T: type, value: T) void {
        std.mem.writeInt(T, w.take(@sizeOf(T))[0..@sizeOf(T)], value, .little);
    }
};
