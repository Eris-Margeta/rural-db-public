//! RU-07 exact bytes: replica row, replica table, head statement, held statement
//!.
//!
//! Pure: no file, no clock, no lock, no allocation. A decoded value says only that the bytes
//! are well formed. Whether to believe them is decided in replica_check.zig and nowhere else.
//! Decoders take the exact length and look at no byte beyond it. Encoders refuse what the
//! decoders would refuse.
const std = @import("std");
const receipts = @import("receipt_log.zig");

pub const Hash = receipts.Hash;
pub const StoreId = [16]u8;
pub const Key = [33]u8;
pub const Machine = [16]u8;
pub const Signature = [64]u8;

pub const max_sequence: u64 = (1 << 53) - 1;
pub const max_rows = 256;
pub const row_len = 255;
pub const table_header_len = 108;
pub const signature_len = 64;
pub const max_table_len = table_header_len + max_rows * row_len + signature_len;
pub const head_message_len = 140;
pub const head_len = head_message_len + signature_len;
pub const held_message_len = 173;
pub const held_len = held_message_len + signature_len;

pub const Error = error{ UnknownVersion, Malformed };

/// The first 16 bytes of everything that is signed: text, then zero bytes. All four differ, so
/// no message can be read as another one.
pub const Domain = enum {
    row,
    table,
    head,
    held,

    pub fn tag(domain: Domain) [16]u8 {
        return switch (domain) {
            .row => pad("rural/row/1"),
            .table => pad("rural/table/1"),
            .head => pad("rural/head/1"),
            .held => pad("rural/held/1"),
        };
    }

    fn pad(comptime text: []const u8) [16]u8 {
        return (text ++ "\x00" ** (16 - text.len)).*;
    }

    /// T1 and H1. `UnknownVersion` is one of our four strings with another number; everything
    /// else that is not `want` is `Malformed`, also another of the four with number 1.
    pub fn check(want: Domain, bytes: []const u8) Error!void {
        if (bytes.len < 16) return error.Malformed;
        const got = bytes[0..16];
        if (std.mem.eql(u8, got, &want.tag())) return;
        for (std.enums.values(Domain)) |domain| {
            const ours = domain.tag();
            const start = std.mem.lastIndexOfScalar(u8, &ours, '/').? + 1;
            if (!std.mem.eql(u8, got[0..start], ours[0..start])) continue;
            const end = std.mem.indexOfScalarPos(u8, got, start, 0) orelse got.len;
            const number = got[start..end];
            if (number.len == 0 or !allZero(got[end..])) break;
            for (number) |c| if (!std.ascii.isDigit(c)) return error.Malformed;
            if (!std.mem.eql(u8, number, "1")) return error.UnknownVersion;
        }
        return error.Malformed;
    }
};

/// A node or site name in its 33 stored bytes.
pub const Name = struct {
    raw: [33]u8,

    pub fn init(text: []const u8) Error!Name {
        if (text.len == 0 or text.len > 32) return error.Malformed;
        var raw: [33]u8 = @splat(0);
        raw[0] = @intCast(text.len);
        @memcpy(raw[1..][0..text.len], text);
        return decode(&raw);
    }

    pub fn decode(raw: *const [33]u8) Error!Name {
        const len = raw[0];
        if (len == 0 or len > 32) return error.Malformed;
        receipts.validateNode(raw[1..][0..len]) catch return error.Malformed;
        if (!allZero(raw[1 + @as(usize, len) ..])) return error.Malformed;
        return .{ .raw = raw.* };
    }

    pub fn slice(name: *const Name) []const u8 {
        return name.raw[1..][0..name.raw[0]];
    }

    pub fn eql(a: Name, b: Name) bool {
        return std.mem.eql(u8, &a.raw, &b.raw);
    }
};

/// A place in a log: a sequence and the hash of the record there, 42 bytes.
pub const Position = struct {
    seq: u64,
    hash: Hash,

    pub const empty: Position = .{ .seq = 0, .hash = receipts.genesis };

    pub fn decode(raw: *const [42]u8) Error!Position {
        const at: Position = .{ .seq = std.mem.readInt(u64, raw[0..8], .little), .hash = raw[8..42].* };
        if (at.seq > max_sequence or at.hash[0] != 0x12 or at.hash[1] != 0x20) return error.Malformed;
        if ((at.seq == 0) != std.mem.eql(u8, &at.hash, &receipts.genesis)) return error.Malformed;
        return at;
    }

    pub fn encode(at: Position) Error![42]u8 {
        var raw: [42]u8 = undefined;
        std.mem.writeInt(u64, raw[0..8], at.seq, .little);
        raw[8..42].* = at.hash;
        _ = try decode(&raw);
        return raw;
    }

    pub fn eql(a: Position, b: Position) bool {
        return a.seq == b.seq and std.mem.eql(u8, &a.hash, &b.hash);
    }
};

pub const Role = enum(u8) { member = 1, keeper = 2, witness = 3 };

/// The end of a retired node's log. The signature is the node's own, over the head statement
/// made from the store id, the row's key and node, and `at`; zeros when `at` is the empty log.
pub const Closing = struct { at: Position, signature: Signature };

pub const Row = struct {
    role: Role,
    node: Name,
    key: Key,
    machine: Machine,
    site: Name,
    classes: u64,
    /// null = active, else retired.
    closing: ?Closing = null,

    /// T10 for one row. Whether the key is a point is T11 and not asked here.
    pub fn decode(raw: *const [row_len]u8, table_version: u64) Error!Row {
        if (!std.mem.eql(u8, raw[0..16], &Domain.row.tag())) return error.Malformed;
        if (std.mem.readInt(u64, raw[16..24], .little) != table_version) return error.Malformed;
        if (allZero(raw[92..108])) return error.Malformed;
        var row: Row = .{
            .role = switch (raw[25]) {
                1 => .member,
                2 => .keeper,
                3 => .witness,
                else => return error.Malformed,
            },
            .node = try Name.decode(raw[26..59]),
            .key = raw[59..92].*,
            .machine = raw[92..108].*,
            .site = try Name.decode(raw[108..141]),
            .classes = std.mem.readInt(u64, raw[141..149], .little),
        };
        switch (raw[24]) {
            1 => if (!allZero(raw[149..255])) return error.Malformed,
            2 => {
                const at = try Position.decode(raw[149..191]);
                if (at.seq == 0 and !allZero(raw[191..255])) return error.Malformed;
                row.closing = .{ .at = at, .signature = raw[191..255].* };
            },
            else => return error.Malformed,
        }
        return row;
    }

    pub fn encode(row: Row, table_version: u64) Error![row_len]u8 {
        var raw: [row_len]u8 = @splat(0);
        raw[0..16].* = Domain.row.tag();
        std.mem.writeInt(u64, raw[16..24], table_version, .little);
        raw[24] = if (row.closing == null) 1 else 2;
        raw[25] = @intFromEnum(row.role);
        raw[26..59].* = row.node.raw;
        raw[59..92].* = row.key;
        raw[92..108].* = row.machine;
        raw[108..141].* = row.site.raw;
        std.mem.writeInt(u64, raw[141..149], row.classes, .little);
        if (row.closing) |closing| {
            raw[149..191].* = try closing.at.encode();
            raw[191..255].* = closing.signature;
        }
        _ = try decode(&raw, table_version);
        return raw;
    }
};

/// A view of table bytes whose frame is right (T1, T2). It borrows the bytes. The rows are
/// checked one by one when they are read, or all together by `checkRows`.
pub const Table = struct {
    bytes: []const u8,

    pub const Header = struct {
        store_id: StoreId,
        version: u64,
        signed_by: Key,
        /// The key that must sign the next table.
        admin_key: Key,
    };

    pub fn decode(bytes: []const u8) Error!Table {
        try Domain.table.check(bytes);
        if (bytes.len < table_header_len) return error.Malformed;
        const rows: usize = std.mem.readInt(u16, bytes[106..108], .little);
        if (rows == 0 or rows > max_rows) return error.Malformed;
        if (bytes.len != table_header_len + rows * row_len + signature_len) return error.Malformed;
        const table: Table = .{ .bytes = bytes };
        if (table.version() == 0 or table.version() > max_sequence) return error.Malformed;
        return table;
    }

    /// Writes everything before the signature into `out` and returns that part of it. The
    /// caller puts the 64 signature bytes behind it.
    pub fn encodeMessage(out: []u8, header: Header, rows: []const Row) (Error || error{NoSpaceLeft})![]u8 {
        if (rows.len == 0 or rows.len > max_rows or allZero(&header.store_id)) return error.Malformed;
        if (header.version == 0 or header.version > max_sequence) return error.Malformed;
        const size = table_header_len + rows.len * row_len;
        if (out.len < size) return error.NoSpaceLeft;
        out[0..16].* = Domain.table.tag();
        out[16..32].* = header.store_id;
        std.mem.writeInt(u64, out[32..40], header.version, .little);
        out[40..73].* = header.signed_by;
        out[73..106].* = header.admin_key;
        std.mem.writeInt(u16, out[106..108], @intCast(rows.len), .little);
        for (rows, 0..) |one, i| {
            if (i != 0 and !nameBefore(rows[i - 1].node, one.node)) return error.Malformed;
            out[table_header_len + i * row_len ..][0..row_len].* = try one.encode(header.version);
        }
        return out[0..size];
    }

    pub fn storeId(table: Table) StoreId {
        return table.bytes[16..32].*;
    }
    pub fn version(table: Table) u64 {
        return std.mem.readInt(u64, table.bytes[32..40], .little);
    }
    pub fn signedBy(table: Table) Key {
        return table.bytes[40..73].*;
    }
    pub fn adminKey(table: Table) Key {
        return table.bytes[73..106].*;
    }
    pub fn len(table: Table) usize {
        return (table.bytes.len - table_header_len - signature_len) / row_len;
    }
    pub fn message(table: Table) []const u8 {
        return table.bytes[0 .. table.bytes.len - signature_len];
    }
    pub fn signature(table: Table) Signature {
        return table.bytes[table.bytes.len - signature_len ..][0..signature_len].*;
    }
    pub fn rowBytes(table: Table, i: usize) *const [row_len]u8 {
        return table.bytes[table_header_len + i * row_len ..][0..row_len];
    }
    pub fn row(table: Table, i: usize) Error!Row {
        return Row.decode(table.rowBytes(i), table.version());
    }

    /// T10: every row by itself, and the order of the names.
    pub fn checkRows(table: Table) Error!void {
        var before: ?Name = null;
        for (0..table.len()) |i| {
            const one = try table.row(i);
            if (before) |b| if (!nameBefore(b, one.node)) return error.Malformed;
            before = one.node;
        }
    }
};

/// "My own log, up to `at`, is durable on my disk", signed by the node itself.
pub const Head = struct {
    store_id: StoreId,
    key: Key,
    node: Name,
    at: Position,

    pub fn message(head: Head) Error![head_message_len]u8 {
        var raw: [head_message_len]u8 = undefined;
        raw[0..16].* = Domain.head.tag();
        raw[16..32].* = head.store_id;
        raw[32..65].* = head.key;
        raw[65..98].* = head.node.raw;
        raw[98..140].* = try head.at.encode();
        return raw;
    }

    /// H1. The signature is the last 64 bytes and is not looked at.
    pub fn decode(bytes: []const u8) Error!Head {
        try Domain.head.check(bytes);
        if (bytes.len != head_len) return error.Malformed;
        return .{
            .store_id = bytes[16..32].*,
            .key = bytes[32..65].*,
            .node = try Name.decode(bytes[65..98]),
            .at = try Position.decode(bytes[98..140]),
        };
    }
};

/// "The log of `node`, up to `at`, is durable on my disk", signed by the holder.
pub const Held = struct {
    store_id: StoreId,
    key: Key,
    holder: Name,
    node: Name,
    at: Position,

    pub fn message(held: Held) Error![held_message_len]u8 {
        if (held.at.seq == 0 or held.holder.eql(held.node)) return error.Malformed;
        var raw: [held_message_len]u8 = undefined;
        raw[0..16].* = Domain.held.tag();
        raw[16..32].* = held.store_id;
        raw[32..65].* = held.key;
        raw[65..98].* = held.holder.raw;
        raw[98..131].* = held.node.raw;
        raw[131..173].* = try held.at.encode();
        return raw;
    }

    pub fn decode(bytes: []const u8) Error!Held {
        try Domain.held.check(bytes);
        if (bytes.len != held_len) return error.Malformed;
        const held: Held = .{
            .store_id = bytes[16..32].*,
            .key = bytes[32..65].*,
            .holder = try Name.decode(bytes[65..98]),
            .node = try Name.decode(bytes[98..131]),
            .at = try Position.decode(bytes[131..173]),
        };
        if (held.at.seq == 0 or held.holder.eql(held.node)) return error.Malformed;
        return held;
    }
};

fn nameBefore(a: Name, b: Name) bool {
    return std.mem.order(u8, a.raw[1..], b.raw[1..]) == .lt;
}

fn allZero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}
