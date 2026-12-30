//! RU-10 v1 Want and Part bodies. The enclosing peer frame identifies the
//! kind and version. Body integers are little-endian. Embedded RLO1 pages
//! retain their canonical big-endian layout.
//!
//! The codec checks shape and bounds. Session authorization, requested credit,
//! and hash verification of the full root-to-payload path belong to the caller.

const std = @import("std");
const t = @import("../storage/transaction_types.zig");
const media = @import("../storage/large_object.zig");
const Reader = @import("../storage/store_payload.zig").Reader;
const r = @import("../storage/transaction_records.zig");

pub const Class = @import("../storage/large_upload.zig").Class;
pub const max_pages = 9;
const max_depth = max_pages - 1;
const ref_bytes = 1 + 3 * @sizeOf(t.Id) + @sizeOf(t.Hash) + 2 * @sizeOf(u64) + @sizeOf(u32) + @sizeOf(t.Digest) + 1;
pub const part_fixed_bytes = ref_bytes + 1 + @sizeOf(t.Hash) + 1 + @sizeOf(u64) + @sizeOf(u32);
const part_descriptors = part_fixed_bytes + max_depth * (1 + @sizeOf(u16) + media.max_page_bytes);
pub const want_bytes = ref_bytes + 4 * @sizeOf(u64);
pub const max_part_bytes = part_descriptors + media.max_part_size;

const Error = error{Malformed};
const EncodeError = Error || error{BufferTooSmall};

pub const Ref = struct {
    scope: t.Scope,
    root: t.Hash,
    generation: u64,
    length: u64,
    part_size: u32,
    raw_blake3: t.Digest,
    class: Class,

    pub fn validate(self: Ref) Error!void {
        _ = try self.level();
    }

    fn level(self: Ref) Error!u8 {
        if (self.generation == 0) return error.Malformed;
        _ = r.valid(self.root) catch return error.Malformed;
        const level_number = media.rootLevel(self.part_size, self.length) catch return error.Malformed;
        if (level_number >= max_depth) return error.Malformed;
        return level_number;
    }

    pub fn identity(self: Ref) t.Digest {
        var hash = std.crypto.hash.Blake3.init(.{});
        hash.update("RURAL/RU10/RLO1-REF/1\x00");
        hash.update(&self.fixed());
        var digest: t.Digest = undefined;
        hash.final(&digest);
        return digest;
    }

    fn fixed(self: Ref) [ref_bytes]u8 {
        var bytes: [ref_bytes]u8 = undefined;
        var w: Writer = .{ .rest = &bytes };
        w.int(u8, @intFromEnum(t.RootKind.rlo1));
        w.put(&self.scope.store_id);
        w.put(&self.scope.tenant_id);
        w.put(&self.scope.domain_id);
        w.put(&self.root);
        w.int(u64, self.generation);
        w.int(u64, self.length);
        w.int(u32, self.part_size);
        w.put(&self.raw_blake3);
        w.int(u8, @intFromEnum(self.class));
        return bytes;
    }

    fn read(reader: *Reader) Error!Ref {
        if (try reader.int(u8) != @intFromEnum(t.RootKind.rlo1)) return error.Malformed;
        const self = Ref{
            .scope = .{
                .store_id = (try reader.id()).*,
                .tenant_id = (try reader.id()).*,
                .domain_id = (try reader.id()).*,
            },
            .root = (try reader.hash()).*,
            .generation = try reader.int(u64),
            .length = try reader.int(u64),
            .part_size = try reader.int(u32),
            .raw_blake3 = (try reader.take(@sizeOf(t.Digest)))[0..@sizeOf(t.Digest)].*,
            .class = std.enums.fromInt(Class, try reader.int(u8)) orelse return error.Malformed,
        };
        try self.validate();
        return self;
    }
};

const Range = struct {
    start: u64,
    end: u64,
    level: u8,

    fn fromIndex(ref: Ref, index: u64) Error!Range {
        const level = try ref.level();
        if (ref.length == 0 or index > (ref.length - 1) / ref.part_size) return error.Malformed;
        const start = index * ref.part_size;
        return .{ .start = start, .end = start + @min(ref.length - start, ref.part_size), .level = level };
    }

    fn indexAt(ref: Ref, start: u64) Error!u64 {
        // Used only after Ref.read, which validates the divisor.
        if (start % ref.part_size != 0) return error.Malformed;
        return start / ref.part_size;
    }
};

pub const Want = struct {
    ref: Ref,
    index: u64,
    visits: u64,
    bytes: u64,

    pub fn encode(self: Want, out: []u8) EncodeError![]const u8 {
        const range = try Range.fromIndex(self.ref, self.index);
        if (self.visits == 0 or self.bytes == 0) return error.Malformed;
        if (out.len < want_bytes) return error.BufferTooSmall;
        var w: Writer = .{ .rest = out[0..want_bytes] };
        w.put(&self.ref.fixed());
        w.int(u64, range.start);
        w.int(u64, range.end);
        w.int(u64, self.visits);
        w.int(u64, self.bytes);
        return out[0..want_bytes];
    }

    pub fn decode(raw: []const u8) Error!Want {
        if (raw.len != want_bytes) return error.Malformed;
        var reader = Reader.init(raw);
        const ref = try Ref.read(&reader);
        const start = try reader.int(u64);
        const end = try reader.int(u64);
        const visits = try reader.int(u64);
        const bytes = try reader.int(u64);
        const index = try Range.indexAt(ref, start);
        const range = try Range.fromIndex(ref, index);
        if (end != range.end or visits == 0 or bytes == 0) return error.Malformed;
        return .{ .ref = ref, .index = index, .visits = visits, .bytes = bytes };
    }
};

pub const Part = struct {
    ref: Ref,
    index: u64,
    address: t.Hash,
    pages: []const []const u8,
    payload: []const u8,

    /// Shape-check the supplied proof and return the exact message length.
    fn checkedSize(self: Part, range: Range) Error!usize {
        if (self.pages.len != @as(usize, range.level) + 1 or self.payload.len != range.end - range.start)
            return error.Malformed;
        _ = r.valid(self.address) catch return error.Malformed;
        var expected: ?media.Header = null;
        var size = part_fixed_bytes + self.pages.len + self.payload.len;
        for (self.pages, 0..) |raw, i| {
            if (raw.len > media.max_page_bytes) return error.Malformed;
            const page = media.decode(raw, expected) catch return error.Malformed;
            if (i == 0 and (page.header.level != range.level or page.header.part_size != self.ref.part_size or
                page.header.length != self.ref.length)) return error.Malformed;
            const child = digit(self.index, page.header.level);
            if (child >= page.children.len) return error.Malformed;
            if (page.header.level == 0) {
                if (!std.mem.eql(u8, &page.children[child], &self.address)) return error.Malformed;
            } else {
                expected = .{
                    .level = page.header.level - 1,
                    .part_size = self.ref.part_size,
                    .length = @min(page.header.length - @as(u64, child) * page.child_span, page.child_span),
                };
            }
            size += @sizeOf(u16) + raw.len;
        }
        return size;
    }

    /// The output must be disjoint from the borrowed pages and payload.
    pub fn encode(self: Part, out: []u8) EncodeError![]const u8 {
        const range = try Range.fromIndex(self.ref, self.index);
        const size = try self.checkedSize(range);
        if (out.len < size) return error.BufferTooSmall;
        var w: Writer = .{ .rest = out[0..size] };
        w.put(&self.ref.fixed());
        w.int(u8, @intCast(self.pages.len));
        for (0..self.pages.len) |i| w.int(u8, digit(self.index, range.level - @as(u8, @intCast(i))));
        w.put(&self.address);
        w.int(u8, @intFromEnum(t.RootKind.blob));
        w.int(u64, range.start);
        w.int(u32, @intCast(self.payload.len));
        for (self.pages) |page| {
            w.int(u16, @intCast(page.len));
            w.put(page);
        }
        w.put(self.payload);
        return out[0..size];
    }

    /// The page slice borrows scratch. Each page and payload borrows raw.
    pub fn decode(raw: []const u8, scratch: *[max_pages][]const u8) Error!Part {
        if (raw.len > max_part_bytes) return error.Malformed;
        var reader = Reader.init(raw);
        const ref = try Ref.read(&reader);
        const count = try reader.int(u8);
        if (count == 0 or count > max_depth) return error.Malformed;
        const path = try reader.take(count);
        const address = (try reader.hash()).*;
        if (try reader.int(u8) != @intFromEnum(t.RootKind.blob)) return error.Malformed;
        const offset = try reader.int(u64);
        const length = try reader.int(u32);
        const index = try Range.indexAt(ref, offset);
        const range = try Range.fromIndex(ref, index);
        if (count != range.level + 1 or length != range.end - range.start) return error.Malformed;
        for (path, 0..) |child, i| {
            if (child != digit(index, range.level - @as(u8, @intCast(i)))) return error.Malformed;
        }
        var pages: [max_pages][]const u8 = undefined;
        for (pages[0..count]) |*page| {
            const len = try reader.int(u16);
            if (len < media.header_bytes or len > media.max_page_bytes) return error.Malformed;
            page.* = try reader.take(len);
        }
        const payload = try reader.take(length);
        try reader.finish();
        var result = Part{ .ref = ref, .index = index, .address = address, .pages = pages[0..count], .payload = payload };
        _ = try result.checkedSize(range);
        @memcpy(scratch[0..count], pages[0..count]);
        result.pages = scratch[0..count];
        return result;
    }
};

fn digit(index: u64, level: u8) u8 {
    const shift: u6 = @intCast(@as(u16, level) * std.math.log2_int(u16, media.fanout));
    return @intCast((index >> shift) % media.fanout);
}

const Writer = struct {
    rest: []u8,

    fn put(self: *Writer, bytes: []const u8) void {
        @memcpy(self.rest[0..bytes.len], bytes);
        self.rest = self.rest[bytes.len..];
    }

    fn int(self: *Writer, comptime T: type, value: T) void {
        std.mem.writeInt(T, self.rest[0..@sizeOf(T)], value, .little);
        self.rest = self.rest[@sizeOf(T)..];
    }
};

/// Optional, negotiated status-only Want. Probe cannot be decoded as a
/// data Want. Its budget covers the holder's closure walk, not a transfer.
pub const Probe = struct {
    ref: Ref,
    epoch: u64,
    visits: u64,
    bytes: u64,
    pub const size = 4 + ref_bytes + 3 * 8;

    fn validate(self: Probe) Error!void {
        try self.ref.validate();
        if (self.epoch == 0 or self.visits == 0 or self.bytes == 0) return error.Malformed;
    }
    pub fn encode(self: Probe) Error![size]u8 {
        try self.validate();
        var result: [size]u8 = undefined;
        var w: Writer = .{ .rest = &result };
        w.put("RCQ1");
        w.put(&self.ref.fixed());
        w.int(u64, self.epoch);
        w.int(u64, self.visits);
        w.int(u64, self.bytes);
        return result;
    }
    pub fn decode(raw: []const u8) Error!Probe {
        if (raw.len != size or !std.mem.eql(u8, raw[0..4], "RCQ1")) return error.Malformed;
        var reader = Reader.init(raw[4..]);
        const out: Probe = .{ .ref = try Ref.read(&reader), .epoch = try reader.int(u64), .visits = try reader.int(u64), .bytes = try reader.int(u64) };
        try reader.finish();
        try out.validate();
        return out;
    }
};

/// Completion is an authenticated channel observation, never a portable
/// custody signature. Position and both endpoints of the gap must equal EOF.
pub const Complete = struct {
    ref: Ref,
    epoch: u64,
    request: u64,
    binding: t.Digest,
    pub const size = 4 + ref_bytes + 5 * 8 + @sizeOf(t.Digest);

    fn validate(self: Complete) Error!void {
        try self.ref.validate();
        if (self.epoch == 0 or self.request == 0 or std.mem.allEqual(u8, &self.binding, 0)) return error.Malformed;
    }
    pub fn encode(self: Complete) Error![size]u8 {
        try self.validate();
        var result: [size]u8 = undefined;
        var w: Writer = .{ .rest = &result };
        w.put("RCA1");
        w.put(&self.ref.fixed());
        w.int(u64, self.epoch);
        w.int(u64, self.ref.length);
        w.int(u64, self.ref.length);
        w.int(u64, self.ref.length);
        w.int(u64, self.request);
        w.put(&self.binding);
        return result;
    }
    pub fn decode(raw: []const u8) Error!Complete {
        if (raw.len != size or !std.mem.eql(u8, raw[0..4], "RCA1")) return error.Malformed;
        var reader = Reader.init(raw[4..]);
        const ref = try Ref.read(&reader);
        const epoch = try reader.int(u64);
        for (0..3) |_| if (try reader.int(u64) != ref.length) return error.Malformed;
        const out: Complete = .{ .ref = ref, .epoch = epoch, .request = try reader.int(u64), .binding = (try reader.take(32))[0..32].* };
        try reader.finish();
        try out.validate();
        return out;
    }
};
