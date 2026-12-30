//! RU-05 payload validation after frame assembly and before dispatch.
//! Readers borrow the message bytes and never allocate. Length-prefixed ABI
//! buffers remain opaque except where the protocol specifies their contents.

const std = @import("std");
const frame = @import("store_frame.zig");

pub const Error = error{ Malformed, RequestTooLarge, UnknownOperation, VersionUnsupported };
pub const FieldError = error{Malformed};

pub const max_error_text = 512;
pub const max_swaps = 16;
pub const max_blob_bytes = 256 << 20;
pub const max_key_id = 255;
pub const max_reclaim_addresses = 65_536;
const max_receipt_bytes = 3 << 20;
const protocol_version = 1;
const cas_mismatch = 6;
const hash_size = 34;
const leaf_size = 48;

pub const Reader = struct {
    remaining: []const u8,

    pub fn init(payload: []const u8) Reader {
        return .{ .remaining = payload };
    }

    pub fn finish(self: Reader) FieldError!void {
        if (self.remaining.len != 0) return error.Malformed;
    }

    pub fn take(self: *Reader, size: usize) FieldError![]const u8 {
        if (size > self.remaining.len) return error.Malformed;
        const field = self.remaining[0..size];
        self.remaining = self.remaining[size..];
        return field;
    }

    pub fn int(self: *Reader, comptime T: type) FieldError!T {
        const size = @sizeOf(T);
        const field = try self.take(size);
        return std.mem.readInt(T, field[0..size], .little);
    }

    pub fn boolean(self: *Reader) FieldError!bool {
        return switch (try self.int(u8)) {
            0 => false,
            1 => true,
            else => error.Malformed,
        };
    }

    /// IDs are sixteen opaque bytes, with no tag or reserved byte values.
    pub fn id(self: *Reader) FieldError!*const [16]u8 {
        return (try self.take(16))[0..16];
    }

    pub fn bytes(self: *Reader) FieldError![]const u8 {
        return self.limitedBytes(frame.max_message_payload);
    }

    pub fn limitedBytes(self: *Reader, max: usize) FieldError![]const u8 {
        const size = try self.int(u32);
        if (size > max) return error.Malformed;
        return self.take(size);
    }

    pub fn hash(self: *Reader) FieldError!*const [hash_size]u8 {
        const value = (try self.take(hash_size))[0..hash_size];
        if (!validHash(value)) return error.Malformed;
        return value;
    }

    pub fn optionalHash(self: *Reader) FieldError!?*const [hash_size]u8 {
        if (try self.boolean()) return try self.hash();
        try self.zeroes(hash_size);
        return null;
    }

    /// Kind 2 is a removal marker accepted by MAP_SET only.
    pub fn leaf(self: *Reader, allow_remove: bool) FieldError!*const [leaf_size]u8 {
        const value = (try self.take(leaf_size))[0..leaf_size];
        const kind = value[0];
        const sealed = value[39];
        if (sealed > 1 or (sealed == 1 and kind != 0)) return error.Malformed;
        switch (kind) {
            0, 1, 3 => if (!validHash(value[1..35])) return error.Malformed,
            2 => if (!allow_remove or !std.mem.allEqual(u8, value[1..35], 0)) return error.Malformed,
            else => return error.Malformed,
        }
        return value;
    }

    pub fn optionalLeaf(self: *Reader) FieldError!?*const [leaf_size]u8 {
        if (try self.boolean()) return try self.leaf(false);
        try self.zeroes(leaf_size);
        return null;
    }

    pub fn swapCount(self: *Reader) FieldError!u8 {
        const count = try self.int(u8);
        if (count == 0 or count > max_swaps) return error.Malformed;
        return count;
    }

    pub const Swap = struct {
        key: []const u8,
        expected: ?*const [hash_size]u8,
        new: ?*const [hash_size]u8,
    };

    pub fn swap(self: *Reader) FieldError!Swap {
        return .{
            .key = try self.bytes(),
            .expected = try self.optionalHash(),
            .new = try self.optionalHash(),
        };
    }

    fn zeroes(self: *Reader, size: usize) FieldError!void {
        if (!std.mem.allEqual(u8, try self.take(size), 0)) return error.Malformed;
    }
};

fn validHash(value: *const [hash_size]u8) bool {
    return (value[0] == 0x12 or value[0] == 0x1e) and value[1] == 0x20;
}

const Field = enum {
    boolean,
    u32,
    u64,
    id,
    bytes,
    hash,
    optional_hash,
    leaf,
    optional_leaf,
    blob,
    receipt,
    key_id,
    hash_list,
    hello,
    welcome,
    sealed_meta,
    swaps,
    cas_current,
    cas_all_index,
};

const Layout = struct {
    request: []const Field = &.{},
    results: []const Field = &.{},
};

fn operationLayout(operation: frame.Operation) ?Layout {
    return switch (operation) {
        .hello => .{ .request = &.{.hello}, .results = &.{.welcome} },
        .bye => .{},
        .arena_put => .{ .request = &.{.blob}, .results = &.{.hash} },
        .arena_get => .{ .request = &.{ .hash, .boolean, .u64, .u64 }, .results = &.{.blob} },
        .arena_has => .{ .request = &.{.hash}, .results = &.{.boolean} },
        .arena_put_sealed => .{ .request = &.{ .blob, .key_id, .u64 }, .results = &.{.hash} },
        .arena_sealed_meta => .{ .request = &.{.hash}, .results = &.{.sealed_meta} },
        .arena_redact, .arena_import_redaction => .{ .request = &.{ .hash, .hash } },
        .arena_collected => .{ .request = &.{.hash}, .results = &.{.boolean} },
        .arena_put_begin => .{ .results = &.{.u64} },
        .arena_put_chunk => .{ .request = &.{ .u64, .bytes } },
        .arena_put_finish => .{ .request = &.{.u64}, .results = &.{.hash} },
        .arena_put_abort => .{ .request = &.{.u64} },
        .map_empty => .{ .results = &.{.hash} },
        .map_fork => .{ .request = &.{.hash}, .results = &.{.u64} },
        .map_get => .{ .request = &.{ .u64, .bytes }, .results = &.{.optional_leaf} },
        .map_list, .map_list_entries => .{ .request = &.{ .u64, .bytes }, .results = &.{.bytes} },
        .map_set => .{ .request = &.{ .u64, .bytes, .leaf } },
        .map_seal => .{ .request = &.{.u64}, .results = &.{.hash} },
        .map_drop => .{ .request = &.{.u64} },
        .map_get_sealed => .{ .request = &.{ .hash, .bytes }, .results = &.{.optional_leaf} },
        .map_diff => .{ .request = &.{ .hash, .hash }, .results = &.{.bytes} },
        .map_len => .{ .request = &.{.hash}, .results = &.{.u64} },
        .log_append => .{ .request = &.{ .bytes, .bytes, .bytes, .bytes }, .results = &.{.receipt} },
        .log_append_soft => .{ .request = &.{ .bytes, .bytes, .bytes, .bytes }, .results = &.{ .receipt, .u64 } },
        .log_wait => .{ .request = &.{ .bytes, .u64, .id } },
        .log_durable => .{ .request = &.{.bytes}, .results = &.{.u64} },
        .log_read => .{ .request = &.{ .bytes, .u64, .u64 }, .results = &.{.bytes} },
        .log_head => .{ .request = &.{.bytes}, .results = &.{.u64} },
        .log_import => .{ .request = &.{ .bytes, .bytes }, .results = &.{.u64} },
        .cas => .{ .request = &.{ .bytes, .optional_hash, .hash }, .results = &.{.cas_current} },
        .cas_all => .{ .request = &.{.swaps}, .results = &.{ .cas_all_index, .cas_current } },
        .get_key => .{ .request = &.{.bytes}, .results = &.{.optional_hash} },
        .barrier, .checkpoint => .{},
        .scan => .{ .request = &.{ .u32, .bytes, .u32, .u64 }, .results = &.{ .u64, .bytes, .boolean } },
        .snapshot => .{ .request = &.{ .bytes, .bytes, .u32 }, .results = &.{.bytes} },
        .reclaim_plan => .{ .request = &.{ .u32, .hash_list }, .results = &.{ .bytes, .hash } },
        .reclaim_apply => .{ .request = &.{.hash}, .results = &.{.bytes} },
        .stats => .{ .request = &.{.u32}, .results = &.{.bytes} },
        .open_report => .{ .results = &.{.bytes} },
        .refresh => .{ .results = &.{.u64} },
        .is_read_only => .{ .results = &.{.boolean} },
        .sync_mode => .{ .request = &.{.u32} },
        else => null,
    };
}

/// Checks an assembled payload. The frame reader checks header metadata.
/// The dispatcher checks connection state and operation arguments.
pub fn validate(metadata: frame.Metadata, payload: []const u8) Error!void {
    if (payload.len > frame.max_message_payload)
        return if (metadata.kind == .request) error.RequestTooLarge else error.Malformed;

    var reader = Reader.init(payload);
    const layout = operationLayout(metadata.operation);
    switch (metadata.kind) {
        .request => {
            if (metadata.code != 0) return error.Malformed;
            try validateFields(&reader, (layout orelse return error.UnknownOperation).request, 0);
        },
        .answer => {
            if (metadata.code > 12) return error.Malformed;
            const error_text = try reader.limitedBytes(max_error_text);
            if (metadata.code == 0 and error_text.len != 0) return error.Malformed;
            const has_results = metadata.code == 0 or
                (metadata.code == cas_mismatch and (metadata.operation == .cas or metadata.operation == .cas_all));
            // An error may echo an unsupported operation (§9). Its envelope
            // is common to all operations and has no operation-specific data.
            if (has_results)
                try validateFields(&reader, (layout orelse return error.UnknownOperation).results, metadata.code);
        },
    }
    try reader.finish();
}

fn validateFields(reader: *Reader, fields: []const Field, code: u32) Error!void {
    for (fields) |field| {
        switch (field) {
            .boolean => _ = try reader.boolean(),
            .u32 => _ = try reader.int(u32),
            .u64 => _ = try reader.int(u64),
            .id => _ = try reader.id(),
            .bytes => _ = try reader.bytes(),
            .hash => _ = try reader.hash(),
            .optional_hash => _ = try reader.optionalHash(),
            .leaf => _ = try reader.leaf(true),
            .optional_leaf => _ = try reader.optionalLeaf(),
            .blob => _ = try reader.limitedBytes(max_blob_bytes),
            .receipt => _ = try reader.limitedBytes(max_receipt_bytes),
            .key_id => _ = try reader.limitedBytes(max_key_id),
            .hash_list => {
                const hashes = try reader.limitedBytes(max_reclaim_addresses * hash_size);
                var addresses = Reader.init(hashes);
                while (addresses.remaining.len != 0) _ = try addresses.hash();
            },
            .hello => try validateHello(reader),
            .welcome => try validateWelcome(reader),
            .sealed_meta => {
                const found = try reader.boolean();
                const size = try reader.int(u64);
                const key_id = try reader.limitedBytes(max_key_id);
                if (found) {
                    if (key_id.len == 0) return error.Malformed;
                } else if (size != 0 or key_id.len != 0) return error.Malformed;
            },
            .swaps => for (0..try reader.swapCount()) |_| {
                _ = try reader.swap();
            },
            .cas_current => {
                const current = try reader.optionalHash();
                if (code == 0 and current != null) return error.Malformed;
            },
            .cas_all_index => {
                const index = try reader.int(u64);
                if (index >= max_swaps or (code == 0 and index != 0)) return error.Malformed;
            },
        }
    }
}

fn validateHello(reader: *Reader) Error!void {
    const lowest = try reader.int(u16);
    const highest = try reader.int(u16);
    const flags = try reader.int(u32);
    if (flags & ~@as(u32, 1) != 0 or lowest == 0 or lowest > highest) return error.Malformed;
    _ = try reader.id();
    _ = try reader.int(u64); // device
    _ = try reader.int(u64); // inode
    try reader.finish();
    if (lowest > protocol_version or highest < protocol_version) return error.VersionUnsupported;
}

fn validateWelcome(reader: *Reader) FieldError!void {
    const version = try reader.int(u16);
    if (version != protocol_version) return error.Malformed;
    try reader.zeroes(2);
    _ = try reader.int(u32); // ABI version
    _ = try reader.id(); // store
    _ = try reader.id(); // life
    _ = try reader.bytes(); // node
    const newest = try reader.int(u64);
    const seen = try reader.int(u64);
    const requests = try reader.int(u32);
    const bytes = try reader.int(u32);
    const frame_bytes = try reader.int(u32);
    if (seen > newest or requests == 0 or bytes == 0 or frame_bytes != frame.max_frame_payload)
        return error.Malformed;
}
// The six independent wire examples in RU-05 §11.
const wire_examples = [_][]const u8{
    "525552310100010028000000000000000000000000000000000000000000000028000000000000000100010000000000" ++
        "0713958a47fdbcf636ae18bacf20a00d02030100000000000500020000000000",
    "525552310100020051000000000000000000000000000000000000000000000051000000000000000000000001000000" ++
        "09000100bfce7906d9bb064c85a5bf681e35df5800d3efa845202e412cbed3c28cb54d540500000061746c6173000000" ++
        "00000000000000000000000000400000000000200000001000",
    "525552313000010034000000000000000100000000000000000000000000000034000000000000000500000061746c61" ++
        "73040000006e6f746514000000323032362d31322d32365430303a30303a30305a070000007b226e223a317d",
    "52555231300002007f00000000000000010000000000000000000000000000007f000000000000000000000077000000" ++
        "01000000000000001220000000000000000000000000000000000000000000000000000000000000000012205be3c6aa" ++
        "d598db69b662b4520f90b84acfcb537738593b49d03c505a56b98d6a040000006e6f746514000000323032362d31322d" ++
        "32365430303a30303a30305a070000007b226e223a317d",
    "525552314000010052000000000000000200000000000000010000000000000052000000000000000900000068656164" ++
        "2f6d61696e011220e4a8217362c50ee227b44edd90ff6514582ab5f926ea6f831991fb3b7acd84b512203a198b8ffb27" ++
        "64caacf2c710eb83017c644478fcd6f4b351442b7763990cf9f7",
    "525552314000020032000000060000000200000000000000000000000000000032000000000000000b0000004361734d" ++
        "69736d617463680112203a198b8ffb2764caacf2c710eb83017c644478fcd6f4b351442b7763990cf9f7",
};

test "RU-05 payload RU-05 golden frames have valid payloads, with no truncation or padding" {
    for (wire_examples) |hex| {
        var bytes: [168]u8 = undefined;
        const wire = try std.fmt.hexToBytes(&bytes, hex);
        const kind: frame.Kind = @enumFromInt(wire[6]);
        const decoded = try frame.decodeFragment(wire, kind, 0);
        try expectExactPayload(decoded.header.metadata, decoded.payload);
    }
}

fn expectExactPayload(metadata: frame.Metadata, payload: []const u8) !void {
    try validate(metadata, payload);
    for (0..payload.len) |end|
        try std.testing.expectError(error.Malformed, validate(metadata, payload[0..end]));
    var padded: [256]u8 = undefined;
    @memcpy(padded[0..payload.len], payload);
    padded[payload.len] = 0;
    try std.testing.expectError(error.Malformed, validate(metadata, padded[0 .. payload.len + 1]));
}

// A separate transcription of the §5.1 table. The fixture takes the zero
// representation of optional fields and supplies a valid present map leaf.
const shape_examples = [_]struct { operation: frame.Operation, request: []const u8, results: []const u8 }{
    .{ .operation = .hello, .request = "H", .results = "W" },
    .{ .operation = .bye, .request = "", .results = "" },
    .{ .operation = .arena_put, .request = "b", .results = "h" },
    .{ .operation = .arena_get, .request = "h188", .results = "b" },
    .{ .operation = .arena_has, .request = "h", .results = "1" },
    .{ .operation = .arena_put_sealed, .request = "bb8", .results = "h" },
    .{ .operation = .arena_sealed_meta, .request = "h", .results = "18e" },
    .{ .operation = .arena_redact, .request = "hh", .results = "" },
    .{ .operation = .arena_import_redaction, .request = "hh", .results = "" },
    .{ .operation = .arena_collected, .request = "h", .results = "1" },
    .{ .operation = .arena_put_begin, .request = "", .results = "8" },
    .{ .operation = .arena_put_chunk, .request = "8b", .results = "" },
    .{ .operation = .arena_put_finish, .request = "8", .results = "h" },
    .{ .operation = .arena_put_abort, .request = "8", .results = "" },
    .{ .operation = .map_empty, .request = "", .results = "h" },
    .{ .operation = .map_fork, .request = "h", .results = "8" },
    .{ .operation = .map_get, .request = "8b", .results = "p" },
    .{ .operation = .map_list, .request = "8b", .results = "b" },
    .{ .operation = .map_set, .request = "8bl", .results = "" },
    .{ .operation = .map_seal, .request = "8", .results = "h" },
    .{ .operation = .map_drop, .request = "8", .results = "" },
    .{ .operation = .map_get_sealed, .request = "hb", .results = "p" },
    .{ .operation = .map_diff, .request = "hh", .results = "b" },
    .{ .operation = .map_len, .request = "h", .results = "8" },
    .{ .operation = .map_list_entries, .request = "8b", .results = "b" },
    .{ .operation = .log_append, .request = "bbbb", .results = "b" },
    .{ .operation = .log_append_soft, .request = "bbbb", .results = "b8" },
    .{ .operation = .log_wait, .request = "b8i", .results = "" },
    .{ .operation = .log_durable, .request = "b", .results = "8" },
    .{ .operation = .log_read, .request = "b88", .results = "b" },
    .{ .operation = .log_head, .request = "b", .results = "8" },
    .{ .operation = .log_import, .request = "bb", .results = "8" },
    .{ .operation = .cas, .request = "bqh", .results = "q" },
    .{ .operation = .cas_all, .request = "o", .results = "8q" },
    .{ .operation = .get_key, .request = "b", .results = "q" },
    .{ .operation = .barrier, .request = "", .results = "" },
    .{ .operation = .checkpoint, .request = "", .results = "" },
    .{ .operation = .scan, .request = "4b48", .results = "8b1" },
    .{ .operation = .snapshot, .request = "bb4", .results = "b" },
    .{ .operation = .reclaim_plan, .request = "4r", .results = "bh" },
    .{ .operation = .reclaim_apply, .request = "h", .results = "b" },
    .{ .operation = .stats, .request = "4", .results = "b" },
    .{ .operation = .open_report, .request = "", .results = "b" },
    .{ .operation = .refresh, .request = "", .results = "8" },
    .{ .operation = .is_read_only, .request = "", .results = "1" },
    .{ .operation = .sync_mode, .request = "4", .results = "" },
};

const sha_address = [_]u8{ 0x12, 0x20 } ++ .{0xab} ** 32;
const blake3_address = [_]u8{ 0x1e, 0x20 } ++ .{0xcd} ** 32;
const test_leaf = [_]u8{0} ++ blake3_address ++ .{ 0xa4, 0x81, 0, 0, 0 } ++ .{0} ** 8;

fn shapeBytes(buffer: []u8, layout: []const u8) []const u8 {
    var end: usize = 0;
    for (layout) |symbol| {
        const field: []const u8 = switch (symbol) {
            '1' => &.{0},
            '4' => &[_]u8{0} ** 4,
            '8' => &[_]u8{0} ** 8,
            'h' => &sha_address,
            'l' => &test_leaf,
            'i' => &[_]u8{0xf6} ** 16,
            'b' => "\x03\x00\x00\x00abc",
            'e' => &[_]u8{0} ** 4,
            'p' => &[_]u8{0} ** 49,
            'q' => &[_]u8{0} ** 35,
            'r' => &([_]u8{ 34, 0, 0, 0 } ++ blake3_address),
            'o' => &([_]u8{ 1, 1, 0, 0, 0, 'k', 0 } ++ .{0} ** 34 ++ .{1} ++ sha_address),
            'H' => &([_]u8{ 1, 0, 1, 0 } ++ .{0} ** 36),
            'W' => &([_]u8{ 1, 0, 0, 0 } ++ .{0} ** 36 ++ .{ 1, 0, 0, 0, 'n' } ++ .{0} ** 16 ++
                .{ 64, 0, 0, 0, 0, 0, 32, 0, 0, 0, 16, 0 }),
            else => unreachable,
        };
        @memcpy(buffer[end..][0..field.len], field);
        end += field.len;
    }
    return buffer[0..end];
}

test "RU-05 payload all RU-05 request and answer layouts enforce exact lengths" {
    const operations = @typeInfo(frame.Operation).@"enum".fields;
    try std.testing.expectEqual(operations.len, shape_examples.len);
    inline for (shape_examples, operations) |example, operation| {
        try std.testing.expectEqual(operation.value, @intFromEnum(example.operation));
        var request: [128]u8 = undefined;
        var answer: [128]u8 = undefined;
        const number: u64 = if (example.operation == .hello) 0 else 1;
        try expectExactPayload(.{ .operation = example.operation, .kind = .request, .number = number }, shapeBytes(&request, example.request));
        const prefix = shapeBytes(&answer, "e");
        const result = shapeBytes(answer[prefix.len..], example.results);
        try expectExactPayload(.{ .operation = example.operation, .kind = .answer, .number = number }, answer[0 .. prefix.len + result.len]);
    }
}

test "RU-05 payload wire fields reject invalid tags, booleans and nonzero absent storage" {
    const expect = std.testing.expectError;
    var request: frame.Metadata = .{ .operation = .arena_get, .kind = .request, .number = 1 };
    const get = blake3_address ++ [_]u8{0} ** 17;
    try validate(request, &get);
    var bad_get = get;
    bad_get[34] = 2;
    try expect(error.Malformed, validate(request, &bad_get));
    bad_get = get;
    bad_get[1] = 0x1f;
    try expect(error.Malformed, validate(request, &bad_get));
    bad_get = get;
    bad_get[0] = 0x99;
    try expect(error.Malformed, validate(request, &bad_get));

    request.operation = .map_set;
    const leaf_prefix = [_]u8{0} ** 8 ++ [_]u8{ 1, 0, 0, 0, 'x' };
    const set = leaf_prefix ++ test_leaf;
    try validate(request, &set);
    var bad_set = set;
    bad_set[leaf_prefix.len] = 4;
    try expect(error.Malformed, validate(request, &bad_set));
    bad_set = set;
    bad_set[leaf_prefix.len + 39] = 2;
    try expect(error.Malformed, validate(request, &bad_set));

    const remove = [_]u8{2} ++ [_]u8{0} ** 47;
    try validate(request, &(leaf_prefix ++ remove));
    var answer: frame.Metadata = .{ .operation = .map_get_sealed, .kind = .answer, .number = 1 };
    const empty_error = [_]u8{0} ** 4;
    try validate(answer, &(empty_error ++ [_]u8{1} ++ test_leaf));
    try expect(error.Malformed, validate(answer, &(empty_error ++ [_]u8{1} ++ remove)));
    try expect(error.Malformed, validate(answer, &(empty_error ++ [_]u8{0} ++ test_leaf)));

    answer.operation = .arena_sealed_meta;
    const absent_meta = empty_error ++ [_]u8{0} ** 13;
    try validate(answer, &absent_meta);
    const present_meta = empty_error ++ [_]u8{1} ++ [_]u8{0} ** 8 ++ [_]u8{ 1, 0, 0, 0, 'k' };
    try validate(answer, &present_meta);
    var bad_meta = absent_meta;
    bad_meta[5] = 1;
    try expect(error.Malformed, validate(answer, &bad_meta));
    try expect(error.Malformed, validate(answer, &(absent_meta[0..13].* ++ [_]u8{ 1, 0, 0, 0, 'k' })));
    bad_meta = absent_meta;
    bad_meta[4] = 1;
    try expect(error.Malformed, validate(answer, &bad_meta));
}

test "RU-05 payload HELLO offers a version and WELCOME reserves its zero field" {
    const expect = std.testing.expectError;
    var buffer: [128]u8 = undefined;
    const hello: frame.Metadata = .{ .operation = .hello, .kind = .request, .number = 0 };
    const offer = shapeBytes(&buffer, "H");
    buffer[2] = 2;
    buffer[4] = 1;
    try validate(hello, offer);
    buffer[0] = 2;
    try expect(error.VersionUnsupported, validate(hello, offer));
    buffer[0] = 3;
    try expect(error.Malformed, validate(hello, offer));
    buffer[0] = 1;
    buffer[4] = 2;
    try expect(error.Malformed, validate(hello, offer));

    const welcome: frame.Metadata = .{ .operation = .hello, .kind = .answer, .number = 0 };
    @memset(buffer[0..4], 0);
    const results = shapeBytes(buffer[4..], "W");
    const payload = buffer[0 .. 4 + results.len];
    buffer[6] = 1;
    try expect(error.Malformed, validate(welcome, payload));
    buffer[6] = 0;
    buffer[57] = 1; // seen > newest
    try expect(error.Malformed, validate(welcome, payload));
    buffer[57] = 0;
    try validate(welcome, payload);
    buffer[payload.len - 2] += 1; // frame bytes
    try expect(error.Malformed, validate(welcome, payload));
}

test "RU-05 payload answer errors and CAS results follow code-specific layouts" {
    const expect = std.testing.expectError;
    var answer: frame.Metadata = .{ .operation = .cas_all, .kind = .answer, .number = 1, .code = 6 };
    const mismatch = [_]u8{ 1, 0, 0, 0, 'x', 15 } ++ [_]u8{0} ** 7 ++ [_]u8{1} ++ blake3_address;
    try validate(answer, &mismatch);
    try expect(error.Malformed, validate(answer, mismatch[0..5]));
    var invalid = mismatch;
    invalid[5] = 16;
    try expect(error.Malformed, validate(answer, &invalid));
    invalid = mismatch;
    invalid[13] = 0;
    try expect(error.Malformed, validate(answer, &invalid));

    answer.code = 7;
    try validate(answer, mismatch[0..5]);
    try expect(error.Malformed, validate(answer, &mismatch));
    answer.code = 0;
    try expect(error.Malformed, validate(answer, &mismatch));
    try validate(answer, &([_]u8{0} ** 47));
    try expect(error.Malformed, validate(answer, &([_]u8{0} ** 12 ++ [_]u8{1} ++ blake3_address)));

    answer.operation = .reclaim_apply;
    answer.code = 6;
    try validate(answer, mismatch[0..5]);
    try expect(error.Malformed, validate(answer, &mismatch));

    answer.code = 13;
    try expect(error.Malformed, validate(answer, mismatch[0..5]));
}

test "RU-05 payload declared sizes and bounded counts are checked before reading fields" {
    const expect = std.testing.expectError;
    var request: frame.Metadata = .{ .operation = .cas_all, .kind = .request, .number = 1 };
    try expect(error.Malformed, validate(request, &.{0}));
    try expect(error.Malformed, validate(request, &.{17}));
    var batch: [1 + 16 * 74]u8 = @splat(0);
    batch[0] = 16;
    try validate(request, &batch);

    request.operation = .arena_put;
    try expect(error.Malformed, validate(request, &.{ 0xff, 0xff, 0xff, 0xff }));
    try expect(error.Malformed, validate(request, &.{ 1, 0, 0, 16 }));
    request.operation = .arena_put_sealed;
    const sealed = [_]u8{0} ** 4 ++ [_]u8{ 255, 0, 0, 0 } ++ [_]u8{'a'} ** 255 ++ [_]u8{0} ** 8;
    try validate(request, &sealed);
    try expect(error.Malformed, validate(request, &([_]u8{0} ** 4 ++ [_]u8{ 0, 1, 0, 0 } ++ [_]u8{'a'} ** 256 ++ [_]u8{0} ** 8)));

    request.operation = .reclaim_plan;
    try expect(error.Malformed, validate(request, &.{ 1, 0, 0, 0, 1, 0, 0, 0, 0 }));
    const limit = max_reclaim_addresses * 34;
    const addresses = try std.testing.allocator.alloc(u8, 8 + limit);
    defer std.testing.allocator.free(addresses);
    std.mem.writeInt(u32, addresses[0..4], 1, .little);
    std.mem.writeInt(u32, addresses[4..8], limit, .little);
    for (0..max_reclaim_addresses) |i| @memcpy(addresses[8 + 34 * i ..][0..34], &blake3_address);
    try validate(request, addresses);
    std.mem.writeInt(u32, addresses[4..8], limit + 34, .little);
    try expect(error.Malformed, validate(request, addresses));

    const answer: frame.Metadata = .{ .operation = .bye, .kind = .answer, .number = 1, .code = 8 };
    try validate(answer, &([_]u8{ 0, 2, 0, 0 } ++ [_]u8{'x'} ** 512));
    try expect(error.Malformed, validate(answer, &([_]u8{ 1, 2, 0, 0 } ++ [_]u8{'x'} ** 513)));
}

test "RU-05 payload unknown operations have no payload grammar beyond the error envelope" {
    var metadata: frame.Metadata = .{ .operation = @enumFromInt(0x0200), .kind = .request, .number = 1 };
    try std.testing.expectError(error.UnknownOperation, validate(metadata, &.{}));
    metadata.kind = .answer;
    try std.testing.expectError(error.UnknownOperation, validate(metadata, &.{ 0, 0, 0, 0 }));
    metadata.code = 8;
    try validate(metadata, "\x10\x00\x00\x00UnknownOperation");
    try std.testing.expectError(error.Malformed, validate(metadata, "\x10\x00\x00\x00UnknownOperation\x00"));
}
