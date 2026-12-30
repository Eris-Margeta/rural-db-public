//! Bounded RUR1 framing over an existing ordered byte stream. The caller
//! supplies direction, ordering expectations, admission and negotiated mode.
const std = @import("std");
pub const frame = @import("../storage/store_frame.zig");
const legacy = @import("../storage/store_payload.zig");
pub const types = @import("../storage/transaction_types.zig");
const wire = @import("../storage/transaction_wire.zig");
const outcome = @import("../storage/transaction_outcome.zig");

const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

pub const Mode = enum { rural1, transaction_v1 };
pub const Order = union(enum) {
    unchecked,
    hello,
    above: u64,
    exact: u64,
};

pub const Admission = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, frame.Header) bool,
};

pub const ReceiveOptions = struct {
    kind: frame.Kind,
    mode: Mode = .rural1,
    max_payload: u32 = frame.max_message_payload,
    order: Order = .unchecked,
    expected_operation: ?frame.Operation = null,
    admission: ?Admission = null,
    /// Optional caller-owned payload storage. Keep it valid and untouched
    /// until the received message has been processed and released.
    payload_buffer: ?[]u8 = null,
    /// Optional refusal correlation. Reset to null for each receive. When the
    /// first RUR1 prefix identifies a usable operation and number, this holds
    /// those fields and the expected kind. Code and seen are zero.
    first_metadata: ?*?frame.Metadata = null,
};

pub const SendOptions = struct {
    mode: Mode,
    max_payload: u32 = frame.max_message_payload,
};

pub const TransactionAnswer = union(enum) {
    success: []const u8,
    refusal: []const u8,
};

pub const Transaction = union(enum) {
    none,
    request: types.Request,
    answer: TransactionAnswer,
};

pub const Message = struct {
    metadata: frame.Metadata,
    payload: []u8,
    transaction: Transaction = .none,
    allocator: Allocator,
    owns_payload: bool,
    transaction_arena: ?std.heap.ArenaAllocator = null,

    pub fn deinit(self: *Message) void {
        if (self.transaction_arena) |*region| region.deinit();
        if (self.owns_payload) self.allocator.free(self.payload);
        self.* = undefined;
    }
};

pub const RefusalReason = error{ Malformed, VersionUnsupported, UnknownOperation, RequestTooLarge, ServerMemoryFull };
pub const Refusal = struct {
    metadata: frame.Metadata,
    reason: RefusalReason,
    close_stream: bool,
};
pub const Received = union(enum) {
    message: Message,
    /// The complete message was consumed. Use its metadata to echo a refused
    /// request. The stream can continue when close_stream is false.
    refusal: Refusal,
};

fn transactionOp(mode: Mode, op: frame.Operation) ?types.Operation {
    if (mode != .transaction_v1) return null;
    return std.enums.fromInt(types.Operation, @intFromEnum(op));
}

fn checkOrder(metadata: frame.Metadata, options: ReceiveOptions) !void {
    switch (options.order) {
        .unchecked => {},
        .hello => if (metadata.operation != .hello) return error.HelloExpected,
        .above => |floor| {
            if (metadata.operation == .hello) return error.HelloExpected;
            if (metadata.number <= floor) return error.NumberOutOfOrder;
        },
        .exact => |number| {
            if (metadata.operation == .hello) return error.HelloExpected;
            if (metadata.number != number) return error.NumberOutOfOrder;
        },
    }
    if (options.expected_operation) |expected| {
        if (metadata.operation != expected) return error.Malformed;
    }
}

// Only the fixed RUR1 correlation fields are interpreted here. The full
// header decoder still decides whether the message can be accepted.
fn correlation(bytes: []const u8, kind: frame.Kind) ?frame.Metadata {
    if (bytes.len < 24 or !std.mem.eql(u8, bytes[0..4], &frame.magic) or
        bytes[6] != @intFromEnum(kind)) return null;
    const operation: frame.Operation = @enumFromInt(std.mem.readInt(u16, bytes[4..6], .little));
    const number = std.mem.readInt(u64, bytes[16..24], .little);
    if ((operation == .hello) != (number == 0)) return null;
    return .{ .operation = operation, .kind = kind, .number = number };
}

fn readHeader(reader: *Reader, kind: frame.Kind, offset: u32, first_metadata: ?*?frame.Metadata) !?frame.Header {
    var bytes: [frame.header_size]u8 = undefined;
    const count = try reader.readSliceShort(&bytes);
    if (first_metadata) |out| out.* = correlation(bytes[0..count], kind);
    if (count == 0) return null;
    if (count != bytes.len) return error.Truncated;
    return frame.decodeHeader(&bytes, kind, offset) catch |err| switch (err) {
        error.Incomplete => unreachable,
        else => |other| return other,
    };
}

fn readBody(reader: *Reader, first: frame.Header, output: ?[]u8) !void {
    var offset: u32 = 0;
    var current = first;
    while (true) {
        const end = offset + current.length;
        const part = if (output) |bytes|
            reader.readSliceAll(bytes[offset..end])
        else
            reader.discardAll(current.length);
        part catch |err| switch (err) {
            error.EndOfStream => return error.Truncated,
            else => return err,
        };
        if (end == first.total) return;
        offset = end;
        current = try readHeader(reader, first.metadata.kind, offset, null) orelse return error.Truncated;
        if (current.total != first.total or !std.meta.eql(current.metadata, first.metadata))
            return error.Malformed;
    }
}

fn refused(metadata: frame.Metadata, reason: RefusalReason) Received {
    return .{ .refusal = .{
        .metadata = metadata,
        .reason = reason,
        .close_stream = reason == error.VersionUnsupported,
    } };
}

fn checkLimit(max_payload: u32) !void {
    if (max_payload > frame.max_message_payload) return error.InvalidLimits;
}

/// Read exactly one bounded message. Null is EOF at a message boundary.
/// An error means framing or ordering failed or the stream could not be read.
/// The caller abandons that stream. Payload errors are complete refusals.
pub fn receive(a: Allocator, reader: *Reader, options: ReceiveOptions) !?Received {
    if (options.first_metadata) |out| out.* = null;
    try checkLimit(options.max_payload);
    const first = try readHeader(reader, options.kind, 0, options.first_metadata) orelse return null;
    const metadata = first.metadata;
    const op = transactionOp(options.mode, metadata.operation);
    const txn_limit: u32 = if (options.kind == .request) types.max_request else types.max_credit + 4;
    const max_payload = if (op != null)
        @min(options.max_payload, txn_limit)
    else
        options.max_payload;
    if (first.total > max_payload)
        return if (options.kind == .request) error.RequestTooLarge else error.Malformed;
    try checkOrder(metadata, options);

    if (op == null and !metadata.operation.isKnown() and
        (options.kind == .request or options.mode == .transaction_v1))
    {
        try readBody(reader, first, null);
        return refused(metadata, error.UnknownOperation);
    }
    if (options.admission) |admission| {
        if (!admission.allow(admission.context, first)) {
            try readBody(reader, first, null);
            return refused(metadata, error.ServerMemoryFull);
        }
    }

    const storage: ?[]u8 = if (options.payload_buffer) |buffer|
        (if (first.total <= buffer.len) buffer[0..first.total] else null)
    else
        (a.alloc(u8, first.total) catch null);
    const bytes = storage orelse {
        try readBody(reader, first, null);
        return refused(metadata, error.ServerMemoryFull);
    };
    var message: Message = .{
        .metadata = metadata,
        .allocator = a,
        .payload = bytes,
        .owns_payload = options.payload_buffer == null,
    };
    var transferred = false;
    defer if (!transferred) message.deinit();
    try readBody(reader, first, message.payload);

    if (op) |operation| {
        switch (options.kind) {
            .request => {
                message.transaction_arena = std.heap.ArenaAllocator.init(a);
                const request = wire.decode(message.transaction_arena.?.allocator(), message.payload) catch |err| {
                    return refused(metadata, switch (err) {
                        error.OutOfMemory => error.ServerMemoryFull,
                        error.MissingCompare => error.Malformed,
                        else => |other| other,
                    });
                };
                if (std.meta.activeTag(request) != operation) return refused(metadata, error.Malformed);
                message.transaction = .{ .request = request };
            },
            .answer => {
                const answer = parseTransactionAnswer(metadata.code, operation, message.payload) catch |err|
                    return refused(metadata, err);
                message.transaction = .{ .answer = answer };
            },
        }
    } else {
        legacy.validate(metadata, message.payload) catch |err| return refused(metadata, err);
    }
    transferred = true;
    return .{ .message = message };
}

fn checkOutgoingSize(kind: frame.Kind, max_payload: u32, length: usize) !void {
    try checkLimit(max_payload);
    if (length > max_payload)
        return if (kind == .request) error.RequestTooLarge else error.AnswerTooLarge;
}

fn writeFrames(writer: *Writer, frames: *frame.Fragmenter) !void {
    while (frames.next()) |fragment| {
        try writer.writeAll(&fragment.header);
        try writer.writeAll(fragment.payload);
    }
}

/// Validate a complete legacy message before writing. The stream owner
/// decides when to flush. A failed write can leave a partial message.
pub fn send(writer: *Writer, max_payload: u32, metadata: frame.Metadata, payload: []const u8) !void {
    try checkOutgoingSize(metadata.kind, max_payload, payload.len);
    var frames = try frame.Fragmenter.init(metadata, payload);
    try legacy.validate(metadata, payload);
    try writeFrames(writer, &frames);
}

/// Encode a typed RTX1 request after transaction capability negotiation.
/// Its RUR1 operation is derived from the canonical request.
pub fn sendTransactionRequest(
    a: Allocator,
    writer: *Writer,
    options: SendOptions,
    number: u64,
    seen: u64,
    request: types.Request,
) !void {
    if (options.mode != .transaction_v1) return error.UnknownOperation;
    try checkLimit(options.max_payload);
    const raw = try wire.encode(a, request);
    defer a.free(raw);
    try checkOutgoingSize(.request, @min(options.max_payload, types.max_request), raw.len);
    var frames = try frame.Fragmenter.init(.{
        .kind = .request,
        .operation = @enumFromInt(@intFromEnum(std.meta.activeTag(request))),
        .number = number,
        .seen = seen,
    }, raw);
    try writeFrames(writer, &frames);
}

fn validateRefusal(text: []const u8) error{Malformed}!void {
    if (text.len == 0 or text.len > legacy.max_error_text) return error.Malformed;
    // Transaction refusal text is an error name.
    if (!std.ascii.isAlphabetic(text[0]) and text[0] != '_') return error.Malformed;
    for (text[1..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_') return error.Malformed;
    }
}

fn validateSuccess(operation: types.Operation, body: []const u8) error{ Malformed, VersionUnsupported }!void {
    if (body.len >= 4 and std.mem.eql(u8, body[0..4], "RTO1")) {
        const min_outcome = 4 + 4 * @sizeOf(types.Id) + 2 * @sizeOf(u64) +
            @sizeOf(types.Digest) + @sizeOf(u32) + @sizeOf(types.Hash);
        if ((operation != .commit and operation != .resolve) or body.len < min_outcome or body.len > outcome.max_outcome)
            return error.Malformed;
        return;
    }
    const min_size: usize = switch (operation) {
        .describe => 127,
        .commit => return error.Malformed,
        .resolve => 65,
        .retire => 24,
        .watch => 17,
        .read_at => 21,
        .checkpoint => 150,
    };
    if (body.len < min_size) return error.Malformed;
    const magic = if (operation == .read_at) "RTR1" else "RTP1";
    if (!std.mem.eql(u8, body[0..4], magic)) return error.Malformed;
    if (std.mem.readInt(u16, body[4..6], .little) != types.version) return error.VersionUnsupported;
    if (std.mem.readInt(u16, body[6..8], .little) != @intFromEnum(operation)) return error.Malformed;
    switch (operation) {
        .resolve, .retire, .watch, .checkpoint => if (body.len != min_size) return error.Malformed,
        else => {},
    }
}

fn parseTransactionAnswer(code: u32, operation: types.Operation, payload: []const u8) RefusalReason!TransactionAnswer {
    var reader = legacy.Reader.init(payload);
    const text = try reader.limitedBytes(legacy.max_error_text);
    if (code != 0) {
        try validateRefusal(text);
        try reader.finish();
        return .{ .refusal = text };
    }
    if (text.len != 0) return error.Malformed;
    try validateSuccess(operation, reader.remaining);
    return .{ .success = reader.remaining };
}

/// Send an explicitly negotiated transaction response. Success carries an
/// empty error-text field followed by the dispatcher bytes. A refusal carries
/// only its error-name field. Metadata and the entire envelope are checked
/// before writing. The dispatcher owns operation-specific response semantics.
pub fn sendTransactionAnswer(
    writer: *Writer,
    options: SendOptions,
    metadata: frame.Metadata,
    answer: TransactionAnswer,
) !void {
    try checkLimit(options.max_payload);
    if (metadata.kind != .answer) return error.Malformed;
    const operation = transactionOp(options.mode, metadata.operation) orelse return error.UnknownOperation;
    var error_length: u32 = 0;
    const body = switch (answer) {
        .success => |raw| block: {
            if (metadata.code != 0) return error.Malformed;
            if (raw.len > types.max_credit) return error.AnswerTooLarge;
            try validateSuccess(operation, raw);
            break :block raw;
        },
        .refusal => |text| block: {
            if (metadata.code == 0) return error.Malformed;
            try validateRefusal(text);
            error_length = @intCast(text.len);
            break :block text;
        },
    };
    const total: u32 = @intCast(4 + body.len);
    try checkOutgoingSize(.answer, @min(options.max_payload, types.max_credit + 4), total);
    const length = @min(frame.max_frame_payload, total);
    const first = try (frame.Header{ .metadata = metadata, .total = total, .length = length }).encode(0);
    const last = if (total > length)
        try (frame.Header{ .metadata = metadata, .total = total, .length = total - length }).encode(length)
    else
        null;
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, error_length, .little);
    try writer.writeAll(&first);
    try writer.writeAll(&prefix);
    try writer.writeAll(body[0 .. length - 4]);
    if (last) |continuation| {
        try writer.writeAll(&continuation);
        try writer.writeAll(body[length - 4 ..]);
    }
}

const testing = std.testing;
const test_allocator = testing.allocator;

fn requestMetadata(op: frame.Operation, number: u64) frame.Metadata {
    return .{ .operation = op, .kind = .request, .number = number };
}

fn writeRaw(writer: *Writer, metadata: frame.Metadata, body: []const u8) !void {
    var fragments = try frame.Fragmenter.init(metadata, body);
    try writeFrames(writer, &fragments);
}

fn takeMessage(reader: *Reader, options: ReceiveOptions) !Message {
    return switch ((try receive(test_allocator, reader, options)) orelse return error.TestMissingMessage) {
        .message => |message| message,
        .refusal => |failure| failure.reason,
    };
}

fn expectRefusal(reader: *Reader, options: ReceiveOptions, metadata: frame.Metadata, reason: RefusalReason) !void {
    var result = (try receive(test_allocator, reader, options)) orelse return error.TestMissingRefusal;
    switch (result) {
        .message => |*message| {
            defer message.deinit();
            return error.TestUnexpectedMessage;
        },
        .refusal => |failure| {
            try testing.expectEqual(metadata, failure.metadata);
            try testing.expectEqual(reason, failure.reason);
            try testing.expectEqual(reason == error.VersionUnsupported, failure.close_stream);
        },
    }
}

const ShortReader = struct {
    interface: Reader,
    remaining: []const u8,

    fn init(bytes: []const u8) ShortReader {
        return .{
            .interface = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
            .remaining = bytes,
        };
    }

    fn stream(base: *Reader, writer: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *ShortReader = @fieldParentPtr("interface", base);
        if (self.remaining.len == 0) return error.EndOfStream;
        const count = try writer.write(limit.sliceConst(self.remaining[0..1]));
        self.remaining = self.remaining[count..];
        return count;
    }
};

test "transaction frame short reads preserve message boundaries and caller ordering" {
    var bytes: [128]u8 = undefined;
    var writer = Writer.fixed(&bytes);
    const put = requestMetadata(.arena_put, 7);
    const bye = requestMetadata(.bye, 8);
    try send(&writer, 128, put, "\x01\x00\x00\x00z");
    try send(&writer, 128, bye, "");
    var short = ShortReader.init(writer.buffered());

    var first = try takeMessage(&short.interface, .{ .kind = .request, .order = .{ .above = 6 } });
    defer first.deinit();
    try testing.expectEqual(put, first.metadata);
    try testing.expectEqualStrings("\x01\x00\x00\x00z", first.payload);
    var second = try takeMessage(&short.interface, .{ .kind = .request, .order = .{ .exact = 8 } });
    defer second.deinit();
    try testing.expectEqual(bye, second.metadata);
    try testing.expectEqual(null, try receive(test_allocator, &short.interface, .{ .kind = .request }));

    var reader = Reader.fixed(writer.buffered());
    try testing.expectError(error.HelloExpected, receive(test_allocator, &reader, .{ .kind = .request, .order = .hello }));
    reader = Reader.fixed(writer.buffered());
    try testing.expectError(error.NumberOutOfOrder, receive(test_allocator, &reader, .{ .kind = .request, .order = .{ .exact = 8 } }));
    reader = Reader.fixed(writer.buffered());
    try testing.expectError(error.NumberOutOfOrder, receive(test_allocator, &reader, .{ .kind = .request, .order = .{ .above = 7 } }));
}

test "transaction frame legacy fragment limits, corruption and truncated input" {
    const size = frame.max_frame_payload + 1;
    const payload = try test_allocator.alloc(u8, size);
    defer test_allocator.free(payload);
    @memset(payload, 0x5a);
    std.mem.writeInt(u32, payload[0..4], size - 4, .little);
    const bytes = try test_allocator.alloc(u8, size + frame.header_size * 2);
    defer test_allocator.free(bytes);
    var writer = Writer.fixed(bytes);
    const metadata = requestMetadata(.arena_put, 1);
    try send(&writer, size, metadata, payload);

    var reader = Reader.fixed(writer.buffered());
    var message = try takeMessage(&reader, .{ .kind = .request, .max_payload = size });
    defer message.deinit();
    try testing.expectEqual(metadata, message.metadata);
    try testing.expectEqualSlices(u8, payload, message.payload);

    for ([_]usize{ 1, frame.header_size, frame.header_size + frame.max_frame_payload, bytes.len - 1 }) |length| {
        reader = Reader.fixed(bytes[0..length]);
        try testing.expectError(error.Truncated, receive(test_allocator, &reader, .{ .kind = .request, .max_payload = size }));
    }

    reader = Reader.fixed(bytes[0..frame.header_size]);
    try testing.expectError(error.RequestTooLarge, receive(testing.failing_allocator, &reader, .{
        .kind = .request,
        .max_payload = size - 1,
    }));
    try testing.expectEqual(frame.header_size, reader.seek);

    const continuation = frame.header_size + frame.max_frame_payload;
    bytes[continuation + 16] += 1;
    reader = Reader.fixed(bytes);
    try testing.expectError(error.Malformed, receive(test_allocator, &reader, .{ .kind = .request }));
}

test "transaction frame refused payloads consume the full body without hiding later requests" {
    const Gate = struct {
        fn allow(_: *anyopaque, header: frame.Header) bool {
            return header.metadata.number != 1;
        }
    };
    var bytes: [256]u8 = undefined;
    var writer = Writer.fixed(&bytes);
    const denied = requestMetadata(.arena_put, 1);
    const unknown = requestMetadata(@enumFromInt(0x0200), 2);
    const malformed = requestMetadata(.bye, 3);
    const ok = requestMetadata(.bye, 4);
    try send(&writer, 128, denied, "\x01\x00\x00\x00z");
    try writeRaw(&writer, unknown, "opaque future payload");
    try writeRaw(&writer, malformed, "trailing bytes");
    try send(&writer, 128, ok, "");

    var reader = Reader.fixed(writer.buffered());
    var marker: u8 = 0;
    try expectRefusal(&reader, .{
        .kind = .request,
        .admission = .{ .context = &marker, .allow = Gate.allow },
    }, denied, error.ServerMemoryFull);
    try expectRefusal(&reader, .{ .kind = .request }, unknown, error.UnknownOperation);
    try expectRefusal(&reader, .{ .kind = .request }, malformed, error.Malformed);
    var last = try takeMessage(&reader, .{ .kind = .request, .order = .{ .exact = 4 } });
    defer last.deinit();
    try testing.expectEqual(ok, last.metadata);

    reader = Reader.fixed(writer.buffered());
    const oom = (try receive(testing.failing_allocator, &reader, .{ .kind = .request })).?;
    try testing.expectEqual(error.ServerMemoryFull, oom.refusal.reason);
    try expectRefusal(&reader, .{ .kind = .request }, unknown, error.UnknownOperation);
}

test "transaction frame validates before emitting a legacy answer" {
    var bytes: [64]u8 = undefined;
    var writer = Writer.fixed(&bytes);
    const metadata: frame.Metadata = .{ .kind = .answer, .operation = .arena_get, .number = 1 };
    const response = "\x00\x00\x00\x00\x01\x00\x00\x00z";
    try testing.expectError(error.AnswerTooLarge, send(&writer, 8, metadata, response));
    try testing.expectError(error.Malformed, send(&writer, 9, metadata, response[0..8]));
    try testing.expectEqual(0, writer.buffered().len);
    try send(&writer, 9, metadata, response);

    var reader = Reader.fixed(writer.buffered());
    try testing.expectError(error.Malformed, receive(test_allocator, &reader, .{ .kind = .answer, .max_payload = 8 }));
    reader = Reader.fixed(writer.buffered());
    try testing.expectError(error.Malformed, receive(test_allocator, &reader, .{ .kind = .answer, .expected_operation = .arena_has }));
    reader = Reader.fixed(writer.buffered());
    var accepted = try takeMessage(&reader, .{ .kind = .answer, .order = .{ .exact = 1 }, .expected_operation = .arena_get });
    defer accepted.deinit();
    try testing.expectEqualStrings(response, accepted.payload);
}

const test_send: SendOptions = .{ .mode = .transaction_v1 };
const test_scope: types.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };

test "transaction frame only negotiates typed RTX1 requests explicitly and checks the inner opcode" {
    var bytes: [256]u8 = undefined;
    var writer = Writer.fixed(&bytes);
    const request: types.Request = .{ .describe = .{ .scope = test_scope, .required = &.{"grants"} } };
    try testing.expectError(error.UnknownOperation, sendTransactionRequest(test_allocator, &writer, .{ .mode = .rural1 }, 1, 0, request));
    try testing.expectEqual(0, writer.buffered().len);
    try sendTransactionRequest(test_allocator, &writer, test_send, 1, 0, request);
    const metadata = requestMetadata(@enumFromInt(@intFromEnum(types.Operation.describe)), 1);

    var reader = Reader.fixed(writer.buffered());
    try expectRefusal(&reader, .{ .kind = .request }, metadata, error.UnknownOperation);
    reader = Reader.fixed(writer.buffered());
    var accepted = try takeMessage(&reader, .{ .kind = .request, .mode = .transaction_v1 });
    defer accepted.deinit();
    try testing.expectEqualDeep(request, accepted.transaction.request);
    var failing = testing.FailingAllocator.init(test_allocator, .{ .fail_index = 1 });
    reader = Reader.fixed(writer.buffered());
    const oom = (try receive(failing.allocator(), &reader, .{ .kind = .request, .mode = .transaction_v1 })).?;
    try testing.expectEqual(error.ServerMemoryFull, oom.refusal.reason);

    bytes[frame.header_size + 6] = 3;
    reader = Reader.fixed(writer.buffered());
    try expectRefusal(&reader, .{ .kind = .request, .mode = .transaction_v1 }, metadata, error.Malformed);
    bytes[frame.header_size + 6] = 0;
    const different: frame.Operation = @enumFromInt(@intFromEnum(types.Operation.retire));
    bytes[4] = @truncate(@intFromEnum(different));
    reader = Reader.fixed(writer.buffered());
    try expectRefusal(&reader, .{ .kind = .request, .mode = .transaction_v1 }, requestMetadata(different, 1), error.Malformed);
}

test "transaction frame validates negotiated answer envelopes and refusal names" {
    const watch_raw = "RTP1\x01\x00\x04\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00";
    const watch: frame.Metadata = .{ .kind = .answer, .operation = @enumFromInt(@intFromEnum(types.Operation.watch)), .number = 1 };
    var bytes: [256]u8 = undefined;
    var writer = Writer.fixed(&bytes);
    try sendTransactionAnswer(&writer, test_send, watch, .{ .success = watch_raw });
    var denied = watch;
    denied.code = 12;
    denied.number = 2;
    try sendTransactionAnswer(&writer, test_send, denied, .{ .refusal = @errorName(error.OutcomeUnknown) });

    var reader = Reader.fixed(writer.buffered());
    const options: ReceiveOptions = .{ .kind = .answer, .mode = .transaction_v1 };
    var success = try takeMessage(&reader, options);
    defer success.deinit();
    try testing.expectEqualStrings(watch_raw, success.transaction.answer.success);
    try testing.expectEqualStrings("\x00\x00\x00\x00" ++ watch_raw, success.payload);
    var failure = try takeMessage(&reader, options);
    defer failure.deinit();
    try testing.expectEqualStrings("OutcomeUnknown", failure.transaction.answer.refusal);
    try testing.expectEqualStrings("\x0e\x00\x00\x00OutcomeUnknown", failure.payload);

    writer = Writer.fixed(&bytes);
    try testing.expectError(error.Malformed, sendTransactionAnswer(&writer, test_send, denied, .{ .refusal = "" }));
    try testing.expectError(error.Malformed, sendTransactionAnswer(&writer, test_send, denied, .{ .refusal = "Bad\x00Name" }));
    try testing.expectError(error.Malformed, sendTransactionAnswer(&writer, test_send, watch, .{ .refusal = "OutcomeUnknown" }));
    try testing.expectError(error.AnswerTooLarge, sendTransactionAnswer(&writer, .{ .mode = .transaction_v1, .max_payload = 20 }, watch, .{ .success = watch_raw }));
    try testing.expectEqual(0, writer.buffered().len);

    try writeRaw(&writer, watch, "\x00\x00\x00\x00RTP1\x02\x00\x04\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00");
    try writeRaw(&writer, watch, "\x00\x00\x00\x00RTP1\x01\x00\x03\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00");
    try writeRaw(&writer, denied, "\x03\x00\x00\x00Badtrailing");
    reader = Reader.fixed(writer.buffered());
    try expectRefusal(&reader, options, watch, error.VersionUnsupported);
    try expectRefusal(&reader, options, watch, error.Malformed);
    try expectRefusal(&reader, options, denied, error.Malformed);
}

test "transaction frame permits RTO1 for commit and resolve only" {
    const request: types.Commit = .{
        .scope = test_scope,
        .client = @splat(4),
        .serial = 1,
        .epoch = 7,
        .reply = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(5)),
    };
    const raw = try outcome.encode(test_allocator, request, @splat(6), 1);
    defer test_allocator.free(raw);
    var bytes: [512]u8 = undefined;
    var writer = Writer.fixed(&bytes);

    var metadata: frame.Metadata = .{ .kind = .answer, .operation = @enumFromInt(@intFromEnum(types.Operation.commit)), .number = 1 };
    try sendTransactionAnswer(&writer, test_send, metadata, .{ .success = raw });
    metadata.operation = @enumFromInt(@intFromEnum(types.Operation.resolve));
    metadata.number = 2;
    try sendTransactionAnswer(&writer, test_send, metadata, .{ .success = raw });
    metadata.operation = @enumFromInt(@intFromEnum(types.Operation.watch));
    try testing.expectError(error.Malformed, sendTransactionAnswer(&writer, test_send, metadata, .{ .success = raw }));

    var reader = Reader.fixed(writer.buffered());
    const options: ReceiveOptions = .{ .kind = .answer, .mode = .transaction_v1 };
    var committed = try takeMessage(&reader, options);
    defer committed.deinit();
    var resolved = try takeMessage(&reader, options);
    defer resolved.deinit();
    try testing.expectEqualStrings(raw, committed.transaction.answer.success);
    try testing.expectEqualStrings(raw, resolved.transaction.answer.success);
}

test "transaction frame accepts a credit-sized transaction answer split by its envelope" {
    const raw = try test_allocator.alloc(u8, types.max_credit);
    defer test_allocator.free(raw);
    // Construct an exact-credit ReadAt payload with ordered keys, zero address
    // tags and no continuation.
    const overhead = 4 + 8 + 1;
    const fixed = 21;
    const count = std.math.divCeil(usize, raw.len - fixed, types.max_key + overhead) catch unreachable;
    @memset(raw, 0);
    raw[0..8].* = "RTR1\x01\x00\x05\x01".*;
    std.mem.writeInt(u32, raw[16..20], @intCast(count), .little);
    var offset: usize = 20;
    for (0..count) |index| {
        const key_len = @min(types.max_key, raw.len - 1 - offset - overhead);
        std.mem.writeInt(u32, raw[offset..][0..4], @intCast(key_len), .little);
        std.mem.writeInt(u16, raw[offset + 4 ..][0..2], @intCast(index), .big);
        offset += overhead + key_len;
    }
    try testing.expectEqual(raw.len - 1, offset);

    const bytes = try test_allocator.alloc(u8, raw.len + 4 + frame.header_size * 2);
    defer test_allocator.free(bytes);
    var writer = Writer.fixed(bytes);
    const metadata: frame.Metadata = .{ .kind = .answer, .operation = @enumFromInt(@intFromEnum(types.Operation.read_at)), .number = 1 };
    try sendTransactionAnswer(&writer, test_send, metadata, .{ .success = raw });
    try testing.expectEqual(bytes.len, writer.buffered().len);
    var reader = Reader.fixed(bytes);
    var message = try takeMessage(&reader, .{ .kind = .answer, .mode = .transaction_v1 });
    defer message.deinit();
    try testing.expectEqualSlices(u8, raw, message.transaction.answer.success);
}

test "transaction frame reuses caller buffers and refuses a body that exceeds that storage" {
    const put = requestMetadata(.arena_put, 1);
    var bytes: [128]u8 = undefined;
    var writer = Writer.fixed(&bytes);
    try send(&writer, 128, put, "\x01\x00\x00\x00z");
    try send(&writer, 128, requestMetadata(.bye, 2), "");
    var reader = Reader.fixed(writer.buffered());

    var storage: [5]u8 = undefined;
    var result = (try receive(testing.failing_allocator, &reader, .{ .kind = .request, .payload_buffer = &storage })).?;
    try testing.expectEqual(storage[0..].ptr, result.message.payload.ptr);
    try testing.expectEqualStrings("\x01\x00\x00\x00z", result.message.payload);
    result.message.deinit();

    reader = Reader.fixed(writer.buffered());
    try expectRefusal(&reader, .{ .kind = .request, .payload_buffer = storage[0..4] }, put, error.ServerMemoryFull);
    var message = try takeMessage(&reader, .{ .kind = .request, .order = .{ .exact = 2 } });
    defer message.deinit();
    try testing.expectEqual(frame.Operation.bye, message.metadata.operation);
}

test "transaction frame checks negotiated transaction limits and unregistered answer opcodes" {
    const txn_op: frame.Operation = @enumFromInt(@intFromEnum(types.Operation.describe));
    const header = try (frame.Header{
        .metadata = requestMetadata(txn_op, 1),
        .total = types.max_request + 1,
        .length = frame.max_frame_payload,
    }).encode(0);
    var reader = Reader.fixed(&header);
    try testing.expectError(error.RequestTooLarge, receive(testing.failing_allocator, &reader, .{ .kind = .request, .mode = .transaction_v1 }));

    const unknown: frame.Metadata = .{ .kind = .answer, .operation = @enumFromInt(0x0107), .number = 1, .code = 8 };
    var bytes: [128]u8 = undefined;
    var writer = Writer.fixed(&bytes);
    try send(&writer, 128, unknown, "\x10\x00\x00\x00UnknownOperation");
    reader = Reader.fixed(writer.buffered());
    try expectRefusal(&reader, .{ .kind = .answer, .mode = .transaction_v1 }, unknown, error.UnknownOperation);
}

test "transaction legacy framing echoes oversized first headers with a safe reply number" {
    const wanted: frame.Metadata = .{ .kind = .request, .operation = .arena_put, .number = 7 };
    var requested = wanted;
    requested.seen = 6;
    const ordinary = try (frame.Header{
        .metadata = requested,
        .length = frame.max_frame_payload,
        .total = frame.max_frame_payload,
    }).encode(0);

    var oversized = ordinary;
    std.mem.writeInt(u32, oversized[32..36], frame.max_message_payload + 1, .little);
    var echo: ?frame.Metadata = null;
    for ([_][frame.header_size]u8{ ordinary, oversized }) |bytes| {
        var reader = Reader.fixed(&bytes);
        try testing.expectError(error.RequestTooLarge, receive(testing.failing_allocator, &reader, .{
            .kind = .request,
            .max_payload = 128,
            .first_metadata = &echo,
        }));
        try testing.expectEqual(frame.header_size, reader.seek);
        try testing.expectEqual(wanted, echo.?);

        var answer: [128]u8 = undefined;
        var writer = Writer.fixed(&answer);
        const metadata: frame.Metadata = .{
            .kind = .answer,
            .operation = echo.?.operation,
            .number = echo.?.number,
            .code = 7,
        };
        try send(&writer, answer.len, metadata, "\x0f\x00\x00\x00RequestTooLarge");
        var response = Reader.fixed(writer.buffered());
        var message = try takeMessage(&response, .{ .kind = .answer, .order = .{ .exact = 7 } });
        defer message.deinit();
        try testing.expectEqual(metadata, message.metadata);
    }
}

test "transaction legacy framing preserves first correlation across a broken continuation" {
    const total = frame.max_frame_payload + 1;
    const number = 71;
    const meta: frame.Metadata = .{ .kind = .request, .operation = .arena_put, .number = number, .seen = number - 1 };
    const first = try (frame.Header{
        .metadata = meta,
        .length = frame.max_frame_payload,
        .total = total,
    }).encode(0);
    const continuation = try (frame.Header{
        .metadata = .{ .kind = .request, .operation = .arena_get, .number = number + 1 },
        .length = 1,
        .total = total,
    }).encode(frame.max_frame_payload);
    const offset = frame.header_size + frame.max_frame_payload;
    const bytes = try test_allocator.alloc(u8, offset + frame.header_size);
    defer test_allocator.free(bytes);
    @memcpy(bytes[0..frame.header_size], &first);
    @memset(bytes[frame.header_size..offset], 0);
    @memcpy(bytes[offset..], &continuation);

    var echo: ?frame.Metadata = null;
    var reader = Reader.fixed(bytes);
    try testing.expectError(error.Malformed, receive(test_allocator, &reader, .{ .kind = .request, .first_metadata = &echo }));
    const wanted: frame.Metadata = .{ .kind = .request, .operation = .arena_put, .number = number };
    try testing.expectEqual(wanted, echo.?);

    reader = Reader.fixed(bytes[0 .. offset + 24]);
    try testing.expectError(error.Truncated, receive(test_allocator, &reader, .{ .kind = .request, .first_metadata = &echo }));
    try testing.expectEqual(wanted, echo.?);
}

test "transaction legacy framing resets correlation and rejects unusable prefixes" {
    const meta: frame.Metadata = .{ .kind = .request, .operation = .bye, .number = 4 };
    const base = try (frame.Header{ .metadata = meta, .length = 0, .total = 0 }).encode(0);
    var echo: ?frame.Metadata = meta;
    const options: ReceiveOptions = .{ .kind = .request, .first_metadata = &echo };
    var reader = Reader.fixed("");
    try testing.expectEqual(null, try receive(test_allocator, &reader, options));
    try testing.expectEqual(null, echo);

    reader = Reader.fixed(base[0..23]);
    try testing.expectError(error.Truncated, receive(test_allocator, &reader, options));
    try testing.expectEqual(null, echo);
    reader = Reader.fixed(base[0..24]);
    try testing.expectError(error.Truncated, receive(test_allocator, &reader, options));
    try testing.expectEqual(meta, echo.?);

    var bad = base;
    bad[3] = '2';
    reader = Reader.fixed(&bad);
    try testing.expectError(error.VersionUnsupported, receive(test_allocator, &reader, options));
    try testing.expectEqual(null, echo);
    bad = base;
    bad[6] = @intFromEnum(frame.Kind.answer);
    reader = Reader.fixed(&bad);
    try testing.expectError(error.Malformed, receive(test_allocator, &reader, options));
    try testing.expectEqual(null, echo);
    bad = base;
    std.mem.writeInt(u64, bad[16..24], 0, .little);
    reader = Reader.fixed(&bad);
    try testing.expectError(error.Malformed, receive(test_allocator, &reader, options));
    try testing.expectEqual(null, echo);
    bad = base;
    bad[24] = 4; // Invalid seen cannot poison the echoed answer header.
    reader = Reader.fixed(&bad);
    try testing.expectError(error.Malformed, receive(test_allocator, &reader, options));
    try testing.expectEqual(meta, echo.?);
}
