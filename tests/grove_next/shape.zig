const std = @import("std");
const s = @import("subject");
const a = std.testing.allocator;
const t = std.testing;
const uint: s.Type = .u64;
const text: s.Type = .text;
const addr: s.Type = .addr;
const boolean: s.Type = .boolean;
const byte_type: s.Type = .bytes;
const optional_text: s.Type = .{ .opt = &text };
const ex1: s.Type = .{ .record = &.{ .{ .name = "age", .type = .u64 }, .{ .name = "name", .type = .text } } };
const ex2: s.Type = .{ .record = &.{ .{ .name = "email", .type = .{ .opt = &text } }, .{ .name = "id", .type = .u64 } } };
const ex3: s.Type = .{ .record = &.{.{ .name = "xs", .type = .{ .list = &uint } }} };
const ex4: s.Type = .{ .record = &.{.{ .name = "tags", .type = .{ .map = .{ .key = &text, .value = &uint } } }} };
const ex5: s.Type = .{ .record = &.{ .{ .name = "blob", .type = .addr }, .{ .name = "size", .type = .u64 } } };
const ex6: s.Type = .{ .record = &.{ .{ .name = "from", .type = .addr }, .{ .name = "note", .type = .text }, .{ .name = "to", .type = .addr }, .{ .name = "transform", .type = .{ .opt = &addr } } } };
const examples = [_]s.Type{ ex1, ex2, ex3, ex4, ex5, ex6 };
const shape_hex = [_][]const u8{
    "010b02000361676502046e616d6506",
    "010b020005656d61696c080602696402",
    "010b01000278730902",
    "010b010004746167730a0602",
    "010b020004626c6f62070473697a6502",
    "010b04000466726f6d07046e6f74650602746f07097472616e73666f726d0807",
};
fn unhex(hex: []const u8) ![]u8 {
    const out = try a.alloc(u8, hex.len / 2);
    errdefer a.free(out);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}
fn expectHex(hex: []const u8, bytes: []const u8) !void {
    const expected = try unhex(hex);
    defer a.free(expected);
    try t.expectEqualSlices(u8, expected, bytes);
}
fn fixture(shape: s.Type, value: s.Value, hex: []const u8) !void {
    const bytes = try s.encodeRecord(a, shape, value);
    defer a.free(bytes);
    try expectHex(hex, bytes);
    const view = try s.decodeRecord(shape, bytes, .{});
    try expectValue(value, view);
}
fn expectValue(value: s.Value, view: s.View) anyerror!void {
    switch (value) {
        .boolean => |x| try t.expectEqual(x, try view.boolean()),
        .u64 => |x| try t.expectEqual(x, try view.unsigned()),
        .i64 => |x| try t.expectEqual(x, try view.signed()),
        .f64 => |x| {
            const got = try view.float();
            if (std.math.isNan(x)) try t.expect(std.math.isNan(got)) else try t.expectEqual(@as(u64, @bitCast(x)), @as(u64, @bitCast(got)));
        },
        .bytes, .text => |x| try t.expectEqualSlices(u8, x, try view.raw()),
        .addr => |x| try t.expectEqualSlices(u8, &x, &(try view.address())),
        .opt => |x| {
            const got = try view.optional();
            if (x) |v| {
                try t.expect(got != null);
                try expectValue(v.*, got.?);
            } else try t.expect(got == null);
        },
        .record => |xs| {
            try t.expectEqual(xs.len, view.type.record.len);
            for (xs, view.type.record) |v, f| try expectValue(v, (try view.field(f.name)).?);
        },
        .list => |xs| {
            try t.expectEqual(xs.len, try view.count());
            for (xs, 0..) |v, i| try expectValue(v, try view.element(i));
        },
        .map => |xs| {
            try t.expectEqual(xs.len, try view.count());
            for (xs, 0..) |v, i| {
                const e = try view.entry(i);
                try expectValue(v.key, e.key);
                try expectValue(v.value, e.value);
            }
        },
        .one_of => |v| {
            const variant = try view.variant();
            try t.expectEqual(v.index, variant.index);
            try expectValue(v.value.*, variant.value);
        },
        .any => |v| try expectValue(v.value.*, try view.dynamic()),
    }
}

// Independent Python hashlib SHA-256 fixtures; see result for provenance.
const address_hex = [_][]const u8{
    "1220e0e99876e3fbaf9c042275d45c6c253e202f44aa2c9c2ac2fc2dbcd0370e372f0000",
    "1220327444139de4a60850fac331908c259a5d38933d7ce36f715245022eb775ed650000",
    "12206c0dcd895a76d3d4565f9dc2d9b6f32238dba1e8c38a6880d6652d92a2bb841b0000",
    "12202544a63f2e22b2011ea19cadda18c47fb4f4e10ee044d6b20b3b798a75f1b0c50000",
    "122022b06274bd514de1b39bea8f232225af45f22037b3ebbc2ea0ba17cbd13c719b0000",
    "122016b19b6a496c3428b43e9810282d8fcf93681e35fdb7a530bc5c0a79ad1670f30000",
};
const record_hex = [_][]const u8{
    "2900000000000000100000000400000052756e65",
    "00000000000000000700000000000000",
    "10000000030000000700000000000000614062",
    "0800000018000000020000000000000001000000000000000200000000000000",
    "080000002a000000020000000000000030000000010000000100000000000000310000000100000002000000000000006162",
    "1e20af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f32620000000000000010000000000000",
    "1220e0e99876e3fbaf9c042275d45c6c253e202f44aa2c9c2ac2fc2dbcd0370e372f00000000000060000000020000001220327444139de4a60850fac331908c259a5d38933d7ce36f715245022eb775ed650000000000006800000024000000763200000000000012206c0dcd895a76d3d4565f9dc2d9b6f32238dba1e8c38a6880d6652d92a2bb841b0000",
};

fn pinnedAddress(index: usize) !s.Address {
    const bytes = try unhex(address_hex[index]);
    defer a.free(bytes);
    return bytes[0..36].*;
}
test "six normative shape payloads and independent SHA-256 addresses" {
    try expectHex(address_hex[5], &s.lineage_shape_address);
    for (examples, shape_hex, address_hex) |shape, hex, hash| {
        const bytes = try s.encodeShape(a, shape);
        defer a.free(bytes);
        try expectHex(hex, bytes);
        var decoded = try s.decodeShape(a, bytes);
        defer decoded.deinit();
        const again = try s.encodeShape(a, decoded.type);
        defer a.free(again);
        try t.expectEqualSlices(u8, bytes, again);
        try expectHex(hash, &(try s.shapeAddress(a, shape)));
        try expectHex(hash, &(try s.payloadAddress(a, bytes)));
    }
}
test "seven exact record vectors from six normative examples" {
    try fixture(ex1, .{ .record = &.{ .{ .u64 = 41 }, .{ .text = "Rune" } } }, record_hex[0]);
    try fixture(ex2, .{ .record = &.{ .{ .opt = null }, .{ .u64 = 7 } } }, record_hex[1]);
    const email: s.Value = .{ .text = "a@b" };
    try fixture(ex2, .{ .record = &.{ .{ .opt = &email }, .{ .u64 = 7 } } }, record_hex[2]);
    try fixture(ex3, .{ .record = &.{.{ .list = &.{ .{ .u64 = 1 }, .{ .u64 = 2 } } }} }, record_hex[3]);
    try fixture(ex4, .{ .record = &.{.{ .map = &.{ .{ .key = .{ .text = "a" }, .value = .{ .u64 = 1 } }, .{ .key = .{ .text = "b" }, .value = .{ .u64 = 2 } } } }} }, record_hex[4]);
    var blob: s.Address = .{0} ** 36;
    blob[0] = 0x1e;
    blob[1] = 32;
    std.crypto.hash.Blake3.hash("", blob[2..34], .{});
    try fixture(ex5, .{ .record = &.{ .{ .addr = blob }, .{ .u64 = 4096 } } }, record_hex[5]);
    const transform: s.Value = .{ .addr = try pinnedAddress(2) };
    try fixture(ex6, .{ .record = &.{ .{ .addr = try pinnedAddress(0) }, .{ .text = "v2" }, .{ .addr = try pinnedAddress(1) }, .{ .opt = &transform } } }, record_hex[6]);
    try t.expectEqual(@as(usize, 16), try s.headSize(ex1));
    try t.expectEqual(@as(usize, 48), try s.headSize(ex5));
    try t.expectEqual(@as(usize, 96), try s.headSize(ex6));
}

const Generator = struct {
    alloc: std.mem.Allocator,
    random: std.Random,
    fn node(self: Generator, ty: s.Type) !*const s.Type {
        const p = try self.alloc.create(s.Type);
        p.* = ty;
        return p;
    }
    fn shape(self: Generator, depth: usize) anyerror!s.Type {
        const choice = self.random.uintLessThan(u8, if (depth == 0) 7 else 13);
        return switch (choice) {
            0 => .boolean,
            1 => .u64,
            2 => .i64,
            3 => .f64,
            4 => .bytes,
            5 => .text,
            6 => .addr,
            7 => blk: {
                var child = try self.shape(depth - 1);
                if (child == .opt) child = .u64;
                break :blk .{ .opt = try self.node(child) };
            },
            8 => .{ .list = try self.node(try self.shape(depth - 1)) },
            9 => blk: {
                const keys = [_]s.Type{ .boolean, .u64, .i64, .bytes, .text, .addr };
                break :blk .{ .map = .{ .key = try self.node(keys[self.random.uintLessThan(usize, keys.len)]), .value = try self.node(try self.shape(depth - 1)) } };
            },
            10, 11, 12 => blk: {
                const fields = try self.alloc.alloc(s.Field, 1 + self.random.uintLessThan(usize, 4));
                for (fields, 0..) |*f, i| f.* = .{ .name = try std.fmt.allocPrint(self.alloc, "f{d}", .{i}), .type = try self.shape(depth - 1) };
                break :blk if (choice == 12) .{ .one_of = fields } else .{ .record = fields };
            },
            else => unreachable,
        };
    }
    fn address(self: Generator) s.Address {
        var out: s.Address = .{0} ** 36;
        out[0] = if (self.random.boolean()) 0x12 else 0x1e;
        out[1] = 32;
        self.random.bytes(out[2..34]);
        return out;
    }
    fn key(self: Generator, ty: s.Type, index: usize) !s.Value {
        return switch (ty) {
            .boolean => .{ .boolean = index != 0 },
            .u64 => .{ .u64 = index },
            .i64 => .{ .i64 = @intCast(index) },
            .bytes => .{ .bytes = try std.fmt.allocPrint(self.alloc, "k{d}", .{index}) },
            .text => .{ .text = try std.fmt.allocPrint(self.alloc, "k{d}", .{index}) },
            .addr => blk: {
                var out: s.Address = .{0} ** 36;
                out[0] = 0x12;
                out[1] = 32;
                out[2] = @intCast(index);
                break :blk .{ .addr = out };
            },
            else => unreachable,
        };
    }
    fn value(self: Generator, ty: s.Type) anyerror!s.Value {
        return switch (ty) {
            .boolean => .{ .boolean = self.random.boolean() },
            .u64 => .{ .u64 = self.random.int(u64) },
            .i64 => .{ .i64 = self.random.int(i64) },
            .f64 => .{ .f64 = @bitCast(self.random.int(u64)) },
            .addr => .{ .addr = self.address() },
            .bytes => blk: {
                const bytes = try self.alloc.alloc(u8, self.random.uintLessThan(usize, 24));
                self.random.bytes(bytes);
                break :blk .{ .bytes = bytes };
            },
            .text => blk: {
                const texts = [_][]const u8{ "", "Rune", "\xc3\xa9", "\xea\xb0\x80", "a\xcc\x95", "\xf0\x9f\x8c\xb2" };
                break :blk .{ .text = texts[self.random.uintLessThan(usize, texts.len)] };
            },
            .opt => |child| blk: {
                if (self.random.boolean()) break :blk .{ .opt = null };
                const v = try self.alloc.create(s.Value);
                v.* = try self.value(child.*);
                break :blk .{ .opt = v };
            },
            .list => |child| blk: {
                const values = try self.alloc.alloc(s.Value, self.random.uintLessThan(usize, 4));
                for (values) |*v| v.* = try self.value(child.*);
                break :blk .{ .list = values };
            },
            .map => |m| blk: {
                const values = try self.alloc.alloc(s.Entry, self.random.uintLessThan(usize, if (m.key.* == .boolean) 3 else 4));
                for (values, 0..) |*v, i| v.* = .{ .key = try self.key(m.key.*, i), .value = try self.value(m.value.*) };
                break :blk .{ .map = values };
            },
            .record => |fields| blk: {
                const values = try self.alloc.alloc(s.Value, fields.len);
                for (fields, values) |f, *v| v.* = try self.value(f.type);
                break :blk .{ .record = values };
            },
            .one_of => |fields| blk: {
                const index = self.random.uintLessThan(u16, @intCast(fields.len));
                const v = try self.alloc.create(s.Value);
                v.* = try self.value(fields[index].type);
                break :blk .{ .one_of = .{ .index = index, .value = v } };
            },
            else => unreachable,
        };
    }
};

// Reconstruct semantic values using public borrowed accessors, then re-encode.
fn materialize(alloc: std.mem.Allocator, v: s.View) anyerror!s.Value {
    return switch (v.type) {
        .boolean => .{ .boolean = try v.boolean() },
        .u64 => .{ .u64 = try v.unsigned() },
        .i64 => .{ .i64 = try v.signed() },
        .f64 => .{ .f64 = try v.float() },
        .bytes => .{ .bytes = try v.raw() },
        .text => .{ .text = try v.raw() },
        .addr => .{ .addr = try v.address() },
        .opt => blk: {
            const child = try v.optional();
            if (child == null) break :blk .{ .opt = null };
            const out = try alloc.create(s.Value);
            out.* = try materialize(alloc, child.?);
            break :blk .{ .opt = out };
        },
        .list => blk: {
            const out = try alloc.alloc(s.Value, try v.count());
            for (out, 0..) |*x, i| x.* = try materialize(alloc, try v.element(i));
            break :blk .{ .list = out };
        },
        .map => blk: {
            const out = try alloc.alloc(s.Entry, try v.count());
            for (out, 0..) |*x, i| {
                const e = try v.entry(i);
                x.* = .{ .key = try materialize(alloc, e.key), .value = try materialize(alloc, e.value) };
            }
            break :blk .{ .map = out };
        },
        .record => |fs| blk: {
            const out = try alloc.alloc(s.Value, fs.len);
            for (out, fs) |*x, f| x.* = try materialize(alloc, (try v.field(f.name)).?);
            break :blk .{ .record = out };
        },
        .one_of => blk: {
            const child = try v.variant();
            const out = try alloc.create(s.Value);
            out.* = try materialize(alloc, child.value);
            break :blk .{ .one_of = .{ .index = child.index, .value = out } };
        },
        .any => blk: {
            const child = try v.dynamic();
            const ty = try alloc.create(s.Type);
            ty.* = child.type;
            const out = try alloc.create(s.Value);
            out.* = try materialize(alloc, child);
            break :blk .{ .any = .{ .shape = ty, .value = out } };
        },
        .ref => unreachable,
    };
}

test "5000 seeded random shapes and records; 5000 shape plus 5000 record single-byte mutations" {
    var prng = std.Random.DefaultPrng.init(0x5253483100042026);
    var accepted_shapes: usize = 0;
    var accepted_records: usize = 0;
    for (0..5000) |_| {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const gen = Generator{ .alloc = arena.allocator(), .random = prng.random() };
        const field_count = 1 + gen.random.uintLessThan(usize, 4);
        const fields = try gen.alloc.alloc(s.Field, field_count);
        for (fields, 0..) |*f, i| f.* = .{ .name = try std.fmt.allocPrint(gen.alloc, "r{d}", .{i}), .type = try gen.shape(3) };
        const shape: s.Type = .{ .record = fields };
        const value = try gen.value(shape);
        const payload = try s.encodeShape(a, shape);
        defer a.free(payload);
        var decoded = try s.decodeShape(a, payload);
        defer decoded.deinit();
        const encoded_shape = try s.encodeShape(a, decoded.type);
        defer a.free(encoded_shape);
        try t.expectEqualSlices(u8, payload, encoded_shape);
        const bytes = try s.encodeRecord(a, decoded.type, value);
        defer a.free(bytes);
        const view = try s.decodeRecord(decoded.type, bytes, .{});
        try expectValue(value, view);
        const roundtrip = try s.encodeRecord(a, decoded.type, try materialize(gen.alloc, view));
        defer a.free(roundtrip);
        try t.expectEqualSlices(u8, bytes, roundtrip);

        const changed_shape = try a.dupe(u8, payload);
        defer a.free(changed_shape);
        changed_shape[gen.random.uintLessThan(usize, payload.len)] ^= 1 + gen.random.uintLessThan(u8, 255);
        if (s.decodeShape(a, changed_shape)) |result| {
            var canonical = result;
            defer canonical.deinit();
            const reencoded = try s.encodeShape(a, canonical.type);
            defer a.free(reencoded);
            try t.expectEqualSlices(u8, changed_shape, reencoded);
            try t.expect(!std.mem.eql(u8, payload, reencoded));
            accepted_shapes += 1;
        } else |err| {
            try t.expect(err != error.OutOfMemory);
        }

        const changed_record = try a.dupe(u8, bytes);
        defer a.free(changed_record);
        changed_record[gen.random.uintLessThan(usize, bytes.len)] ^= 1 + gen.random.uintLessThan(u8, 255);
        if (s.decodeRecord(decoded.type, changed_record, .{})) |canonical| {
            const reencoded = try s.encodeRecord(a, decoded.type, try materialize(gen.alloc, canonical));
            defer a.free(reencoded);
            try t.expectEqualSlices(u8, changed_record, reencoded);
            try t.expect(!std.mem.eql(u8, bytes, reencoded));
            accepted_records += 1;
        } else |err| {
            try t.expect(err != error.OutOfMemory);
        }
    }
    try t.expectEqual(@as(usize, 319), accepted_shapes);
    try t.expectEqual(@as(usize, 2429), accepted_records);
}

fn rejectShape(comptime err: anyerror, hex: []const u8) !void {
    const bytes = try unhex(hex);
    defer a.free(bytes);
    try t.expectError(err, s.decodeShape(a, bytes));
}
fn root(comptime ty: s.Type) s.Type {
    return comptime .{ .record = &.{.{ .name = "v", .type = ty }} };
}
// Use stack field storage explicitly where runtime types are involved.
fn single(ty: s.Type, field: *[1]s.Field) s.Type {
    field.* = .{.{ .name = "v", .type = ty }};
    return .{ .record = field };
}

test "typed shape refusals and all term codes" {
    try rejectShape(error.Truncated, "");
    try rejectShape(error.UnsupportedVersion, "0201");
    try rejectShape(error.UnknownKind, "0100");
    try rejectShape(error.UnknownKind, "010f");
    try rejectShape(error.NonCanonical, "010100");
    try rejectShape(error.EmptyRecord, "010b0000");
    try rejectShape(error.EmptyVariants, "010c00");
    try rejectShape(error.DuplicateName, "010b0200016101016102");
    try rejectShape(error.UnsortedNames, "010b0200016201016102");
    try rejectShape(error.DuplicateName, "010c02016101016102");
    try rejectShape(error.UnsortedNames, "010c02016201016102");
    try rejectShape(error.InvalidName, "010b0100000100");
    try rejectShape(error.InvalidName, "010b0100010001");
    try rejectShape(error.InvalidName, "010b010002c28501");
    try rejectShape(error.InvalidUtf8, "010b010001ff01");
    try rejectShape(error.NonNfc, "010b01000365cc8101");
    try rejectShape(error.InvalidMapKey, "010a0401");
    try rejectShape(error.InvalidMapKey, "010a080101");
    try rejectShape(error.InvalidMapKey, "010a090101");
    for (shape_hex) |hex| {
        const bytes = try unhex(hex);
        defer a.free(bytes);
        for (0..bytes.len) |n| {
            if (s.decodeShape(a, bytes[0..n])) |result| {
                var x = result;
                x.deinit();
                return error.AcceptedTruncation;
            } else |_| {}
        }
    }
    const terms = [_]s.Type{ .boolean, .u64, .i64, .f64, .bytes, .text, .addr, .{ .opt = &text }, .{ .list = &uint }, .{ .map = .{ .key = &text, .value = &ex1 } }, ex1, .{ .one_of = &.{.{ .name = "a", .type = .u64 }} }, .{ .ref = try pinnedAddress(0) }, .any };
    for (terms, 1..) |ty, code| {
        const bytes = try s.encodeShape(a, ty);
        defer a.free(bytes);
        try t.expectEqual(@as(u8, @intCast(code)), bytes[1]);
        var decoded = try s.decodeShape(a, bytes);
        defer decoded.deinit();
        const again = try s.encodeShape(a, decoded.type);
        defer a.free(again);
        try t.expectEqualSlices(u8, bytes, again);
    }
    // Every term, including any and one-of, is permitted as a map value.
    for (terms) |ty| {
        const shape: s.Type = .{ .map = .{ .key = &boolean, .value = &ty } };
        const bytes = try s.encodeShape(a, shape);
        defer a.free(bytes);
        var decoded = try s.decodeShape(a, bytes);
        defer decoded.deinit();
    }
    const bad_name = [_]u8{'a'} ** 65;
    try t.expectError(error.InvalidName, s.encodeShape(a, .{ .record = &.{.{ .name = &bad_name, .type = .u64 }} }));
    try t.expectError(error.EmptyRecord, s.encodeShape(a, .{ .record = &.{} }));
    try t.expectError(error.EmptyVariants, s.encodeShape(a, .{ .one_of = &.{} }));
}

test "shape depth 32 and exact 65536 byte boundary" {
    var chain: [33]s.Type = undefined;
    chain[0] = .boolean;
    for (1..chain.len) |i| chain[i] = .{ .list = &chain[i - 1] };
    const allowed = try s.encodeShape(a, chain[31]);
    defer a.free(allowed);
    var decoded = try s.decodeShape(a, allowed);
    defer decoded.deinit();
    try t.expectError(error.TooDeep, s.encodeShape(a, chain[32]));
    var deep: [34]u8 = .{9} ** 34;
    deep[0] = 1;
    deep[33] = 1;
    try t.expectError(error.TooDeep, s.decodeShape(a, &deep));
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fields = try alloc.alloc(s.Field, 993);
    for (fields, 0..) |*f, i| {
        const name = try alloc.alloc(u8, if (i == 0) 58 else 64);
        @memset(name, 'x');
        _ = try std.fmt.bufPrint(name[0..4], "{d:0>4}", .{i});
        f.* = .{ .name = name, .type = .u64 };
    }
    const bytes = try s.encodeShape(a, .{ .record = fields });
    defer a.free(bytes);
    try t.expectEqual(@as(usize, 65536), bytes.len);
    var big = try s.decodeShape(a, bytes);
    defer big.deinit();
    const larger = try a.alloc(u8, 65537);
    defer a.free(larger);
    @memcpy(larger[0..65536], bytes);
    larger[65536] = 0;
    try t.expectError(error.TooLarge, s.decodeShape(a, larger));
    fields[0].name = fields[0].name[0..57];
    fields[0].type = .{ .opt = &text }; // net size unchanged: -1 name byte, +1 type byte
    const same = try s.encodeShape(a, .{ .record = fields });
    defer a.free(same);
    fields[0].type = .{ .list = &ex1 };
    try t.expectError(error.TooLarge, s.encodeShape(a, .{ .record = fields }));
}

test "Unicode NFC ordering composition exclusions Hangul UTF8 and BOM" {
    const valid = [_][]const u8{ "", "Rune", "\xc3\xa9", "\xc3\x85", "\xea\xb0\x80", "\xea\xb0\x81", "\xcc\x81", "a\xcc\x95", "a\xcc\x85\xcc\x81", "x\xef\xbb\xbf", "\xe0\xa5\x98" };
    // U+0958 has an excluded composition and is itself non-NFC.
    for (valid[0 .. valid.len - 1]) |x| try s.textValid(x);
    const non_nfc = [_][]const u8{ "e\xcc\x81", "A\xcc\x8a", "\xe2\x84\xab", "\xe0\xa5\x98", "\xe1\x84\x80\xe1\x85\xa1", "\xea\xb0\x80\xe1\x86\xa8", "a\xcc\x95\xcc\x80", "a\xcc\x81\xcc\x85" };
    for (non_nfc) |x| try t.expectError(error.NonNfc, s.textValid(x));
    for ([_][]const u8{ "\xff", "\xc0\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xe2\x82" }) |x| try t.expectError(error.InvalidUtf8, s.textValid(x));
    try t.expectError(error.Bom, s.textValid("\xef\xbb\xbfhello"));
    // Names prohibit controls but are not text value slots; U+FEFF is allowed.
    const shape: s.Type = .{ .record = &.{.{ .name = "\xef\xbb\xbf", .type = .text }} };
    const bytes = try s.encodeShape(a, shape);
    defer a.free(bytes);
    var decoded = try s.decodeShape(a, bytes);
    defer decoded.deinit();
}

fn badRecord(comptime err: anyerror, shape: s.Type, hex: []const u8) !void {
    const bytes = try unhex(hex);
    defer a.free(bytes);
    try t.expectError(err, s.decodeRecord(shape, bytes, .{}));
}
fn expectBad(shape: s.Type, bytes: []const u8) !void {
    if (s.decodeRecord(shape, bytes, .{})) |_| return error.AcceptedBadBytes else |_| {}
}

test "noncanonical records refuse padding offsets overlap order truncation and trailing bytes" {
    for (examples, 0..) |shape, i| {
        const index = if (i == 0) 0 else i + 1;
        const bytes = try unhex(record_hex[index]);
        defer a.free(bytes);
        for (0..bytes.len) |n| try expectBad(shape, bytes[0..n]);
        const extra = try a.alloc(u8, bytes.len + 1);
        defer a.free(extra);
        @memcpy(extra[0..bytes.len], bytes);
        extra[bytes.len] = 0;
        try t.expectError(error.NonCanonical, s.decodeRecord(shape, extra, .{}));
    }
    const padded = try unhex(record_hex[6]);
    defer a.free(padded);
    for ([_]usize{ 36, 37, 38, 39, 84, 85, 86, 87, 98, 99, 100, 101, 102, 103 }) |i| {
        padded[i] = 1;
        try t.expectError(error.NonZeroPadding, s.decodeRecord(ex6, padded, .{}));
        padded[i] = 0;
    }
    const bad = try unhex(record_hex[0]);
    defer a.free(bad);
    for ([_]u32{ 0, 8, 15, 17, 65536, 0xffffffff }) |off| {
        std.mem.writeInt(u32, bad[8..12], off, .little);
        try expectBad(ex1, bad);
    }
    std.mem.writeInt(u32, bad[8..12], 16, .little);
    for ([_]u32{ 0, 3, 5, 0xffffffff }) |len| {
        std.mem.writeInt(u32, bad[12..16], len, .little);
        try expectBad(ex1, bad);
    }
    const map_bytes = try unhex(record_hex[4]);
    defer a.free(map_bytes);
    map_bytes[48] = 'b';
    map_bytes[49] = 'a';
    try t.expectError(error.UnsortedMapKeys, s.decodeRecord(ex4, map_bytes, .{}));
    map_bytes[48] = 'a';
    try t.expectError(error.DuplicateMapKey, s.decodeRecord(ex4, map_bytes, .{}));
    map_bytes[49] = 'b';
    std.mem.writeInt(u32, map_bytes[32..36], 48, .little);
    try t.expectError(error.NonCanonical, s.decodeRecord(ex4, map_bytes, .{}));
    const list_bytes = try unhex(record_hex[3]);
    defer a.free(list_bytes);
    list_bytes[12] = 1;
    try t.expectError(error.NonZeroPadding, s.decodeRecord(ex3, list_bytes, .{}));
    list_bytes[12] = 0;
    std.mem.writeInt(u32, list_bytes[8..12], 0xffffffff, .little);
    try t.expectError(error.OutOfRange, s.decodeRecord(ex3, list_bytes, .{}));
    try badRecord(error.InvalidBool, root(.boolean), "02");
    try badRecord(error.OutOfRange, root(.u64), "0000");
    try badRecord(error.InvalidUtf8, root(.text), "0800000001000000ff");
    try badRecord(error.NonNfc, root(.text), "080000000300000065cc81");
    try badRecord(error.Bom, root(.text), "0800000003000000efbbbf");
    try badRecord(error.NonCanonicalNan, root(.f64), "010000000000f07f");
    try badRecord(error.NonCanonicalNan, root(.f64), "000000000000f8ff");
    const address_bytes = try unhex(record_hex[5]);
    defer a.free(address_bytes);
    address_bytes[1] = 35;
    try t.expectError(error.InvalidAddress, s.decodeRecord(ex5, address_bytes, .{}));
    address_bytes[1] = 32;
    address_bytes[34] = 1;
    try t.expectError(error.InvalidAddress, s.decodeRecord(ex5, address_bytes, .{}));
    const wrong_tag = try unhex("080000001000000001000000000000000000000000000000");
    defer a.free(wrong_tag);
    try t.expectError(error.InvalidTag, s.decodeRecord(root(.{ .one_of = &.{.{ .name = "a", .type = .u64 }} }), wrong_tag, .{}));
}

test "zero null empty present and absent are distinct; NaN canonicalization" {
    const shape: s.Type = .{ .record = &.{ .{ .name = "n", .type = .{ .opt = &uint } }, .{ .name = "z", .type = .u64 } } };
    const zero: s.Value = .{ .u64 = 0 };
    const none: s.Value = .{ .record = &.{ .{ .opt = null }, zero } };
    const some: s.Value = .{ .record = &.{ .{ .opt = &zero }, zero } };
    const b0 = try s.encodeRecord(a, shape, none);
    defer a.free(b0);
    const b1 = try s.encodeRecord(a, shape, some);
    defer a.free(b1);
    try t.expectEqual(@as(usize, 16), b0.len);
    try t.expectEqual(@as(usize, 24), b1.len);
    const v0 = try s.decodeRecord(shape, b0, .{});
    const v1 = try s.decodeRecord(shape, b1, .{});
    try t.expect((try v0.field("absent")) == null);
    try t.expect((try (try v0.field("n")).?.optional()) == null);
    try t.expectEqual(@as(u64, 0), try (try v0.field("z")).?.unsigned());
    try t.expectEqual(@as(u64, 0), try (try (try v1.field("n")).?.optional()).?.unsigned());
    const empty: s.Value = .{ .text = "" };
    try fixture(root(.{ .opt = &text }), .{ .record = &.{.{ .opt = &empty }} }, "0800000000000000");
    try fixture(root(.{ .opt = &text }), .{ .record = &.{.{ .opt = null }} }, "0000000000000000");
    for ([_]u64{ 0x7ff0000000000001, 0x7ff8000000000000, 0xfff123456789abcd }) |bits| {
        try fixture(root(.f64), .{ .record = &.{.{ .f64 = @bitCast(bits) }} }, "000000000000f87f");
    }
    try fixture(root(.f64), .{ .record = &.{.{ .f64 = -0.0 }} }, "0000000000000080");
    try fixture(root(.f64), .{ .record = &.{.{ .f64 = std.math.inf(f64) }} }, "000000000000f07f");
}

test "inline record exact size cap and typed mismatches" {
    const bytes = try a.alloc(u8, 65529);
    defer a.free(bytes);
    @memset(bytes, 42);
    const shape = root(.bytes);
    const value: s.Value = .{ .record = &.{.{ .bytes = bytes[0..65528] }} };
    const encoded = try s.encodeRecord(a, shape, value);
    defer a.free(encoded);
    try t.expectEqual(@as(usize, 65536), encoded.len);
    try expectValue(value, try s.decodeRecord(shape, encoded, .{}));
    try t.expectError(error.TooLarge, s.encodeRecord(a, shape, .{ .record = &.{.{ .bytes = bytes }} }));
    const oversized = try a.alloc(u8, 65537);
    defer a.free(oversized);
    try t.expectError(error.TooLarge, s.decodeRecord(shape, oversized, .{}));
    try t.expectError(error.TypeMismatch, s.encodeRecord(a, ex1, .{ .record = &.{} }));
    try t.expectError(error.TypeMismatch, s.encodeRecord(a, root(.u64), .{ .record = &.{.{ .i64 = 1 }} }));
    try t.expectError(error.ExpectedRecord, s.encodeRecord(a, .u64, .{ .u64 = 1 }));
    try t.expectError(error.ExpectedRecord, s.decodeRecord(.u64, &.{0}, .{}));
}

test "OPEN-02.3 and unspecified layouts refuse with typed reasons" {
    try t.expectError(error.RefinementEncodingUnspecified, s.encodeRefinement("decimal"));
    try t.expectError(error.RefinementEncodingUnspecified, s.decodeRefinement(""));
    const ref_type: s.Type = .{ .ref = try pinnedAddress(0) };
    var field: [1]s.Field = undefined;
    const shape = single(ref_type, &field);
    try t.expectError(error.RefLayoutUnspecified, s.encodeRecord(a, shape, .{ .record = &.{} }));
    try t.expectError(error.RefLayoutUnspecified, s.decodeRecord(shape, &.{}, .{}));
    const nested = root(.{ .opt = &optional_text });
    try t.expectError(error.OptionalLayoutUnspecified, s.encodeRecord(a, nested, .{ .record = &.{} }));
    try t.expectError(error.OptionalLayoutUnspecified, s.decodeRecord(nested, &.{}, .{}));
    // Both remain valid shape terms and retain their exact structural identity.
    const encoded = try s.encodeShape(a, nested);
    defer a.free(encoded);
    var decoded = try s.decodeShape(a, encoded);
    defer decoded.deinit();
}

const ResolveContext = struct {
    address: s.Address,
    shape: *const s.Type,
    fn lookup(ctx: ?*const anyopaque, address: s.Address) ?*const s.Type {
        const self: *const ResolveContext = @ptrCast(@alignCast(ctx.?));
        return if (std.mem.eql(u8, &self.address, &address)) self.shape else null;
    }
    fn resolver(self: *const ResolveContext) s.Resolver {
        return .{ .context = self, .lookup = lookup };
    }
};
test "any binds and validates resolved shape and returns borrowed nested record" {
    const value: s.Value = .{ .record = &.{ .{ .u64 = 41 }, .{ .text = "Rune" } } };
    const dynamic: s.Value = .{ .record = &.{.{ .any = .{ .shape = &ex1, .value = &value } }} };
    const shape = root(.any);
    const bytes = try s.encodeRecord(a, shape, dynamic);
    defer a.free(bytes);
    const context = ResolveContext{ .address = try pinnedAddress(0), .shape = &ex1 };
    const view = try s.decodeRecord(shape, bytes, context.resolver());
    try expectValue(dynamic, view);
    const dynamic_view = try (try view.field("v")).?.dynamic();
    const name = try (try dynamic_view.field("name")).?.raw();
    try t.expectEqual(@intFromPtr(bytes.ptr) + 64, @intFromPtr(name.ptr));
    try t.expectError(error.UnresolvedShape, s.decodeRecord(shape, bytes, .{}));
    const wrong = ResolveContext{ .address = context.address, .shape = &ex2 };
    try t.expectError(error.InvalidAddress, s.decodeRecord(shape, bytes, wrong.resolver()));
    const scalar_context = ResolveContext{ .address = context.address, .shape = &uint };
    try t.expectError(error.ExpectedRecord, s.decodeRecord(shape, bytes, scalar_context.resolver()));
    bytes[44] = 1;
    try t.expectError(error.NonZeroPadding, s.decodeRecord(shape, bytes, context.resolver()));
    bytes[44] = 0;
    bytes[42] = 1;
    try t.expectError(error.InvalidAddress, s.decodeRecord(shape, bytes, context.resolver()));
    const scalar_value: s.Value = .{ .u64 = 1 };
    try t.expectError(error.ExpectedRecord, s.encodeRecord(a, shape, .{ .record = &.{.{ .any = .{ .shape = &uint, .value = &scalar_value } }} }));
}

test "canonical map key bytes use unsigned lexicographic encoded bytes" {
    const shape = root(.{ .map = .{ .key = &uint, .value = &boolean } });
    const ordered: s.Value = .{ .record = &.{.{ .map = &.{
        .{ .key = .{ .u64 = 256 }, .value = .{ .boolean = true } },
        .{ .key = .{ .u64 = 1 }, .value = .{ .boolean = false } },
    } }} };
    const bytes = try s.encodeRecord(a, shape, ordered);
    defer a.free(bytes);
    try expectValue(ordered, try s.decodeRecord(shape, bytes, .{}));
    try t.expectError(error.UnsortedMapKeys, s.encodeRecord(a, shape, .{ .record = &.{.{ .map = &.{
        .{ .key = .{ .u64 = 1 }, .value = .{ .boolean = false } },
        .{ .key = .{ .u64 = 256 }, .value = .{ .boolean = true } },
    } }} }));
    try t.expectError(error.DuplicateMapKey, s.encodeRecord(a, shape, .{ .record = &.{.{ .map = &.{
        .{ .key = .{ .u64 = 1 }, .value = .{ .boolean = false } },
        .{ .key = .{ .u64 = 1 }, .value = .{ .boolean = true } },
    } }} }));
    // Bool keys leave padding before text slots; tail bytes pack in entry order.
    try fixture(root(.{ .map = .{ .key = &boolean, .value = &text } }), .{ .record = &.{.{ .map = &.{
        .{ .key = .{ .boolean = false }, .value = .{ .text = "a" } },
        .{ .key = .{ .boolean = true }, .value = .{ .text = "b" } },
    } }} }, "080000002a000000020000000000000000000000000000003000000001000000010000000000000031000000010000006162");
}

test "allocation failure cleanup for shape trees and encoding" {
    const Check = struct {
        fn run(alloc: std.mem.Allocator) !void {
            const payload = try s.encodeShape(alloc, ex6);
            defer alloc.free(payload);
            var shape = try s.decodeShape(alloc, payload);
            defer shape.deinit();
            const transform: s.Value = .{ .addr = .{ 0x12, 32 } ++ .{0} ** 34 };
            const value: s.Value = .{ .record = &.{ transform, .{ .text = "v2" }, transform, .{ .opt = &transform } } };
            const bytes = try s.encodeRecord(alloc, shape.type, value);
            defer alloc.free(bytes);
            _ = try s.decodeRecord(shape.type, bytes, .{});
        }
    };
    try t.checkAllAllocationFailures(a, Check.run, .{});
}

// Independently generated by Python unicodedata 15.1.0 normalize("NFC", text).
test "211140 NFC decisions agree with independent Python oracle digest" {
    const suffixes = [_][]const u8{ "", "\xcc\x81", "\xcc\xa7", "\xcc\x95\xcc\x80", "\xcc\x80\xcc\x95", "\xcc\x81\xcc\x85", "\xcc\x85\xcc\x81", "\xe1\x85\xa1", "\xe1\x86\xa8" };
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    var accepted: usize = 0;
    for ([_][2]u21{ .{ 0, 0x3000 }, .{ 0xac00, 0xd7a4 } }) |range| {
        var cp = range[0];
        while (cp < range[1]) : (cp += 1) {
            for (suffixes) |suffix| {
                var bytes: [16]u8 = undefined;
                const n = try std.unicode.utf8Encode(cp, &bytes);
                @memcpy(bytes[n..][0..suffix.len], suffix);
                const yes: u8 = if (s.textValid(bytes[0 .. n + suffix.len])) |_| 1 else |_| 0;
                sha.update(&.{yes});
                accepted += yes;
            }
        }
    }
    var hash: [32]u8 = undefined;
    sha.final(&hash);
    try expectHex("8928ea84976c877131174298961fad49a93cc2c49b748a3ea65523764d11e867", &hash);
    try t.expectEqual(@as(usize, 185571), accepted);
}

test "fixed head layout and byte padding agree with Zig extern offsets" {
    const Fixed = extern struct { blob: [36]u8, size: u64 };
    try t.expectEqual(@as(usize, 0), @offsetOf(Fixed, "blob"));
    try t.expectEqual(@as(usize, 40), @offsetOf(Fixed, "size"));
    try t.expectEqual(@as(usize, 48), @sizeOf(Fixed));
    try t.expectEqual(@sizeOf(Fixed), try s.headSize(ex5));
    const malformed = [_]u8{ 1, 1, 0 };
    try t.expectError(error.NonCanonical, s.payloadAddress(a, &malformed));
}
