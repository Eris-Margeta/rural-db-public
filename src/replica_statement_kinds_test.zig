//! RU-07 statement interoperability. Zig std is the product verifier.
//! OpenSSL independently signs and verifies the same frozen messages offline.
const std = @import("std");
const codec = @import("storage/replica_codec.zig");
const check = @import("storage/replica_check.zig");
const receipts = @import("storage/receipt_log.zig");
const fixtures = @import("storage/replica_codec_test.zig");
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const e = std.testing;
const a = e.allocator;
const io = e.io;
const Io = std.Io;
const store = fixtures.store_id;
const author = fixtures.name("atlas");
const holder = fixtures.name("harbor");
const receiver = fixtures.name("receiver");
const spki_prefix = "\x30\x39\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x22\x00";

const Provider = enum { zig_std, openssl };
const Key = struct {
    public: codec.Key,
    private: union(Provider) {
        zig_std: Ecdsa.KeyPair,
        openssl: struct { dir: Io.Dir, file: []const u8 },
    },

    fn generate(provider: Provider, dir: Io.Dir, comptime file: []const u8) !Key {
        switch (provider) {
            .zig_std => {
                const pair = try Ecdsa.KeyPair.generateDeterministic(fixtures.sha("RU-07 disposable statement test: " ++ file));
                return .{ .public = pair.public_key.toCompressedSec1(), .private = .{ .zig_std = pair } };
            },
            .openssl => {
                a.free(try openssl(dir, &.{ "openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", file }));
                const der = try openssl(dir, &.{ "openssl", "ec", "-in", file, "-pubout", "-conv_form", "compressed", "-outform", "DER" });
                defer a.free(der);
                try e.expectEqual(spki_prefix.len + @sizeOf(codec.Key), der.len);
                try e.expectEqualSlices(u8, spki_prefix, der[0..spki_prefix.len]);
                return .{ .public = der[spki_prefix.len..][0..@sizeOf(codec.Key)].*, .private = .{ .openssl = .{ .dir = dir, .file = file } } };
            },
        }
    }

    fn sign(self: Key, message: []const u8) !codec.Signature {
        return check.finishSignature(message, try self.signRaw(message), self.public);
    }

    fn signRaw(self: Key, message: []const u8) !codec.Signature {
        return switch (self.private) {
            .zig_std => |pair| (try pair.sign(message, null)).toBytes(),
            .openssl => |config| blk: {
                try config.dir.writeFile(io, .{ .sub_path = "message", .data = message });
                const der = try openssl(config.dir, &.{ "openssl", "dgst", "-sha256", "-sign", config.file, "message" });
                defer a.free(der);
                break :blk (try Ecdsa.Signature.fromDer(der)).toBytes();
            },
        };
    }

    fn signer(self: *Key) check.Signer {
        return .{ .ctx = self, .public_key = self.public, .sign = callback };
    }

    fn callback(context: ?*anyopaque, message: []const u8, out: *codec.Signature) i32 {
        const self: *const Key = @ptrCast(@alignCast(context.?));
        out.* = self.signRaw(message) catch |err| {
            std.debug.print("RU-07 fixture signer: {s}\n", .{@errorName(err)});
            return 1;
        };
        return 0;
    }
};

fn openssl(dir: Io.Dir, argv: []const []const u8) ![]u8 {
    const result = std.process.run(a, io, .{
        .argv = argv,
        .cwd = .{ .dir = dir },
        .stdout_limit = .limited(1024),
        .stderr_limit = .limited(4096),
        .timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } },
    }) catch |err| {
        std.debug.print("RU-07 requires an offline OpenSSL executable on PATH: {s}\n", .{@errorName(err)});
        return err;
    };
    defer a.free(result.stderr);
    errdefer a.free(result.stdout);
    errdefer std.debug.print("RU-07 OpenSSL {s}: {s}\n", .{ argv[1], result.stderr });
    try e.expectEqual(std.process.Child.Term{ .exited = 0 }, result.term);
    return result.stdout;
}

fn verifyOpenSsl(dir: Io.Dir, public: codec.Key, message: []const u8, signature: codec.Signature) !void {
    const spki = spki_prefix.* ++ public;
    var der: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
    try dir.writeFile(io, .{ .sub_path = "public.der", .data = &spki });
    try dir.writeFile(io, .{ .sub_path = "message", .data = message });
    try dir.writeFile(io, .{ .sub_path = "signature.der", .data = Ecdsa.Signature.fromBytes(signature).toDer(&der) });
    a.free(try openssl(dir, &.{ "openssl", "dgst", "-sha256", "-verify", "public.der", "-keyform", "DER", "-signature", "signature.der", "message" }));
}

fn verifyBoth(dir: Io.Dir, key: codec.Key, bytes: []const u8) !void {
    const split = bytes.len - codec.signature_len;
    const signature = bytes[split..][0..codec.signature_len].*;
    try check.checkSignature(key, bytes[0..split], signature);
    try verifyOpenSsl(dir, key, bytes[0..split], signature);
}

fn makeTable(admin: Key, version: u64, rows: []const codec.Row, buffer: []u8) ![]const u8 {
    const message = try codec.Table.encodeMessage(buffer, .{
        .store_id = store,
        .version = version,
        .signed_by = admin.public,
        .admin_key = admin.public,
    }, rows);
    buffer[message.len..][0..codec.signature_len].* = try admin.sign(message);
    return buffer[0 .. message.len + codec.signature_len];
}

fn acceptTable(admin: Key, bytes: []const u8, previous: ?check.InForce) !check.InForce {
    return switch (try check.checkTable(store, bytes, .{ .admin_key = admin.public, .floor = 1 }, previous)) {
        .accepted => |accepted| accepted,
        .unchanged => error.ExpectedNewTable,
    };
}

fn chain() ![2]receipts.Receipt {
    var out: [2]receipts.Receipt = undefined;
    var previous = receipts.genesis;
    for (&out, 1..) |*row, seq| {
        const at = "2026-01-01T00:00:00Z";
        const kind = "t";
        const body = "{}";
        row.* = .{ .seq = seq, .prev = previous, .hash = try receipts.v1.chainHash(a, author.slice(), seq, previous, kind, at, body), .kind = kind, .at = at, .body = body };
        previous = row.hash;
    }
    return out;
}

fn position(row: receipts.Receipt) codec.Position {
    return .{ .seq = row.seq, .hash = row.hash };
}

fn head(key: Key, at: codec.Position) ![codec.head_len]u8 {
    const value: codec.Head = .{ .store_id = store, .key = key.public, .node = author, .at = at };
    const message = try value.message();
    return message ++ try key.sign(&message);
}

fn held(key: Key, at: codec.Position) ![codec.held_len]u8 {
    const value: codec.Held = .{ .store_id = store, .key = key.public, .holder = holder, .node = author, .at = at };
    const message = try value.message();
    return message ++ try key.sign(&message);
}

fn exercise(provider: Provider, dir: Io.Dir) !void {
    const admin = try Key.generate(provider, dir, "admin.pem");
    var writer = try Key.generate(provider, dir, "author.pem");
    var keeper = try Key.generate(provider, dir, "holder.pem");
    const stranger = try Key.generate(provider, dir, "unenrolled.pem");
    const log = try chain();
    const durable = position(log[0]);
    const newest = position(log[1]);
    const state: check.LogState = .{ .durable = durable, .newest = newest, .fenced = false };
    var rows = [_]codec.Row{
        .{ .role = .member, .node = author, .key = writer.public, .machine = @splat(1), .site = author, .classes = 1 },
        .{ .role = .keeper, .node = holder, .key = keeper.public, .machine = @splat(2), .site = holder, .classes = 1 },
    };
    const table_len = codec.table_header_len + 2 * codec.row_len + codec.signature_len;
    var active_bytes: [table_len]u8 = undefined;
    const active = try acceptTable(admin, try makeTable(admin, 1, &rows, &active_bytes), null);

    const authored = try check.signHead(store, author, active, state, writer.signer());
    const custody = try check.signHeld(store, holder, author, active, state, keeper.signer());
    try e.expect(authored.enrolled);
    try e.expect(custody.enrolled);
    try verifyBoth(dir, writer.public, &authored.bytes);
    try verifyBoth(dir, keeper.public, &custody.bytes);
    try e.expectEqual(durable, (try check.checkHead(store, &authored.bytes, active, .{ .own = durable })).at);
    try e.expectEqual(durable, (try check.checkHeld(store, &custody.bytes, active, durable)).at);
    try e.expectError(error.Malformed, check.checkHead(store, &custody.bytes, active, .{}));
    try e.expectError(error.Malformed, check.checkHeld(store, &authored.bytes, active, durable));
    try e.expectError(error.Malformed, check.checkSlice(store, receiver, author, active, .{ .head = .{ .bytes = &custody.bytes } }, log[0..1], .{}));

    const unknown_head = try head(stranger, durable);
    const unknown_held = try held(stranger, durable);
    try verifyBoth(dir, stranger.public, &unknown_head);
    try verifyBoth(dir, stranger.public, &unknown_held);
    try e.expectError(error.KeyNotEnrolled, check.checkHead(store, &unknown_head, active, .{}));
    try e.expectError(error.KeyNotEnrolled, check.checkHeld(store, &unknown_held, active, durable));
    const above_head = try head(writer, newest);
    const above_held = try held(keeper, newest);
    try e.expectError(error.HeadConflict, check.checkHead(store, &above_head, active, .{ .own = durable }));
    try e.expectError(error.NotComparable, check.checkHeld(store, &above_held, active, durable));
    const valid_claims = [_]check.Claim{
        .{ .kind = .head, .bytes = &authored.bytes, .own = durable },
        .{ .kind = .held, .bytes = &custody.bytes, .own = durable },
    };
    try e.expectEqual(2, try check.countMachines(store, active, author, durable.seq, receiver, .empty, &valid_claims));
    const invalid_claims = [_]check.Claim{
        .{ .kind = .head, .bytes = &above_head, .own = durable },
        .{ .kind = .held, .bytes = &above_held, .own = durable },
        .{ .kind = .head, .bytes = &custody.bytes, .own = durable },
        .{ .kind = .held, .bytes = &authored.bytes, .own = durable },
    };
    try e.expectEqual(0, try check.countMachines(store, active, author, durable.seq, receiver, .empty, &invalid_claims));
    const proof: check.Proof = .{ .head = .{ .bytes = &authored.bytes } };
    try e.expectEqual(durable, (try check.checkSlice(store, receiver, author, active, proof, log[0..1], .{})).end);
    try e.expectError(error.BeyondSignedHead, check.checkSlice(store, receiver, author, active, proof, &log, .{}));

    // Closing uses the author's exact head message inside a signed retirement
    // row. The same bytes cease to be a standalone active-author proof.
    const closing_bytes = try head(writer, durable);
    const closing_sig = closing_bytes[codec.head_message_len..].*;
    rows[0].closing = .{ .at = durable, .signature = closing_sig };
    var retired_bytes: [table_len]u8 = undefined;
    const retired = try acceptTable(admin, try makeTable(admin, 2, &rows, &retired_bytes), active);
    const closing_row = retired.find(author).?;
    const closing = closing_row.closing.?;
    const closing_head: codec.Head = .{ .store_id = store, .key = closing_row.key, .node = closing_row.node, .at = closing.at };
    try verifyBoth(dir, closing_row.key, &(try closing_head.message() ++ closing.signature));
    try e.expectError(error.NodeRetired, check.checkHead(store, &authored.bytes, retired, .{}));
    try e.expectEqual(durable, (try check.checkSlice(store, receiver, author, retired, .none, log[0..1], .{})).end);
    try e.expectError(error.BeyondSignedHead, check.checkSlice(store, receiver, author, retired, .none, &log, .{}));
    try e.expectEqual(durable, (try check.checkHeld(store, &custody.bytes, retired, durable)).at);

    var bad_table: [table_len]u8 = undefined;
    const pin: check.Pin = .{ .admin_key = admin.public, .floor = 1 };
    const other_kind: codec.Held = .{ .store_id = store, .key = writer.public, .holder = author, .node = holder, .at = durable };
    const same_key_held = try writer.sign(&try other_kind.message());
    const wrong_key_closing = try stranger.sign(&try closing_head.message());
    for ([_]codec.Signature{ same_key_held, wrong_key_closing, fixtures.otherS(closing_sig) }) |bad| {
        rows[0].closing.?.signature = bad;
        const bytes = try makeTable(admin, 2, &rows, &bad_table);
        try e.expectError(error.BadClosingHead, check.checkTable(store, bytes, pin, active));
    }
    var high_head = authored.bytes;
    high_head[codec.head_message_len..].* = fixtures.otherS(high_head[codec.head_message_len..].*);
    try verifyOpenSsl(dir, writer.public, high_head[0..codec.head_message_len], high_head[codec.head_message_len..].*);
    try e.expectError(error.HighS, check.checkHead(store, &high_head, active, .{}));
    var high_held = custody.bytes;
    high_held[codec.held_message_len..].* = fixtures.otherS(high_held[codec.held_message_len..].*);
    try verifyOpenSsl(dir, keeper.public, high_held[0..codec.held_message_len], high_held[codec.held_message_len..].*);
    try e.expectError(error.HighS, check.checkHeld(store, &high_held, active, durable));
}

test "RU-07 statement kinds interoperate between Zig std and OpenSSL" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "keys", .fromMode(0o700));
    const dir = try tmp.dir.openDir(io, "keys", .{});
    defer dir.close(io);
    for (std.enums.values(Provider)) |provider| try exercise(provider, dir);
}

test "RU-07 statement kinds frozen author held and closing bytes verify with OpenSSL" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const enrolled = try check.tableFromDisk(store, &fixtures.example_table);
    const example_head = try check.checkHead(store, &fixtures.example_head, enrolled, .{});
    const example_held = try check.checkHeld(store, &fixtures.example_held, enrolled, example_head.at);
    try verifyBoth(tmp.dir, example_head.key, &fixtures.example_head);
    try verifyBoth(tmp.dir, example_held.key, &fixtures.example_held);
    const retired = enrolled.find(fixtures.name("old-mac")).?;
    const closing = retired.closing.?;
    const message: codec.Head = .{ .store_id = store, .key = retired.key, .node = retired.node, .at = closing.at };
    try verifyBoth(tmp.dir, retired.key, &(try message.message() ++ closing.signature));
}
