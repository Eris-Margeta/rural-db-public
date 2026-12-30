//! RU-05 scan pagination. One connection retains one native read handle and
//! its Readers lease. The host serializes scan dispatch and engine writes.
//! CAS and node pages use the pinned native cut. Blob inventory and recovery
//! proofs consult live files, so only continue those scans while the owning
//! writer's mutation generation stays unchanged.
const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const engine_api = @import("legacy_engine.zig");
const listener = @import("listener.zig");
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const scan_format = @import("../storage/grove_scan.zig");
const Allocator = std.mem.Allocator;
const Engine = engine_api.Engine;
const Reply = engine_api.Reply;
const reply_overhead = 4 + 8 + 4 + 1;

const Owner = struct {
    root: listener.Identity,
    store_id: [16]u8,

    fn of(engine: *Engine) !Owner {
        return .{ .root = try listener.identity(abi.dir(engine)), .store_id = abi.identity(engine) };
    }
};

const View = struct {
    reader: *Engine,
    owner: Owner,
    kind: scan_format.Kind,
    token: u64,
    generation: u64 = 0,
    writer_generation: u64,

    fn changed(self: View, engine: *Engine) bool {
        return switch (self.kind) {
            .cas, .nodes => false,
            .blobs, .recovery => self.writer_generation != abi.mutationGeneration(engine),
        };
    }
};

pub const Scan = struct {
    active: ?View = null,
    last: u64 = 0,

    /// Only a continuation backed by an already pinned immutable cut may
    /// bypass the native wait. A new read handle could otherwise discover
    /// the freshly renamed COMMIT before its directory barrier.
    pub fn canBypass(payload: []const u8) bool {
        wire.validate(.{ .kind = .request, .operation = .scan, .number = 1 }, payload) catch return false;
        var r = wire.Reader.init(payload);
        const kind = std.enums.fromInt(scan_format.Kind, r.int(u32) catch return false) orelse return false;
        if (kind != .cas and kind != .nodes) return false;
        _ = r.bytes() catch return false;
        _ = r.int(u32) catch return false;
        return (r.int(u64) catch return false) != 0;
    }

    /// Invalidate the retained source even after a socket dies before reading
    /// its reply. Keep the token clock if this struct is subsequently reused.
    pub fn deinit(self: *Scan) void {
        if (self.active) |view| abi.close(view.reader);
        self.active = null;
    }

    pub fn dispatch(self: *Scan, a: Allocator, engine: *Engine, payload: []const u8) !Reply {
        wire.validate(.{ .kind = .request, .operation = .scan, .number = 1 }, payload) catch |err| switch (err) {
            error.RequestTooLarge => return refused(a, 7, "RequestTooLarge"),
            else => return refused(a, 3, "Malformed"),
        };
        var r = wire.Reader.init(payload);
        const kind = std.enums.fromInt(scan_format.Kind, try r.int(u32)) orelse return refused(a, 3, "InvalidScan");
        const after = try r.bytes();
        const limit = try r.int(u32);
        const token = try r.int(u64);
        if (after.len > 512 or limit == 0 or limit > scan_format.max_limit) return refused(a, 3, "InvalidScan");

        const starting = token == 0;
        if (starting) {
            if (self.last == std.math.maxInt(u64)) return refused(a, 7, "LimitExceeded");
            self.deinit();
            if (try self.start(a, engine, kind)) |failed| return failed;
        } else {
            const active = self.active orelse return refused(a, 8, "ScanChanged");
            if (token != active.token or active.kind != kind) return refused(a, 8, "ScanChanged");
        }
        // A failed first page cannot leave a view the client has no token for.
        var continuation = false;
        defer if (starting and !continuation) self.deinit();
        const view = &self.active.?;
        if (!std.meta.eql(view.owner, try Owner.of(engine))) {
            self.deinit();
            return refused(a, 11, "WrongStore");
        }
        if (view.changed(engine)) {
            self.deinit();
            return refused(a, 8, "ScanChanged");
        }
        var raw: abi.Buffer = .{};
        defer abi.freeBuffer(raw);
        var generation = view.generation;
        var more: i32 = 0;
        const rc = abi.scan(view.reader, @intFromEnum(kind), after.ptr, after.len, limit, &generation, &raw, &more);
        if (rc != 0) {
            defer self.deinit();
            if (rc == 12) return error.OutcomeUnknown;
            var text: [wire.max_error_text]u8 = undefined;
            const n = abi.lastError(view.reader, &text, text.len);
            return refused(a, @intCast(rc), text[0..@min(n, text.len)]);
        }
        if (generation == 0 or (view.generation != 0 and generation != view.generation) or view.changed(engine)) {
            self.deinit();
            return refused(a, 8, "ScanChanged");
        }
        if (raw.len > frame.max_message_payload - reply_overhead) return refused(a, 7, "AnswerTooLarge");

        const page = try a.alloc(u8, reply_overhead + raw.len);
        @memset(page[0..4], 0);
        std.mem.writeInt(u64, page[4..12], view.token, .little);
        std.mem.writeInt(u32, page[12..16], @intCast(raw.len), .little);
        if (raw.ptr) |ptr| @memcpy(page[16..][0..raw.len], ptr[0..raw.len]);
        page[page.len - 1] = @intFromBool(more != 0);
        if (more != 0) {
            view.generation = generation;
            continuation = true;
        } else self.deinit();
        return .{ .code = 0, .payload = page };
    }

    fn start(self: *Scan, a: Allocator, engine: *Engine, kind: scan_format.Kind) !?Reply {
        const owner = try Owner.of(engine);
        const writer_generation = abi.mutationGeneration(engine);
        var buf: [4096]u8 = undefined;
        const path = buf[0..try abi.dir(engine).realPath(abi.engineIo(engine), &buf)];
        var opened: ?*Engine = null;
        const rc = abi.openReadHandle(path.ptr, path.len, &opened);
        if (rc == 12) return error.OutcomeUnknown;
        if (rc != 0) return try refused(a, @intCast(rc), "ScanOpenFailed");
        const reader = opened.?;
        var retained = false;
        defer if (!retained) abi.close(reader);
        if (!std.meta.eql(owner, try Owner.of(reader))) return try refused(a, 11, "WrongStore");
        self.last += 1;
        self.active = .{
            .owner = owner,
            .reader = reader,
            .kind = kind,
            .token = self.last,
            .writer_generation = writer_generation,
        };
        retained = true;
        return null;
    }
};

fn refused(a: Allocator, code: u32, text: []const u8) !Reply {
    const bytes = try a.alloc(u8, 4 + text.len);
    std.mem.writeInt(u32, bytes[0..4], @intCast(text.len), .little);
    @memcpy(bytes[4..], text);
    return .{ .code = code, .payload = bytes };
}

const testing = std.testing;
const ta = testing.allocator;
const arena = @import("../storage/arena.zig");
const native_rows = scan_format.Scan(@import("../storage/grove_format.zig"));

fn testOpen(dir: std.Io.Dir) !*Engine {
    var path: [4096]u8 = undefined;
    return engine_api.open(path[0..try dir.realPath(testing.io, &path)], "local");
}

fn request(scan: *Scan, engine: *Engine, kind: scan_format.Kind, after: []const u8, limit: u32, token: u64) !Reply {
    var data: [4 + 4 + 512 + 4 + 8]u8 = undefined;
    const len = 8 + after.len;
    std.mem.writeInt(u32, data[0..4], @intFromEnum(kind), .little);
    std.mem.writeInt(u32, data[4..8], @intCast(after.len), .little);
    @memcpy(data[8..len], after);
    std.mem.writeInt(u32, data[len..][0..4], limit, .little);
    std.mem.writeInt(u64, data[len + 4 ..][0..8], token, .little);
    const result = try scan.dispatch(ta, engine, data[0 .. len + 12]);
    errdefer result.deinit(ta);
    try wire.validate(.{ .kind = .answer, .operation = .scan, .number = 1, .code = result.code }, result.payload);
    return result;
}

fn set(engine: *Engine, key: []const u8, previous: ?*const [34]u8, value: *const [34]u8) !void {
    var found: i32 = undefined;
    var old: [34]u8 = undefined;
    try testing.expectEqual(0, abi.cas(engine, key.ptr, key.len, previous, value, &found, &old));
}

const Page = struct {
    generation: u64,
    rows: native_rows.Rows,
    more: bool,

    fn parse(reply: Reply, kind: scan_format.Kind) !Page {
        try testing.expectEqual(0, reply.code);
        var r = wire.Reader.init(reply.payload);
        try testing.expectEqualStrings("", try r.bytes());
        const generation = try r.int(u64);
        const rows = try native_rows.decodeRows(ta, kind, try r.bytes());
        errdefer rows.deinit(ta);
        const more = try r.boolean();
        try r.finish();
        return .{ .generation = generation, .rows = rows, .more = more };
    }
};

fn expectRefusal(result: Reply, code: u32, text: []const u8) !void {
    defer result.deinit(ta);
    try testing.expectEqual(code, result.code);
    var r = wire.Reader.init(result.payload);
    try testing.expectEqualStrings(text, try r.bytes());
    try r.finish();
}

test "transaction legacy scan CAS pages retain the native cut across writer changes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    const before = arena.blake3Multihash("before");
    const after = arena.blake3Multihash("after");
    try set(engine, "a", null, &before);
    try set(engine, "c", null, &before);
    var scan: Scan = .{};
    defer scan.deinit();

    const first = try request(&scan, engine, .cas, "", 1, 0);
    defer first.deinit(ta);
    const page = try Page.parse(first, .cas);
    defer page.rows.deinit(ta);
    try testing.expect(page.more);
    try testing.expectEqual(1, page.rows.items.len);
    try testing.expectEqualStrings("a", page.rows.items[0].key);
    try testing.expect(scan.active != null);
    try set(engine, "b", null, &after);
    try set(engine, "c", &before, &after);

    const last = try request(&scan, engine, .cas, "a", 1, page.generation);
    defer last.deinit(ta);
    const tail = try Page.parse(last, .cas);
    defer tail.rows.deinit(ta);
    try testing.expect(!tail.more and scan.active == null);
    try testing.expectEqual(page.generation, tail.generation);
    try testing.expectEqual(1, tail.rows.items.len);
    try testing.expectEqualStrings("c", tail.rows.items[0].key);
    try testing.expectEqualSlices(u8, &before, tail.rows.items[0].value);
    try expectRefusal(try request(&scan, engine, .cas, "c", 1, tail.generation), 8, "ScanChanged");
}

test "transaction legacy scan rejects replacement cursors and a different writer directory" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var other = testing.tmpDir(.{});
    defer other.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    const foreign = try testOpen(other.dir);
    defer engine_api.close(foreign);
    const hash = arena.blake3Multihash("value");
    try set(engine, "a", null, &hash);
    try set(engine, "b", null, &hash);
    var scan: Scan = .{};
    defer scan.deinit();

    const first = try request(&scan, engine, .cas, "", 1, 0);
    defer first.deinit(ta);
    try testing.expectEqual(0, first.code);
    const old = std.mem.readInt(u64, first.payload[4..12], .little);
    const native_generation = scan.active.?.generation;
    const replacement = try request(&scan, engine, .cas, "", 1, 0);
    defer replacement.deinit(ta);
    try testing.expectEqual(0, replacement.code);
    const token = std.mem.readInt(u64, replacement.payload[4..12], .little);
    try testing.expect(token > old);
    try testing.expectEqual(native_generation, scan.active.?.generation);
    try expectRefusal(try request(&scan, engine, .cas, "a", 1, old), 8, "ScanChanged");
    try expectRefusal(try request(&scan, engine, .nodes, "", 1, token), 8, "ScanChanged");
    try testing.expectEqual(token, scan.active.?.token);
    try expectRefusal(try request(&scan, foreign, .cas, "a", 1, token), 11, "WrongStore");
    try testing.expect(scan.active == null);
    try expectRefusal(try request(&scan, engine, .cas, "a", 1, token), 8, "ScanChanged");
}

test "transaction legacy scan refuses a changing live inventory and releases its view" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    var unused: [34]u8 = undefined;
    try testing.expectEqual(0, abi.arenaPut(engine, "a", 1, &unused));
    var scan: Scan = .{};
    defer scan.deinit();
    try expectRefusal(try request(&scan, engine, .blobs, "", 0, 0), 3, "InvalidScan");
    const first = try request(&scan, engine, .blobs, "", 1, 0);
    defer first.deinit(ta);
    const page = try Page.parse(first, .blobs);
    defer page.rows.deinit(ta);
    try testing.expect(page.more);
    try testing.expectEqual(0, abi.arenaPut(engine, "b", 1, &unused));
    try expectRefusal(try request(&scan, engine, .blobs, page.rows.items[0].key, 1, page.generation), 8, "ScanChanged");
    try testing.expect(scan.active == null);
    const final = try request(&scan, engine, .blobs, "", 1024, 0);
    defer final.deinit(ta);
    const all = try Page.parse(final, .blobs);
    defer all.rows.deinit(ta);
    try testing.expect(all.generation > page.generation);
    try testing.expect(!all.more and scan.active == null);
    try testing.expectEqual(3, all.rows.items.len);
}

test "transaction legacy scan never opens a new view or inspects a live directory while an append sync is pending" {
    var payload: [20]u8 = @splat(0);
    std.mem.writeInt(u32, payload[8..12], 1, .little);
    for (1..5) |kind| {
        std.mem.writeInt(u32, payload[0..4], @intCast(kind), .little);
        std.mem.writeInt(u64, payload[12..20], 0, .little);
        try std.testing.expect(!Scan.canBypass(&payload));
        std.mem.writeInt(u64, payload[12..20], 7, .little);
        try std.testing.expectEqual(kind <= 2, Scan.canBypass(&payload));
        try std.testing.expect(!Scan.canBypass(payload[0..19]));
    }
}
