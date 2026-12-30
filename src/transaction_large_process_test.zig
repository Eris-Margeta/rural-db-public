//! Standalone integration fixture. Set RURAL_LARGE_UPLOAD_MODE=smoke or full
//! and RURAL_LARGE_UPLOAD_SCRATCH to an existing absolute scratch directory.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const uploads = @import("storage/large_upload.zig");
const rlo = @import("storage/large_object.zig");
const ranges = @import("storage/large_range.zig");
const arena = @import("storage/arena.zig");
const slots = @import("storage/transaction_slots.zig");
const Blake3 = std.crypto.hash.Blake3;

const a = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 2048 };
const access: tx.Access = .{ .scope = scope, .client = @splat(5), .authority = config.authority, .epoch = config.epoch, .read = true, .write = true, .maintain = true };
const source: uploads.Source = .{ .identity = @splat(6), .revision = 7 };
const part_size = rlo.max_part_size;
const tail_size = 131071;
const four_gib: u64 = 1 << 32;
const max_parts = four_gib / part_size + 1;
const leaf = "store";
const key = "media/active";

// Every aligned 64-byte block starts with its unique absolute block number.
// The rest is mixed from absolute position so parts are neither repeated nor sparse.
fn wordAt(index: u64) u64 {
    if (index % 8 == 0) return index / 8;
    var x = index +% 0x9e3779b97f4a7c15;
    x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
    x = (x ^ (x >> 27)) *% 0x94d049bb133111eb;
    return x ^ (x >> 31);
}

fn byteAt(offset: u64) u8 {
    return @truncate(wordAt(offset / 8) >> @as(u6, @intCast((offset % 8) * 8)));
}

pub fn generate(scratch: []u8, length: u64, index: u64) []const u8 {
    const start = index * part_size;
    const count: usize = @intCast(@min(part_size, length - start));
    var offset: usize = 0;
    while (offset + 8 <= count) : (offset += 8)
        std.mem.writeInt(u64, scratch[offset..][0..8], wordAt((start + offset) / 8), .little);
    while (offset < count) : (offset += 1)
        scratch[offset] = byteAt(start + offset);
    return scratch[0..count];
}

fn upload(store: *tx.Store, seed: tx.Seed, length: u64, raw: t.Digest) uploads.Upload {
    return .{
        .store = store,
        .access = access,
        .spec = .{
            .id = @splat(9),
            .result_pin = @splat(10),
            .source = source,
            .length = length,
            .part_size = part_size,
            .raw_blake3 = raw,
            .class = .media,
            .resource = seed.resource,
            .parent = seed.id,
        },
    };
}

fn put(u: uploads.Upload, serial: *u64, index: u64, expected: t.Hash, scratch: []u8, accepted: []bool) !void {
    try expect(!accepted[@intCast(index)]);
    const part = try u.writePart(source, serial.*, index, expected, generate(scratch, u.spec.length, index));
    const receipt = part.receipt orelse return error.MissingPartReceipt;
    defer receipt.deinit(a);
    try expect(!receipt.replayed);
    try expectEqual(expected, part.address);
    accepted[@intCast(index)] = true;
    serial.* += 1;
}

fn cut(_: *anyopaque, step: slots.Step) !void {
    if (step == .directory_sync) return error.InterruptedPublication;
}

fn fillMissing(u: uploads.Upload, serial: *u64, expected: []const t.Hash, scratch: []u8, accepted: []bool) !void {
    var intervals: [1]uploads.Interval = undefined;
    var wrong = source;
    wrong.revision += 1;
    try std.testing.expectError(error.SourceChanged, u.missing(wrong, null, &intervals, 80, 1));
    var cursor: ?uploads.Cursor = null;
    var generation: ?u64 = null;
    var pages: usize = 0;
    var last: u64 = 0;
    var transferred: usize = 0;
    const expected_missing = std.mem.countScalar(bool, accepted, false);
    while (true) {
        const page = try u.missing(source, cursor, &intervals, 80, if (pages == 0) 1 else 7);
        pages += 1;
        try expect(pages <= accepted.len + 1);
        if (generation) |g| try expectEqual(g, page.generation) else generation = page.generation;
        for (page.intervals) |gap| {
            try expect(gap.first >= last and gap.first < gap.end and gap.end <= accepted.len);
            for (gap.first..gap.end) |index| {
                try put(u, serial, index, expected[index], scratch, accepted);
                transferred += 1;
            }
            last = gap.end;
        }
        const next = page.next orelse break;
        if (cursor) |old| try expect(!std.mem.eql(u8, &old, &next));
        cursor = next;
    }
    try expect(pages > 1);
    try expectEqual(expected_missing, transferred);
    try expect(std.mem.allEqual(bool, accepted, true));
}

const Authorization = struct {
    root: t.Hash,
    length: u64,

    fn allow(context: *anyopaque, request: ranges.Authorization) bool {
        const self: *const Authorization = @ptrCast(@alignCast(context));
        if (!request.scope.eql(scope) or !std.meta.eql(request.owner, access.client) or
            !std.mem.eql(u8, request.binding.key, key) or request.binding.generation != 1 or
            !std.meta.eql(request.binding.root, self.root)) return false;
        if (request.range) |range| return range.start <= range.end and range.end <= self.length;
        return true;
    }
};

const Sink = struct {
    next: u64 = 0,
    end: u64 = 0,
    content: Blake3 = Blake3.init(.{}),
    check_bytes: bool = false,
    crossed: bool = false,

    fn append(context: *anyopaque, offset: u64, bytes: []const u8) !void {
        const self: *Sink = @ptrCast(@alignCast(context));
        if (offset != self.next or bytes.len == 0 or bytes.len > self.end - self.next)
            return error.UnexpectedRange;
        if (self.check_bytes) {
            for (bytes, 0..) |byte, i| try expectEqual(byteAt(offset + i), byte);
        }
        self.content.update(bytes);
        self.next += bytes.len;
        self.crossed = self.crossed or self.next > four_gib;
    }

    fn read(self: *Sink, handle: ranges.Handle, end: u64, length: u64, max_parts_per_call: u64) !void {
        self.end = end;
        var budget: ranges.Budget = .{
            .bytes = max_parts_per_call * part_size + 8 * rlo.max_page_bytes,
            .operations = 8,
        };
        try expectEqual(length, try handle.visit(.{ .start = self.next, .end = end }, &budget, .{ .context = self, .visitFn = append }));
        try expectEqual(end, self.next);
    }
};

fn verifyRanges(store: *tx.Store, root: t.Hash, length: u64, serial: u64, raw: t.Digest) !void {
    const published = try store.commit(access, .{
        .scope = scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = root }},
        .reply = root,
    });
    published.deinit(a);

    var registrar = ranges.Registrar.init(store);
    defer registrar.deinit() catch unreachable;
    var authorization: Authorization = .{ .root = root, .length = length };
    const grant = try registrar.acquire(access, .{
        .binding = .{ .key = key, .root = root, .generation = 1 },
        .pin_id = @splat(11),
        .serial = serial + 1,
    }, .{ .context = &authorization, .allow = Authorization.allow });
    grant.receipt.deinit(a);
    errdefer _ = grant.handle.detach() catch {};

    var probe: Sink = .{ .check_bytes = true };
    const boundaries = [_]u64{ part_size, @min(length - tail_size, part_size * rlo.fanout), length - tail_size };
    for (boundaries) |boundary| {
        probe.next = boundary - 17;
        try probe.read(grant.handle, boundary + 31, length, 2);
    }
    try expectEqual(length > four_gib, probe.crossed);
    probe.next = length - 33;
    try probe.read(grant.handle, length, length, 1);

    var stream: Sink = .{};
    const window_parts = 3;
    while (stream.next < length) {
        const end = @min(stream.next + window_parts * part_size, length);
        try stream.read(grant.handle, end, length, window_parts);
    }
    var digest: t.Digest = undefined;
    stream.content.final(&digest);
    try expectEqual(raw, digest);
    try expectEqual(length > four_gib, stream.crossed);
    (try grant.handle.release(serial + 2)).deinit(a);
}

test "RLO1 process resumes and streams a procedural object across the configured boundary" {
    const mode = std.testing.environ.getPosix("RURAL_LARGE_UPLOAD_MODE") orelse "smoke";
    const length: u64 = if (std.mem.eql(u8, mode, "full"))
        four_gib + tail_size
    else if (std.mem.eql(u8, mode, "smoke"))
        2 * part_size + tail_size
    else
        return error.InvalidLargeUploadMode;
    const path = std.testing.environ.getPosix("RURAL_LARGE_UPLOAD_SCRATCH") orelse {
        if (length > four_gib) return error.MissingLargeUploadScratch;
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        return exercise(tmp.dir, length);
    };
    if (!std.fs.path.isAbsolute(path)) return error.InvalidLargeUploadScratch;
    const parent = try std.Io.Dir.openDirAbsolute(io, path, .{ .follow_symlinks = false });
    defer parent.close(io);
    var random: [12]u8 = undefined;
    try io.randomSecure(&random);
    const name = "rlo-process-" ++ std.fmt.bytesToHex(random, .lower);
    try parent.createDir(io, name, .fromMode(0o700));
    defer parent.deleteTree(io, name) catch |err| std.debug.panic("cannot clean RLO1 process test scratch: {s}", .{@errorName(err)});
    const directory = try parent.openDir(io, name, .{ .follow_symlinks = false });
    defer directory.close(io);
    try exercise(directory, length);
}

fn exercise(directory: std.Io.Dir, length: u64) !void {
    const scratch = try a.alloc(u8, part_size);
    defer a.free(scratch);
    const count: usize = @intCast((length - 1) / part_size + 1);
    var expected: [max_parts]t.Hash = undefined;
    var accepted: [max_parts]bool = @splat(false);
    var content = Blake3.init(.{});
    for (expected[0..count], 0..) |*address, i| {
        const bytes = generate(scratch, length, i);
        content.update(bytes);
        address.* = arena.blake3Multihash(bytes);
        for (expected[0..i]) |earlier| try expect(!std.meta.eql(address.*, earlier));
    }
    var raw: t.Digest = undefined;
    content.final(&raw);

    const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(12), .unit_id = @splat(13) }, .id = @splat(14), .maximum = length };
    try tx.create(a, io, directory, leaf, config, &.{seed});
    var serial: u64 = 2;
    {
        var store = try tx.open(a, io, directory, leaf, config);
        defer store.close();
        const u = upload(&store, seed, length, raw);
        (try u.begin(source, 1, 1)).deinit(a);

        // Start at the sparse tail, then publish alternating parts near the
        // beginning. The final publication loses its reply after slot rename.
        try put(u, &serial, count - 1, expected[count - 1], scratch, accepted[0..count]);
        const last_initial = @min(254, (count - 2) & ~@as(usize, 1));
        var index: usize = 0;
        while (index < last_initial) : (index += 2)
            try put(u, &serial, index, expected[index], scratch, accepted[0..count]);
        var dummy: u8 = 0;
        store.hook = .{ .context = &dummy, .visit = cut };
        try std.testing.expectError(error.OutcomeUnknown, u.writePart(source, serial, index, expected[index], generate(scratch, length, index)));
        // The published successor is visible on reopen. Reconciliation must
        // find this part even though WritePart reported an unknown outcome.
        accepted[index] = true;
        serial += 1;
    }

    var root: t.Hash = undefined;
    var reply: []u8 = undefined;
    var generation: u64 = undefined;
    {
        var store = try tx.open(a, io, directory, leaf, config);
        defer store.close();
        const u = upload(&store, seed, length, raw);
        try fillMissing(u, &serial, expected[0..count], scratch, accepted[0..count]);
        try expectEqual(@as(u64, count) + 2, serial);
        const done = try u.finish(source, serial);
        defer done.receipt.deinit(a);
        try expect(!done.receipt.replayed);
        root = done.root;
        generation = done.receipt.generation;
        reply = try a.dupe(u8, done.receipt.bytes);
    }
    defer a.free(reply);
    {
        var store = try tx.open(a, io, directory, leaf, config);
        defer store.close();
        const u = upload(&store, seed, length, raw);
        const replay = try u.finish(source, serial);
        defer replay.receipt.deinit(a);
        try expect(replay.receipt.replayed);
        try expectEqual(root, replay.root);
        try expectEqual(generation, replay.receipt.generation);
        try std.testing.expectEqualSlices(u8, reply, replay.receipt.bytes);
        try verifyRanges(&store, root, length, serial + 1, raw);
    }
}
