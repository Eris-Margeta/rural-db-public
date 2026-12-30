//! Serve verified RLO1 bytes over stdin/stdout for the local media integration test.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const uploads = @import("storage/large_upload.zig");
const rlo = @import("storage/large_object.zig");
const ranges = @import("storage/large_range.zig");
const arena = @import("storage/arena.zig");

const limit = 1 << 20;
const part_size = limit;
const key = "media/active";
const leaf = "store";
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const authority: t.Digest = @splat(4);

fn access(client: u8) tx.Access {
    return .{ .scope = scope, .epoch = 1, .authority = authority, .client = @splat(client), .read = true, .write = true, .maintain = true };
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        if (err == error.InvalidArguments) {
            std.debug.print("usage: transaction_media_fixture PATH_TO_MEDIA ABSOLUTE_PRIVATE_SCRATCH_PARENT\n", .{});
        } else std.debug.print("transaction_media_fixture: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn readPart(io: std.Io, file: std.Io.File, length: u64, offset: u64, scratch: []u8) ![]const u8 {
    const bytes = scratch[0..@intCast(@min(part_size, length - offset))];
    if (try file.readPositionalAll(io, bytes, offset) != bytes.len) return error.SourceChanged;
    return bytes;
}

fn publish(
    io: std.Io,
    file: std.Io.File,
    length: u64,
    store: *tx.Store,
    seed: tx.Seed,
    scratch: []u8,
) !t.Hash {
    const a = store.a;
    var content = std.crypto.hash.Blake3.init(.{});
    var offset: u64 = 0;
    while (offset < length) : (offset += part_size)
        content.update(try readPart(io, file, length, offset, scratch));
    var digest: t.Digest = undefined;
    content.final(&digest);
    const source: uploads.Source = .{ .identity = digest, .revision = 1 };
    const writer = access(5);
    const u: uploads.Upload = .{
        .store = store,
        .access = writer,
        .spec = .{
            .id = @splat(6),
            .result_pin = @splat(7),
            .source = source,
            .length = length,
            .part_size = part_size,
            .raw_blake3 = digest,
            .class = .media,
            .resource = seed.resource,
            .parent = seed.id,
        },
    };
    (try u.begin(source, 1, 1)).deinit(a);
    offset = 0;
    var serial: u64 = 2;
    while (offset < length) : ({
        offset += part_size;
        serial += 1;
    }) {
        const bytes = try readPart(io, file, length, offset, scratch);
        const part = try u.writePart(source, serial, offset / part_size, arena.blake3Multihash(bytes), bytes);
        (part.receipt orelse return error.MissingPartReceipt).deinit(a);
    }
    if (try file.length(io) != length) return error.SourceChanged;
    const complete = try u.finish(source, serial);
    defer complete.receipt.deinit(a);
    const result = try store.commit(writer, .{
        .scope = scope,
        .epoch = writer.epoch,
        .client = writer.client,
        .serial = serial + 1,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = complete.root }},
        .reply = complete.root,
    });
    result.deinit(a);
    return complete.root;
}

const Rights = struct {
    root: t.Hash,
    owner: t.Id,
    length: u64,

    fn allow(context: *anyopaque, request: ranges.Authorization) bool {
        const self: *const Rights = @ptrCast(@alignCast(context));
        if (!request.scope.eql(scope) or !std.meta.eql(self.owner, request.owner) or
            !std.mem.eql(u8, request.binding.key, key) or request.binding.generation != 1 or
            !std.meta.eql(self.root, request.binding.root)) return false;
        if (request.range) |range| return range.start <= range.end and range.end <= self.length;
        return true;
    }
};

const Reply = struct {
    start: u64,
    bytes: []u8,
    used: usize = 0,

    fn append(context: *anyopaque, offset: u64, bytes: []const u8) !void {
        const self: *Reply = @ptrCast(@alignCast(context));
        if (offset != self.start + self.used or bytes.len > self.bytes.len - self.used)
            return error.UnexpectedRange;
        @memcpy(self.bytes[self.used..][0..bytes.len], bytes);
        self.used += bytes.len;
    }
};

const Lane = struct {
    io: std.Io,
    id: usize,
    length: u64,
    handle: ranges.Handle,
    buffer: []u8,
    output: *std.Io.Mutex,
    mutex: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    pending: ?ranges.Range = null,
    eof: bool = false,
    failure: ?anyerror = null,

    fn submit(self: *Lane, range: ranges.Range) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (self.pending != null and self.failure == null)
            self.changed.waitUncancelable(self.io, &self.mutex);
        if (self.failure) |err| return err;
        self.pending = range;
        self.changed.signal(self.io);
    }

    fn stop(self: *Lane) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.eof = true;
        self.changed.signal(self.io);
    }

    fn next(self: *Lane) ?ranges.Range {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (self.pending == null and !self.eof)
            self.changed.waitUncancelable(self.io, &self.mutex);
        return self.pending;
    }

    fn worker(self: *Lane) void {
        while (self.next()) |range| {
            const result = self.reply(range);
            self.mutex.lockUncancelable(self.io);
            result catch |err| {
                self.failure = err;
            };
            self.pending = null;
            self.changed.signal(self.io);
            self.mutex.unlock(self.io);
            if (self.failure != null) return;
        }
    }

    fn reply(self: *Lane, range: ranges.Range) !void {
        const count: usize = @intCast(range.end - range.start);
        var body: Reply = .{ .start = range.start, .bytes = self.buffer[0..count] };
        var budget: ranges.Budget = .{ .bytes = 2 * part_size + 8 * rlo.max_page_bytes, .operations = 8 };
        const total = try self.handle.visit(range, &budget, .{ .context = &body, .visitFn = Reply.append });
        if (total != self.length or body.used != count) return error.UnexpectedRange;

        // Only output is serialized. Both workers may verify ranges in parallel.
        self.output.lockUncancelable(self.io);
        defer self.output.unlock(self.io);
        var buffer: [128]u8 = undefined;
        var writer = std.Io.File.stdout().writerStreaming(self.io, &buffer);
        try writer.interface.print("DATA {d} {d}\n", .{ self.id, count });
        try writer.interface.writeAll(body.bytes);
        try writer.interface.flush();
    }
};

fn readLine(reader: *std.Io.Reader, buffer: []u8) !?[]const u8 {
    var used: usize = 0;
    while (true) {
        const char = reader.takeByte() catch |err| switch (err) {
            error.EndOfStream => if (used == 0) return null else return error.TruncatedRequest,
            else => return err,
        };
        if (char == '\n') return buffer[0..used];
        if (used == buffer.len) return error.RequestTooLong;
        buffer[used] = char;
        used += 1;
    }
}

fn decimal(token: []const u8) !u64 {
    for (token) |char| if (char < '0' or char > '9') return error.InvalidRequest;
    return std.fmt.parseInt(u64, token, 10) catch error.InvalidRequest;
}

fn protocol(io: std.Io, lanes: *[2]Lane, length: u64) !void {
    var input_buf: [1024]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(io, &input_buf);
    var line_buf: [64]u8 = undefined;
    while (try readLine(&input.interface, &line_buf)) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        const lane = try decimal(fields.next() orelse return error.InvalidRequest);
        const start = try decimal(fields.next() orelse return error.InvalidRequest);
        const end = try decimal(fields.next() orelse return error.InvalidRequest);
        if (fields.next() != null or lane >= lanes.len or start > end or end > length or end - start > limit)
            return error.InvalidRequest;
        try lanes[@intCast(lane)].submit(.{ .start = start, .end = end });
    }
}

fn ready(io: std.Io, length: u64) !void {
    var buffer: [128]u8 = undefined;
    var writer = std.Io.File.stdout().writerStreaming(io, &buffer);
    try writer.interface.print("READY {d}\n", .{length});
    try writer.interface.flush();
}

fn serve(io: std.Io, lanes: *[2]Lane, length: u64) !void {
    var threads: [2]?std.Thread = @splat(null);
    const result = blk: {
        for (lanes, &threads) |*lane, *thread|
            thread.* = std.Thread.spawn(.{}, Lane.worker, .{lane}) catch |err| break :blk err;
        ready(io, length) catch |err| break :blk err;
        break :blk protocol(io, lanes, length);
    };
    for (lanes) |*lane| lane.stop();
    for (threads) |thread| if (thread) |started| started.join();
    try result;
    for (lanes) |lane| if (lane.failure) |err| return err;
}

fn run(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3 or !std.fs.path.isAbsolute(args[2])) return error.InvalidArguments;
    const io = init.io;
    const a = init.gpa;
    const file = try std.Io.Dir.cwd().openFile(io, args[1], .{});
    defer file.close(io);
    const info = try file.stat(io);
    if (info.kind != .file or info.size == 0) return error.InvalidMediaFile;
    const length = info.size;
    const count = (length - 1) / part_size + 1;

    const parent = try std.Io.Dir.openDirAbsolute(io, args[2], .{ .follow_symlinks = false });
    defer parent.close(io);
    var entropy: [12]u8 = undefined;
    try io.randomSecure(&entropy);
    const name = "rlo-media-" ++ std.fmt.bytesToHex(entropy, .lower);
    try parent.createDir(io, name, .fromMode(0o700));
    defer parent.deleteTree(io, name) catch |err| std.debug.panic("cannot clean fixture store: {s}", .{@errorName(err)});
    const directory = try parent.openDir(io, name, .{ .follow_symlinks = false });
    defer directory.close(io);

    const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(8), .unit_id = @splat(9) }, .id = @splat(10), .maximum = length };
    const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = authority, .max_replies = count + 10 };
    try tx.create(a, io, directory, leaf, config, &.{seed});
    var store = try tx.open(a, io, directory, leaf, config);
    defer store.close();
    const scratch = try a.alloc(u8, 2 * limit);
    defer a.free(scratch);
    const root = try publish(io, file, length, &store, seed, scratch[0..part_size]);

    var registrar = ranges.Registrar.init(&store);
    defer registrar.deinit() catch unreachable;
    var rights: [2]Rights = undefined;
    var lanes: [2]Lane = undefined;
    var output: std.Io.Mutex = .init;
    var acquired: usize = 0;
    defer for (lanes[0..acquired]) |lane| {
        // The entire isolated domain is removed after closing its reader leases.
        _ = lane.handle.detach() catch unreachable;
    };
    for (&rights, &lanes, 0..) |*grant, *lane, index| {
        const reader = access(@intCast(11 + index));
        grant.* = .{ .root = root, .owner = reader.client, .length = length };
        const opened = try registrar.acquire(reader, .{
            .binding = .{ .key = key, .generation = 1, .root = root },
            .pin_id = @splat(@intCast(13 + index)),
            .serial = 1,
        }, .{ .context = grant, .allow = Rights.allow });
        opened.receipt.deinit(a);
        lane.* = .{
            .io = io,
            .id = index,
            .length = length,
            .handle = opened.handle,
            .buffer = scratch[index * limit ..][0..limit],
            .output = &output,
        };
        acquired += 1;
    }
    try serve(io, &lanes, length);
}
