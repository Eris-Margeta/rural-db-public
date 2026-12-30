//! Test-only checkpoint for quantized embeddings and a column-sharded dense head.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const uploads = @import("storage/large_upload.zig");
const ranges = @import("storage/large_range.zig");
const rlo = @import("storage/large_object.zig");
const slots = @import("storage/transaction_slots.zig");
const arena = @import("storage/arena.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = @splat(4), .max_replies = 128 };
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(6), .unit_id = @splat(7) }, .id = @splat(8), .maximum = 17 << 20 };
const leaf = "model";
const keys = [_][]const u8{ "model/checkpoint", "model/embeddings", "model/head/left", "model/head/right" };
const part_size = 1 << 20;
const width = 1024;
const half = width / 2;
const vocabulary = 16384;
const labels = 12288;
const first_revision = 3;
const next_revision = 4;
const dependency_version = 2;
const fixture_data = 1;
const allowed_local_inference = 1;
const header_size = 32;
const entry_size = @sizeOf(t.Hash) + @sizeOf(u64);
const manifest_size = header_size + 3 * entry_size;
// Token 1023 and output 2047 straddle part boundaries after the shard header.
const tokens = [_]usize{ 1, 1023, 5000, 16383 };
const factors = [_]i32{ 2, -1, 3, 1 };
const candidates = [_]usize{ 2047, 4097, 12287 };

const Role = enum(u32) {
    embedding,
    left,
    right,

    fn rowWidth(self: Role) usize {
        return if (self == .embedding) width else half;
    }

    fn rows(self: Role) usize {
        return if (self == .embedding) vocabulary else labels;
    }

    fn length(self: Role) usize {
        return header_size + self.rowWidth() * self.rows();
    }

    fn header(self: Role, revision: u32) [header_size]u8 {
        const feature_start: u32 = if (self == .right) half else 0;
        const tensor_revision = if (self == .embedding) first_revision else revision;
        return record("QSH1", .{ tensor_revision, @intFromEnum(self), @intCast(self.rowWidth()), @intCast(self.rows()), feature_start, dependency_version, 8 });
    }
};
const roles = [_]Role{ .embedding, .left, .right };
const embedding_parts = (Role.embedding.length() - 1) / part_size + 1;
const lengths = [3]usize{ Role.embedding.length(), Role.left.length(), Role.right.length() };

fn manifestHeader(revision: u32, dependency: u32) [header_size]u8 {
    return record("QCP1", .{ revision, vocabulary, width, labels, dependency, fixture_data, allowed_local_inference });
}

fn record(comptime magic: *const [4]u8, fields: [7]u32) [header_size]u8 {
    var bytes: [header_size]u8 = undefined;
    bytes[0..4].* = magic.*;
    for (fields, 0..) |value, index|
        std.mem.writeInt(u32, bytes[4 + index * 4 ..][0..4], value, .little);
    return bytes;
}

fn access(client: u8) tx.Access {
    return .{ .scope = scope, .epoch = 1, .authority = config.authority, .client = @splat(client), .read = true, .write = true, .maintain = true };
}
const writer = access(5);

fn coefficient(role: Role, row: usize, column: usize) i32 {
    var x = (@as(u32, @intCast(row)) *% 0x9e3779b9) ^
        (@as(u32, @intCast(column)) *% 0x85ebca6b) ^
        ((@intFromEnum(role) + 1) *% 0xc2b2ae35);
    x ^= x >> 16;
    x *%= 0x7feb352d;
    x ^= x >> 15;
    return @as(i32, @intCast(x % 127)) - 63;
}

const Source = struct {
    role: Role,
    revision: u32,
    size: usize,
    addresses: [embedding_parts]t.Hash = undefined,
    count: usize,
    digest: t.Digest = undefined,

    fn part(self: Source, index: usize, scratch: []u8) []const u8 {
        const start = index * part_size;
        const bytes = scratch[0..@min(part_size, self.size - start)];
        const header = self.role.header(self.revision);
        for (bytes, start..) |*byte, offset| {
            byte.* = if (offset < header_size) header[offset] else weight: {
                const cell = offset - header_size;
                const row = cell / self.role.rowWidth();
                const col = cell % self.role.rowWidth();
                const delta: i32 = if (self.revision == next_revision and self.role != .embedding and row == candidates[0] and col == 0) 1 else 0;
                const weight: i8 = @intCast(coefficient(self.role, row, col) + delta);
                break :weight @bitCast(weight);
            };
        }
        return bytes;
    }

    fn plan(role: Role, revision: u32, size: usize, scratch: []u8) Source {
        var self: Source = .{ .role = role, .revision = revision, .size = size, .count = (size - 1) / part_size + 1 };
        var h = std.crypto.hash.Blake3.init(.{});
        for (self.addresses[0..self.count], 0..) |*address, index| {
            const bytes = self.part(index, scratch);
            h.update(bytes);
            address.* = arena.blake3Multihash(bytes);
        }
        h.final(&self.digest);
        return self;
    }

    fn upload(self: Source, store: *tx.Store, id: u8) uploads.Upload {
        return .{
            .store = store,
            .access = writer,
            .spec = .{
                .id = @splat(id),
                .result_pin = @splat(id + 3),
                .source = .{ .identity = self.digest, .revision = self.revision },
                .length = self.size,
                .part_size = part_size,
                .raw_blake3 = self.digest,
                .class = .model,
                .resource = seed.resource,
                .parent = seed.id,
            },
        };
    }

    fn put(self: Source, u: uploads.Upload, index: usize, serial: u64, scratch: []u8) !void {
        const result = try u.writePart(u.spec.source, serial, index, self.addresses[index], self.part(index, scratch));
        const receipt = result.receipt orelse return error.MissingPartReceipt;
        defer receipt.deinit(a);
        try e.expect(!receipt.replayed);
    }
};

fn cut(_: *anyopaque, step: slots.Step) !void {
    if (step == .directory_sync) return error.InterruptedPublication;
}

fn resumeEmbedding(u: uploads.Upload, source: Source, scratch: []u8, serial: *u64) !void {
    var cursor: ?uploads.Cursor = null;
    var intervals: [1]uploads.Interval = undefined;
    var generation: ?u64 = null;
    var visited = [_]bool{false} ** embedding_parts;
    var pages: usize = 0;
    while (true) {
        const pending = try u.missing(u.spec.source, cursor, &intervals, 80, 1);
        pages += 1;
        try e.expect(pages <= source.count + 1);
        if (generation) |old| try e.expectEqual(old, pending.generation) else generation = pending.generation;
        for (pending.intervals) |gap| {
            try e.expect(gap.first < gap.end and gap.end <= source.count);
            for (gap.first..gap.end) |index| {
                try e.expect(index != 0 and index != 3 and index != source.count - 1);
                try e.expect(!visited[index]);
                try source.put(u, index, serial.*, scratch);
                visited[index] = true;
                serial.* += 1;
            }
        }
        cursor = pending.next orelse break;
    }
    try e.expect(pages > 1);
    try e.expectEqual(@as(usize, source.count - 3), std.mem.countScalar(bool, &visited, true));
}

const Binding = struct {
    root: t.Hash,
    generation: u64,
};

const Plan = struct {
    roots: [3]t.Hash,
    declared_lengths: [3]usize = lengths,
    revision: u32 = first_revision,
    dependency: u32 = dependency_version,
    omit: ?Role = null,
};

fn at(store: *tx.Store, generation: u64) !tx.Page {
    return store.readAt(writer, .{ .scope = scope, .generation = generation, .keys = &keys, .credit = 2048 });
}

fn publish(store: *tx.Store, serial: u64, plan: Plan) !u64 {
    var payload: [manifest_size]u8 = undefined;
    payload[0..header_size].* = manifestHeader(plan.revision, plan.dependency);
    for (plan.roots, plan.declared_lengths, 0..) |root, length, index| {
        const entry = payload[header_size + index * entry_size ..][0..entry_size];
        entry[0..@sizeOf(t.Hash)].* = root;
        std.mem.writeInt(u64, entry[@sizeOf(t.Hash)..], length, .little);
    }
    const manifest = try store.stage(writer, &payload);
    const latest = try store.describe(writer, .{ .scope = scope });
    const page = try at(store, latest.generation);
    defer page.deinit(a);
    try e.expectEqual(keys.len, page.entries.len);
    var expected: [keys.len]t.Expected = undefined;
    var writes: [keys.len]t.Write = undefined;
    var targets = [_]?t.Hash{ manifest, plan.roots[0], plan.roots[1], plan.roots[2] };
    if (plan.omit) |omitted| targets[@intFromEnum(omitted) + 1] = null;
    for (page.entries, &expected, &writes, keys, targets) |entry, *old, *new, key, address| {
        try e.expectEqualStrings(key, entry.key);
        old.* = .{ .key = key, .generation = entry.value.generation, .address = entry.value.address };
        new.* = .{ .key = key, .address = address };
    }
    const result = try store.commit(writer, .{
        .scope = scope,
        .epoch = writer.epoch,
        .client = writer.client,
        .serial = serial,
        .expected = &expected,
        .writes = &writes,
        .reply = manifest,
    });
    defer result.deinit(a);
    return result.generation;
}

const Index = struct { revision: u32, bindings: [3]Binding };

fn checkpoint(store: *tx.Store, generation: u64) !Index {
    const page = try at(store, generation);
    defer page.deinit(a);
    if (page.entries.len != keys.len or page.next != null) return error.IncompleteCheckpoint;
    for (keys, page.entries) |key, entry| {
        if (!std.mem.eql(u8, key, entry.key)) return error.IncompleteCheckpoint;
    }
    const index = page.entries[0].value;
    const manifest = index.address orelse return error.MissingCheckpoint;
    const payload = try store.boundPayload(writer, keys[0], index.generation, manifest, manifest_size);
    defer a.free(payload);
    if (payload.len != manifest_size) return error.InconsistentCheckpoint;
    const revision = std.mem.readInt(u32, payload[4..8], .little);
    if (revision != first_revision and revision != next_revision) return error.InconsistentCheckpoint;
    const dependency = std.mem.readInt(u32, payload[20..24], .little);
    if (dependency != dependency_version) return error.StaleDependency;
    if (!std.mem.eql(u8, payload[0..header_size], &manifestHeader(revision, dependency)))
        return error.InconsistentCheckpoint;
    var result: Index = .{ .revision = revision, .bindings = undefined };
    for (roles, page.entries[1..], &result.bindings, 0..) |role, bound, *binding, i| {
        const entry = payload[header_size + i * entry_size ..][0..entry_size];
        const address = bound.value.address orelse return error.MissingShard;
        if (!std.mem.eql(u8, &address, entry[0..@sizeOf(t.Hash)]) or
            std.mem.readInt(u64, entry[@sizeOf(t.Hash)..], .little) != role.length())
            return error.InconsistentCheckpoint;
        binding.* = .{ .root = address, .generation = bound.value.generation };
    }
    return result;
}

const Shard = struct {
    role: Role,
    revision: u32,
    caller: tx.Access,
    binding: Binding,
    handle: ?ranges.Handle = null,
    charged: u64 = 0,

    fn allow(context: *anyopaque, request: ranges.Authorization) bool {
        const self: *const Shard = @ptrCast(@alignCast(context));
        const key = keys[@intFromEnum(self.role) + 1];
        if (!request.scope.eql(scope) or !std.meta.eql(request.owner, self.caller.client) or
            !std.mem.eql(u8, key, request.binding.key) or self.binding.generation != request.binding.generation or
            !std.meta.eql(self.binding.root, request.binding.root)) return false;
        if (request.range) |seek| return seek.end <= self.role.length();
        return true;
    }

    fn open(self: *Shard, registrar: *ranges.Registrar, pin: t.Id) !void {
        const grant = try registrar.acquire(self.caller, .{
            .binding = .{ .key = keys[@intFromEnum(self.role) + 1], .generation = self.binding.generation, .root = self.binding.root },
            .pin_id = pin,
            .serial = 1,
        }, .{ .context = self, .allow = allow });
        grant.receipt.deinit(a);
        self.handle = grant.handle;
        errdefer self.close();
        var header: [header_size]u8 = undefined;
        try self.read(0, &header);
        if (!std.mem.eql(u8, &header, &self.role.header(self.revision))) return error.InconsistentShard;
    }

    fn close(self: *Shard) void {
        if (self.handle) |handle| {
            _ = handle.detach() catch unreachable;
            self.handle = null;
        }
    }

    const Sink = struct {
        start: u64,
        output: []u8,
        used: usize = 0,

        fn append(context: *anyopaque, offset: u64, bytes: []const u8) !void {
            const self: *Sink = @ptrCast(@alignCast(context));
            if (offset != self.start + self.used or bytes.len > self.output.len - self.used)
                return error.InconsistentShard;
            @memcpy(self.output[self.used..][0..bytes.len], bytes);
            self.used += bytes.len;
        }
    };

    fn read(self: *Shard, offset: u64, output: []u8) !void {
        var sink: Sink = .{ .start = offset, .output = output };
        const ceiling = 2 * part_size + rlo.max_page_bytes;
        var budget: ranges.Budget = .{ .bytes = ceiling, .operations = 3 };
        const total = try self.handle.?.visit(.{ .start = offset, .end = offset + output.len }, &budget, .{ .context = &sink, .visitFn = Sink.append });
        if (total < self.role.length()) return error.TruncatedShard;
        if (sink.used != output.len or total != self.role.length()) return error.InconsistentShard;
        self.charged += ceiling - budget.bytes;
    }
};

const Model = struct {
    shards: [3]Shard = undefined,
    opened: usize = 0,

    fn open(self: *Model, store: *tx.Store, registrar: *ranges.Registrar, generation: u64, base: u8) !void {
        const index = try checkpoint(store, generation);
        errdefer self.close();
        for (roles, index.bindings, &self.shards, 0..) |role, binding, *shard, i| {
            const client = base + @as(u8, @intCast(i));
            shard.* = .{ .role = role, .revision = index.revision, .caller = access(client), .binding = binding };
            try shard.open(registrar, @splat(client + 40));
            self.opened += 1;
        }
    }

    fn close(self: *Model) void {
        for (self.shards[0..self.opened]) |*shard| shard.close();
        self.opened = 0;
    }

    fn infer(self: *Model) ![candidates.len]i64 {
        if (self.opened != roles.len) return error.IncompleteCheckpoint;
        return score(&self.shards);
    }
};

fn score(shards: *[3]Shard) ![candidates.len]i64 {
    var features: [width]i32 = @splat(0);
    var embedding: [width]u8 = undefined;
    for (tokens, factors) |token, factor| {
        try shards[0].read(header_size + token * width, &embedding);
        for (&features, embedding) |*feature, byte| {
            const signed: i8 = @bitCast(byte);
            feature.* += factor * signed;
        }
    }
    var results: [candidates.len]i64 = @splat(0);
    var row: [half]u8 = undefined;
    for (shards[1..], 0..) |*shard, split| {
        for (candidates, &results) |candidate, *result| {
            try shard.read(header_size + candidate * half, &row);
            for (features[split * half ..][0..half], row) |feature, weight| {
                const signed: i8 = @bitCast(weight);
                result.* += @as(i64, feature) * signed;
            }
        }
    }
    return results;
}

fn reference() [candidates.len]i64 {
    // Direct source calculation uses no decoded buffers, offsets or shard selection.
    var results: [candidates.len]i64 = @splat(0);
    for (candidates, &results) |label, *sum| {
        for (tokens, factors) |token, factor| {
            for (0..half) |col| {
                sum.* += @as(i64, factor) * coefficient(.embedding, token, col) * coefficient(.left, label, col);
                sum.* += @as(i64, factor) * coefficient(.embedding, token, half + col) * coefficient(.right, label, col);
            }
        }
    }
    return results;
}

fn complete(u: uploads.Upload, serial: *u64) !t.Hash {
    const done = try u.finish(u.spec.source, serial.*);
    defer done.receipt.deinit(a);
    serial.* += 1;
    return done.root;
}

fn transfer(store: *tx.Store, source: Source, id: u8, serial: *u64, scratch: []u8) !t.Hash {
    const u = source.upload(store, id);
    const quota = (try store.balance(writer, seed.resource, seed.id)).?;
    (try u.begin(u.spec.source, serial.*, quota.generation)).deinit(a);
    serial.* += 1;
    for (0..source.count) |index| {
        try source.put(u, index, serial.*, scratch);
        serial.* += 1;
    }
    return complete(u, serial);
}

test "RLO1 model fixture resumes a checkpoint and evaluates sparse quantized tensors" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const scratch = try a.alloc(u8, part_size);
    defer a.free(scratch);
    const embed = Source.plan(.embedding, first_revision, Role.embedding.length(), scratch);
    try tx.create(a, io, tmp.dir, leaf, config, &.{seed});
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const u = embed.upload(&store, 10);
        (try u.begin(u.spec.source, 1, 1)).deinit(a);
        try embed.put(u, 0, 2, scratch);
        try embed.put(u, embed.count - 1, 3, scratch);
        try e.expectError(error.IncompleteUpload, u.finish(u.spec.source, 4));
        const status = try store.describe(writer, .{ .scope = scope });
        try e.expectError(error.MissingCheckpoint, checkpoint(&store, status.generation));
        var hook_context: u8 = 0;
        store.hook = .{ .context = &hook_context, .visit = cut };
        try e.expectError(error.OutcomeUnknown, embed.put(u, 3, 4, scratch));
    }
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var serial: u64 = 5;
    const u = embed.upload(&store, 10);
    try resumeEmbedding(u, embed, scratch, &serial);
    const embedding = try complete(u, &serial);
    const left = try transfer(&store, Source.plan(.left, first_revision, Role.left.length(), scratch), 11, &serial, scratch);
    const right = try transfer(&store, Source.plan(.right, first_revision, Role.right.length(), scratch), 12, &serial, scratch);
    const roots = [3]t.Hash{ embedding, left, right };

    const generation = try publish(&store, serial, .{ .roots = roots });
    serial += 1;
    var registrar = ranges.Registrar.init(&store);
    defer registrar.deinit() catch unreachable;
    var original: Model = .{};
    defer original.close();
    try original.open(&store, &registrar, generation, 20);
    const expected = reference();
    try e.expectEqual([candidates.len]i64{ 39288, 88792, -157309 }, expected);
    try e.expectEqual(expected, try original.infer());
    for (original.shards) |shard| try e.expect(shard.charged < shard.role.length());

    var refused: Model = .{};
    defer refused.close();
    const absent = try publish(&store, serial, .{ .roots = roots, .omit = .right });
    serial += 1;
    try e.expectError(error.MissingShard, refused.open(&store, &registrar, absent, 50));
    try e.expectError(error.IncompleteCheckpoint, refused.infer());

    var wrong_lengths = lengths;
    wrong_lengths[2] += 1;
    const inconsistent = try publish(&store, serial, .{ .roots = roots, .declared_lengths = wrong_lengths });
    serial += 1;
    try e.expectError(error.InconsistentCheckpoint, refused.open(&store, &registrar, inconsistent, 53));
    try e.expectError(error.IncompleteCheckpoint, refused.infer());

    const swapped = try publish(&store, serial, .{ .roots = .{ embedding, right, left } });
    serial += 1;
    try e.expectError(error.InconsistentShard, refused.open(&store, &registrar, swapped, 56));
    try e.expectError(error.IncompleteCheckpoint, refused.infer());

    const stale = try publish(&store, serial, .{ .roots = roots, .dependency = dependency_version - 1 });
    serial += 1;
    try e.expectError(error.StaleDependency, refused.open(&store, &registrar, stale, 59));
    try e.expectError(error.IncompleteCheckpoint, refused.infer());

    // A real, correctly hashed RLO1 tree can still be too short for the tensor
    // declared in the persisted checkpoint and its role header.
    const short_source = Source.plan(.right, first_revision, Role.right.length() - 1, scratch);
    const short_right = try transfer(&store, short_source, 40, &serial, scratch);
    const truncated = try publish(&store, serial, .{ .roots = .{ embedding, left, short_right } });
    serial += 1;
    try e.expectError(error.TruncatedShard, refused.open(&store, &registrar, truncated, 62));
    try e.expectError(error.IncompleteCheckpoint, refused.infer());

    const next_left = try transfer(&store, Source.plan(.left, next_revision, Role.left.length(), scratch), 41, &serial, scratch);
    const next_right = try transfer(&store, Source.plan(.right, next_revision, Role.right.length(), scratch), 42, &serial, scratch);
    const next = try publish(&store, serial, .{ .roots = .{ embedding, next_left, next_right }, .revision = next_revision });
    var updated: Model = .{};
    defer updated.close();
    try updated.open(&store, &registrar, next, 30);
    try e.expectEqual(original.shards[0].binding.root, updated.shards[0].binding.root);
    try e.expect(!std.meta.eql(left, updated.shards[1].binding.root));
    try e.expect(!std.meta.eql(right, updated.shards[2].binding.root));
    var expected_next = expected;
    for (tokens, factors) |token, factor| {
        expected_next[0] += @as(i64, factor) * (coefficient(.embedding, token, 0) + coefficient(.embedding, token, half));
    }
    try e.expectEqual([candidates.len]i64{ 38867, 88792, -157309 }, expected_next);
    try e.expectEqual(expected_next, try updated.infer());
    try e.expectEqual(expected, try original.infer());
}
