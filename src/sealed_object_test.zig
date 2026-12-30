const std = @import("std");
const sealed = @import("security/sealed_object.zig");
const rss = @import("security/sealed_session.zig");
const arena = @import("storage/arena.zig");
const rlo = @import("storage/large_object.zig");
const e = std.testing;
const a = e.allocator;

const part_size = rlo.min_part_size;
const part = [_]u8{0x42} ** part_size;
const tail = "a short trailing part";
const scope = @import("storage/transaction_types.zig").Scope{
    .store_id = @splat(1),
    .tenant_id = @splat(2),
    .domain_id = @splat(3),
};

const Fixture = struct {
    root: [rlo.max_page_bytes]u8 = undefined,
    inner: [rlo.max_page_bytes]u8 = undefined,
    root_used: usize = 0,
    inner_used: usize = 0,
    reads: usize = 0,
    substitute: bool = false,

    fn init(self: *Fixture, nested: bool) !sealed.Object {
        const part_address = arena.blake3Multihash(&part);
        const tail_address = arena.blake3Multihash(tail);
        var length: u64 = 2 * part_size + tail.len;
        if (nested) {
            const full = [_]rlo.Hash{part_address} ** rlo.fanout;
            const subtree = try rlo.encode(&self.inner, .{ .level = 0, .length = part_size * rlo.fanout, .part_size = part_size }, &full, .nonroot);
            self.inner_used = subtree.len;
            length = 2 * rlo.fanout * part_size;
            const branch = arena.blake3Multihash(subtree);
            self.root_used = (try rlo.encode(&self.root, .{ .level = 1, .length = length, .part_size = part_size }, &.{ branch, branch }, .root)).len;
        } else {
            self.root_used = (try rlo.encode(&self.root, .{ .level = 0, .length = length, .part_size = part_size }, &.{ part_address, part_address, tail_address }, .root)).len;
        }
        return .{
            .scope = scope,
            .root = arena.blake3Multihash(self.root[0..self.root_used]),
            .generation = 12,
            .kind = .model,
            .class = .private,
            .representation = @splat(4),
            .key = .{ .id = @splat(5), .version = 1 },
            .part_size = part_size,
            .length = length,
        };
    }

    fn source(self: *Fixture) rlo.Source {
        return .{ .context = self, .readFn = fetch };
    }

    fn fetch(context: *anyopaque, address: rlo.Hash, buffer: []u8) !usize {
        const self: *Fixture = @ptrCast(@alignCast(context));
        self.reads += 1;
        const root = self.root[0..self.root_used];
        const inner = self.inner[0..self.inner_used];
        const input = if (std.meta.eql(address, arena.blake3Multihash(root))) root else if (self.inner_used != 0 and
            std.meta.eql(address, arena.blake3Multihash(inner))) (if (self.substitute) root else inner) else return error.NotFound;
        if (input.len > buffer.len) return error.BufferTooSmall;
        @memcpy(buffer[0..input.len], input);
        return input.len;
    }
};

const Policy = struct {
    checks: usize = 0,
    remaining: ?usize = null,
    revoked: bool = false,

    fn access(self: *Policy) sealed.Access {
        return .{ .principal = @splat(6), .role = .trusted_endpoint, .context = self, .allow = allow };
    }

    fn allow(context: *anyopaque, request: sealed.Request) bool {
        const self: *Policy = @ptrCast(@alignCast(context));
        self.checks += 1;
        if (self.revoked or !request.object.scope.eql(scope)) return false;
        if (self.remaining) |remaining| {
            if (remaining == 0) return false;
            self.remaining = remaining - 1;
        }
        return true;
    }
};

const Sink = struct {
    expected: []const u8,
    delivered: usize = 0,

    fn visitor(self: *Sink) sealed.Visitor {
        return .{ .context = self, .receive = receive };
    }

    fn receive(context: *anyopaque, plaintext: []const u8) !void {
        const self: *Sink = @ptrCast(@alignCast(context));
        try e.expectEqualSlices(u8, self.expected, plaintext);
        self.delivered += 1;
    }
};

test "sealed object authenticates the exact scoped RLO1 leaf and its order" {
    var fixture: Fixture = .{};
    const object = try fixture.init(false);
    var policy: Policy = .{};
    const access = policy.access();
    var owner: rss.Session = .{};
    try owner.init(e.io);
    defer owner.close() catch unreachable;
    const key: sealed.LocalKey = .{ .scope = object.scope, .reference = object.key, .owner = &owner };

    const ciphertext = try sealed.sealPart(a, access, key, fixture.source(), object, 0, &part);
    defer a.free(ciphertext);
    const short = try sealed.sealPart(a, access, key, fixture.source(), object, 2, tail);
    defer a.free(short);
    var sink: Sink = .{ .expected = &part };
    try sealed.openPart(a, access, key, fixture.source(), object, 0, ciphertext, sink.visitor());
    try e.expectEqual(1, sink.delivered);
    // The second leaf has exactly the same hash and length. Only its index differs.
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, key, fixture.source(), object, 1, ciphertext, sink.visitor()));
    try e.expectError(error.InvalidPartLength, sealed.openPart(a, access, key, fixture.source(), object, 0, ciphertext[0 .. ciphertext.len - 1], sink.visitor()));
    try e.expectError(error.InvalidPartLength, sealed.openPart(a, access, key, fixture.source(), object, 0, short, sink.visitor()));
    const altered = try a.dupe(u8, ciphertext);
    defer a.free(altered);
    altered[rss.header_bytes] ^= 0x80;
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, key, fixture.source(), object, 0, altered, sink.visitor()));
    try e.expectEqual(1, sink.delivered);
    sink.expected = tail;
    try sealed.openPart(a, access, key, fixture.source(), object, 2, short, sink.visitor());
    try e.expectEqual(2, sink.delivered);

    var changed = object;
    changed.class = .scoped;
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, key, fixture.source(), changed, 2, short, sink.visitor()));
    changed = object;
    changed.kind = .media;
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, key, fixture.source(), changed, 2, short, sink.visitor()));
    changed = object;
    changed.generation += 1;
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, key, fixture.source(), changed, 2, short, sink.visitor()));
    changed = object;
    changed.representation = @splat(9);
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, key, fixture.source(), changed, 2, short, sink.visitor()));
    changed = object;
    changed.format += 1;
    try e.expectError(error.UnsupportedRepresentation, sealed.openPart(a, access, key, fixture.source(), changed, 2, short, sink.visitor()));
    changed = object;
    changed.length += 1;
    try e.expectError(error.InvalidManifest, sealed.openPart(a, access, key, fixture.source(), changed, 2, short, sink.visitor()));
    try e.expectError(error.AddressMismatch, sealed.sealPart(a, access, key, fixture.source(), object, 2, "a wrong trailing part"));
    // A different valid RLO1 tree can name the same leaf at the same index.
    // Its ciphertext still belongs to another object.
    const same_leaf = arena.blake3Multihash(&part);
    const other_leaf = arena.blake3Multihash("a wrong trailing part");
    const other_root = try rlo.encode(&fixture.root, .{ .level = 0, .length = object.length, .part_size = part_size }, &.{ same_leaf, same_leaf, other_leaf }, .root);
    fixture.root_used = other_root.len;
    changed = object;
    changed.root = arena.blake3Multihash(other_root);
    sink.expected = &part;
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, key, fixture.source(), changed, 0, ciphertext, sink.visitor()));
    try e.expectEqual(2, sink.delivered);
}

test "sealed object refuses blind or revoked readers before release and uses only the selected key" {
    var fixture: Fixture = .{};
    const object = try fixture.init(false);
    var policy: Policy = .{};
    const access = policy.access();
    var owner: rss.Session = .{};
    try owner.init(e.io);
    defer owner.close() catch unreachable;
    const key: sealed.LocalKey = .{ .scope = object.scope, .reference = object.key, .owner = &owner };
    const ciphertext = try sealed.sealPart(a, access, key, fixture.source(), object, 2, tail);
    defer a.free(ciphertext);
    var sink: Sink = .{ .expected = tail };
    var blind = access;
    blind.role = .blind_holder;
    const reads = fixture.reads;
    const checks = policy.checks;
    try e.expectError(error.AccessDenied, sealed.openPart(a, blind, key, fixture.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectEqual(reads, fixture.reads);
    try e.expectEqual(checks, policy.checks);

    var wrong = object;
    wrong.scope.tenant_id = @splat(7);
    try e.expectError(error.AccessDenied, sealed.openPart(a, access, key, fixture.source(), wrong, 2, ciphertext, sink.visitor()));
    policy.revoked = true;
    try e.expectError(error.AccessDenied, sealed.openPart(a, access, key, fixture.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectEqual(reads, fixture.reads);
    policy.revoked = false;
    policy.remaining = 2;
    try e.expectError(error.AccessDenied, sealed.openPart(a, access, key, fixture.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectEqual(0, sink.delivered);
    policy.remaining = null;

    var next = object;
    next.key = .{ .id = @splat(8), .version = 2 };
    var successor: rss.Session = .{};
    try successor.init(e.io);
    defer successor.close() catch unreachable;
    const next_key: sealed.LocalKey = .{ .scope = next.scope, .reference = next.key, .owner = &successor };
    try e.expectError(error.KeyUnavailable, sealed.openPart(a, access, key, fixture.source(), next, 2, ciphertext, sink.visitor()));
    try e.expectError(error.KeyUnavailable, sealed.openPart(a, access, next_key, fixture.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectError(error.AuthenticationFailed, sealed.openPart(a, access, next_key, fixture.source(), next, 2, ciphertext, sink.visitor()));
    try e.expectEqual(0, sink.delivered);
    const rotated = try sealed.sealPart(a, access, next_key, fixture.source(), next, 2, tail);
    defer a.free(rotated);
    try sealed.openPart(a, access, next_key, fixture.source(), next, 2, rotated, sink.visitor());
    try e.expectEqual(1, sink.delivered);
}

test "sealed object proves the chosen leaf through verified nested RLO1 manifests" {
    var fixture: Fixture = .{};
    const object = try fixture.init(true);
    var policy: Policy = .{};
    const access = policy.access();
    var owner: rss.Session = .{};
    try owner.init(e.io);
    defer owner.close() catch unreachable;
    const key: sealed.LocalKey = .{ .scope = object.scope, .reference = object.key, .owner = &owner };
    const index = rlo.fanout + 1;
    const ciphertext = try sealed.sealPart(a, access, key, fixture.source(), object, index, &part);
    defer a.free(ciphertext);
    try e.expectEqual(2, fixture.reads);
    var sink: Sink = .{ .expected = &part };
    try sealed.openPart(a, access, key, fixture.source(), object, index, ciphertext, sink.visitor());
    try e.expectEqual(4, fixture.reads);
    try e.expectEqual(1, sink.delivered);
    fixture.substitute = true;
    try e.expectError(error.AddressMismatch, sealed.openPart(a, access, key, fixture.source(), object, index, ciphertext, sink.visitor()));
    try e.expectEqual(1, sink.delivered);
}

test "sealed object enforces the volatile provider part-size limit" {
    var fixture: Fixture = .{};
    var object = try fixture.init(false);
    const largest = [_]u8{0x71} ** sealed.max_part_size;
    object.part_size = largest.len;
    object.length = largest.len;
    const raw = try rlo.encode(&fixture.root, .{ .level = 0, .length = object.length, .part_size = object.part_size }, &.{arena.blake3Multihash(&largest)}, .root);
    fixture.root_used = raw.len;
    object.root = arena.blake3Multihash(raw);
    var policy: Policy = .{};
    const access = policy.access();
    var owner: rss.Session = .{};
    try owner.init(e.io);
    defer owner.close() catch unreachable;
    const key: sealed.LocalKey = .{ .scope = object.scope, .reference = object.key, .owner = &owner };
    const ciphertext = try sealed.sealPart(a, access, key, fixture.source(), object, 0, &largest);
    defer a.free(ciphertext);
    try e.expectEqual(sealed.max_ciphertext, ciphertext.len);
    var sink: Sink = .{ .expected = &largest };
    try sealed.openPart(a, access, key, fixture.source(), object, 0, ciphertext, sink.visitor());
    const reads = fixture.reads;
    object.part_size *= 2;
    try e.expectError(error.InvalidPartSize, sealed.openPart(a, access, key, fixture.source(), object, 0, ciphertext, sink.visitor()));
    try e.expectEqual(reads, fixture.reads);
    try e.expectEqual(1, sink.delivered);
}
