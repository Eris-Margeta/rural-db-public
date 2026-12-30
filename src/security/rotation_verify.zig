//! Trusted-endpoint verification of one complete encrypted RLO1 successor.
//! The ciphertext commitment is reproducible by a holder of the ordered
//! envelopes. Eligibility still requires successful authentication of every
//! exact manifest leaf with the independently selected live key owner.
const std = @import("std");
const so = @import("sealed_object.zig");
const session = @import("sealed_session.zig");
const rlo = @import("../storage/large_object.zig");
const t = @import("../storage/transaction_types.zig");

const domain = "rural/rotation-ciphertext/1\x00";

pub const Source = struct {
    context: *anyopaque,
    /// Read one exact sealed envelope at index into the supplied bound. An
    /// absent or oversized envelope is an error. Never report a truncation
    /// as a complete envelope or retain the borrowed destination.
    read: *const fn (*anyopaque, u64, []u8) anyerror!usize,
};

/// Verify against the independent holder's exact ciphertext address.
pub fn verify(a: std.mem.Allocator, access: so.Access, key: so.LocalKey, manifests: rlo.Source, object: so.Object, source: Source, expected: t.Hash) !void {
    if (expected[0] != 0x1e or expected[1] != 0x20) return error.InvalidAddress;
    if (!std.meta.eql(try address(a, access, key, manifests, object, source), expected))
        return error.AddressMismatch;
}

/// Use the independently authorized managed recovery capability for the
/// wrapper selected by the current rotation decision.
pub fn verifyManaged(a: std.mem.Allocator, access: so.Access, key: so.ManagedKey, manifests: rlo.Source, object: so.Object, source: Source, expected: t.Hash) !void {
    if (expected[0] != 0x1e or expected[1] != 0x20) return error.InvalidAddress;
    if (!std.meta.eql(try addressManaged(a, access, key, manifests, object, source), expected))
        return error.AddressMismatch;
}

/// BLAKE3 multihash of the fixed domain, a little-endian u64 part count,
/// and each little-endian u32 ciphertext length followed by the exact RSSL
/// bytes in index order. No plaintext or key material is returned or hashed
/// here. The underlying sealed-object operation authenticates each leaf.
pub fn address(a: std.mem.Allocator, access: so.Access, key: so.LocalKey, manifests: rlo.Source, object: so.Object, source: Source) !t.Hash {
    return addressWith(a, access, key, manifests, object, source);
}

/// Same ciphertext commitment, authenticated through the managed provider.
pub fn addressManaged(a: std.mem.Allocator, access: so.Access, key: so.ManagedKey, manifests: rlo.Source, object: so.Object, source: Source) !t.Hash {
    return addressWith(a, access, key, manifests, object, source);
}

fn addressWith(a: std.mem.Allocator, access: so.Access, key: anytype, manifests: rlo.Source, object: so.Object, source: Source) !t.Hash {
    if (access.role != .trusted_endpoint or std.mem.allEqual(u8, &access.principal, 0))
        return error.AccessDenied;
    if (object.format != so.version) return error.UnsupportedRepresentation;
    if (object.length == 0) return error.EmptyRepresentation;
    if (object.part_size > so.max_part_size) return error.InvalidPartSize;
    _ = try rlo.rootLevel(object.part_size, object.length);
    if (@TypeOf(key) == so.ManagedKey) {
        try key.bind(object);
    } else if (!key.scope.eql(object.scope) or !std.meta.eql(key.reference, object.key)) {
        return error.KeyUnavailable;
    }
    const openPart = if (@TypeOf(key) == so.ManagedKey) so.openManagedPart else so.openPart;

    const part_count = 1 + (object.length - 1) / object.part_size;
    var hash = std.crypto.hash.Blake3.init(.{});
    hash.update(domain);
    hash.update(&le(u64, part_count));

    var ciphertext: [so.max_ciphertext]u8 = undefined;
    var sink: u8 = 0;
    var index: u64 = 0;
    var remaining = object.length;
    while (index < part_count) : (index += 1) {
        if (!access.allow(access.context, .{ .principal = access.principal, .operation = .open, .object = object, .index = index }))
            return error.AccessDenied;

        // Remaining bytes are u64. The slice narrows only after the cap.
        const part_len: u32 = @intCast(@min(remaining, object.part_size));
        const cipher_len = part_len + @as(u32, session.overhead);
        const part = ciphertext[0..cipher_len];
        if (try source.read(source.context, index, part) != part.len) return error.InvalidPartLength;
        try openPart(a, access, key, manifests, object, index, part, .{ .context = &sink, .receive = discard });
        hash.update(&le(u32, cipher_len));
        hash.update(part);
        remaining -= part_len;
    }
    var digest: t.Digest = undefined;
    hash.final(&digest);
    return .{ 0x1e, 0x20 } ++ digest;
}

fn le(comptime T: type, value: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .little);
    return bytes;
}

fn discard(_: *anyopaque, _: []const u8) !void {}

const e = std.testing;
const arena = @import("../storage/arena.zig");
const test_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const full = [_]u8{0x71} ** rlo.min_part_size;
const tail = "a short final part";

const Policy = struct {
    revoked: bool = false,

    fn access(self: *Policy) so.Access {
        return .{ .principal = @splat(8), .role = .trusted_endpoint, .context = self, .allow = check };
    }

    fn check(context: *anyopaque, req: so.Request) bool {
        const self: *const Policy = @ptrCast(@alignCast(context));
        return !self.revoked and req.object.scope.eql(test_scope);
    }
};

const Fixture = struct {
    manifest: [rlo.max_page_bytes]u8 = undefined,
    manifest_len: usize = 0,
    manifest_reads: usize = 0,
    parts: [3][]u8 = undefined,
    parts_used: usize = 0,
    source_reads: usize = 0,
    layout: enum { exact, missing, reordered, short_tail, overflow, revoke } = .exact,
    policy: *Policy,

    fn init(self: *Fixture, owner: *session.Session) !so.Object {
        const length = full.len * 2 + tail.len;
        const leaf = arena.blake3Multihash(&full);
        const manifest = try rlo.encode(&self.manifest, .{
            .level = 0,
            .length = length,
            .part_size = rlo.min_part_size,
        }, &.{ leaf, leaf, arena.blake3Multihash(tail) }, .root);
        self.manifest_len = manifest.len;
        const object: so.Object = .{
            .scope = test_scope,
            .root = arena.blake3Multihash(manifest),
            .generation = 42,
            .kind = .model,
            .class = .private,
            .representation = @splat(4),
            .key = .{ .id = @splat(5), .version = 2 },
            .part_size = rlo.min_part_size,
            .length = length,
        };
        errdefer self.deinit();
        for ([_][]const u8{ &full, &full, tail }, 0..) |part, index| {
            self.parts[index] = try so.sealPart(e.allocator, self.policy.access(), localKey(owner, object), self.manifests(), object, index, part);
            self.parts_used += 1;
        }
        self.manifest_reads = 0;
        return object;
    }

    fn deinit(self: *Fixture) void {
        for (self.parts[0..self.parts_used]) |part| e.allocator.free(part);
    }

    fn manifests(self: *Fixture) rlo.Source {
        return .{ .context = self, .readFn = fetchManifest };
    }

    fn source(self: *Fixture, layout: @FieldType(Fixture, "layout")) Source {
        self.layout = layout;
        self.source_reads = 0;
        self.manifest_reads = 0;
        self.policy.revoked = false;
        return .{ .context = self, .read = fetchCiphertext };
    }

    fn fetchManifest(context: *anyopaque, root: t.Hash, out: []u8) !usize {
        const self: *Fixture = @ptrCast(@alignCast(context));
        self.manifest_reads += 1;
        const manifest = self.manifest[0..self.manifest_len];
        if (!std.meta.eql(root, arena.blake3Multihash(manifest))) return error.NotFound;
        if (manifest.len > out.len) return error.BufferTooSmall;
        @memcpy(out[0..manifest.len], manifest);
        return manifest.len;
    }

    fn fetchCiphertext(context: *anyopaque, index: u64, out: []u8) !usize {
        const self: *Fixture = @ptrCast(@alignCast(context));
        try e.expectEqual(self.source_reads, index);
        self.source_reads += 1;
        if (index >= self.parts_used or (self.layout == .missing and index == 1)) return error.NotFound;
        if (self.layout == .revoke and index == 1) self.policy.revoked = true;
        if (self.layout == .overflow) return out.len + 1;
        const part = self.parts[if (self.layout == .reordered and index < 2) 1 - index else index];
        try e.expectEqual(part.len, out.len);
        if (self.layout == .short_tail and index == 2) {
            @memcpy(out[0 .. part.len - 1], part[0 .. part.len - 1]);
            return part.len - 1;
        }
        @memcpy(out, part);
        return part.len;
    }
};

fn localKey(owner: *session.Session, object: so.Object) so.LocalKey {
    return .{ .scope = object.scope, .reference = object.key, .owner = owner };
}

test "custody rotation verify exact ciphertext address includes the short final part" {
    var policy: Policy = .{};
    var fixture: Fixture = .{ .policy = &policy };
    var owner: session.Session = .{};
    try owner.init(e.io);
    defer owner.close() catch unreachable;
    const object = try fixture.init(&owner);
    defer fixture.deinit();
    const key = localKey(&owner, object);

    // Independent holder preimage, assembled from opaque ciphertext alone.
    var holder: std.ArrayList(u8) = .empty;
    defer holder.deinit(e.allocator);
    try holder.appendSlice(e.allocator, "rural/rotation-ciphertext/1\x00\x03\x00\x00\x00\x00\x00\x00\x00");
    for (fixture.parts) |part| {
        var length: [4]u8 = undefined;
        std.mem.writeInt(u32, &length, @intCast(part.len), .little);
        try holder.appendSlice(e.allocator, &length);
        try holder.appendSlice(e.allocator, part);
    }
    const expected = arena.blake3Multihash(holder.items);
    var bounded_buffer: [8192]u8 = undefined;
    var bounded = std.heap.FixedBufferAllocator.init(&bounded_buffer);
    try e.expectEqual(expected, try address(bounded.allocator(), policy.access(), key, fixture.manifests(), object, fixture.source(.exact)));
    try e.expectEqual(3, fixture.source_reads);
    try e.expectEqual(3, fixture.manifest_reads);
    try verify(bounded.allocator(), policy.access(), key, fixture.manifests(), object, fixture.source(.exact), expected);
    try e.expectEqual(3, fixture.source_reads);
    const wrong = arena.blake3Multihash("wrong independent holder commitment");
    try e.expectError(error.AddressMismatch, verify(bounded.allocator(), policy.access(), key, fixture.manifests(), object, fixture.source(.exact), wrong));
    try e.expectEqual(3, fixture.source_reads);
}

test "custody rotation verify refuses missing reordered truncated and revoked parts" {
    var policy: Policy = .{};
    var fixture: Fixture = .{ .policy = &policy };
    var owner: session.Session = .{};
    try owner.init(e.io);
    defer owner.close() catch unreachable;
    const object = try fixture.init(&owner);
    defer fixture.deinit();
    const key = localKey(&owner, object);

    try e.expectError(error.NotFound, address(e.allocator, policy.access(), key, fixture.manifests(), object, fixture.source(.missing)));
    try e.expectEqual(2, fixture.source_reads);
    try e.expectEqual(1, fixture.manifest_reads);
    try e.expectError(error.AuthenticationFailed, address(e.allocator, policy.access(), key, fixture.manifests(), object, fixture.source(.reordered)));
    try e.expectEqual(1, fixture.source_reads);
    try e.expectError(error.InvalidPartLength, address(e.allocator, policy.access(), key, fixture.manifests(), object, fixture.source(.short_tail)));
    try e.expectEqual(3, fixture.source_reads);
    try e.expectEqual(2, fixture.manifest_reads);
    try e.expectError(error.InvalidPartLength, address(e.allocator, policy.access(), key, fixture.manifests(), object, fixture.source(.overflow)));
    try e.expectEqual(1, fixture.source_reads);
    try e.expectEqual(0, fixture.manifest_reads);
    try e.expectError(error.AccessDenied, address(e.allocator, policy.access(), key, fixture.manifests(), object, fixture.source(.revoke)));
    try e.expectEqual(2, fixture.source_reads);
    try e.expectEqual(1, fixture.manifest_reads);
}

test "custody rotation verify rejects unsupported and unauthorized sources without fetching" {
    var policy: Policy = .{};
    var fixture: Fixture = .{ .policy = &policy };
    var owner: session.Session = .{};
    try owner.init(e.io);
    defer owner.close() catch unreachable;
    const object = try fixture.init(&owner);
    defer fixture.deinit();
    const key = localKey(&owner, object);

    var invalid = object;
    invalid.length = 0;
    try e.expectError(error.EmptyRepresentation, address(e.allocator, policy.access(), key, fixture.manifests(), invalid, fixture.source(.exact)));
    invalid = object;
    invalid.format += 1;
    try e.expectError(error.UnsupportedRepresentation, address(e.allocator, policy.access(), key, fixture.manifests(), invalid, fixture.source(.exact)));
    invalid = object;
    invalid.part_size = 0;
    try e.expectError(error.InvalidPartSize, address(e.allocator, policy.access(), key, fixture.manifests(), invalid, fixture.source(.exact)));
    var wrong = key;
    wrong.reference.version += 1;
    try e.expectError(error.KeyUnavailable, address(e.allocator, policy.access(), wrong, fixture.manifests(), object, fixture.source(.exact)));
    var blind = policy.access();
    blind.role = .blind_holder;
    try e.expectError(error.AccessDenied, address(e.allocator, blind, key, fixture.manifests(), object, fixture.source(.exact)));
    try e.expectEqual(0, fixture.source_reads);
    try e.expectEqual(0, fixture.manifest_reads);
}
