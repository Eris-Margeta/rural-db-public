//! RLO1 leaf representation over a local or managed RSSL owner.
//! The trusted host selects the pinned object, current principal, and key
//! reference. It retains the private manifest path for the operation. Only
//! opaque routing metadata and ciphertext may leave that trusted boundary.
//! Managed key storage, authorization and recovery belong to the external provider.
//! RSSL exposes sealed byte length. Admit only classes that permit that leak.
const std = @import("std");
const session = @import("sealed_session.zig");
const arena = @import("../storage/arena.zig");
const rlo = @import("../storage/large_object.zig");
const t = @import("../storage/transaction_types.zig");

pub const version: u16 = 1;
pub const max_part_size: u32 = 16 << 10;
pub const max_ciphertext = max_part_size + session.overhead;
pub const Kind = enum(u8) { file = 1, media = 2, model = 3 };
pub const Class = enum(u8) { private = 1, scoped = 2 };
pub const KeyRef = struct {
    id: t.Digest,
    version: u64,
};

pub const Object = struct {
    scope: t.Scope,
    root: rlo.Hash,
    generation: u64,
    kind: Kind,
    class: Class,
    representation: t.Id,
    key: KeyRef,
    part_size: u32,
    length: u64,
    format: u16 = version,
};

pub const Operation = enum { seal, open };
pub const Request = struct {
    principal: t.Id,
    operation: Operation,
    object: Object,
    index: u64,
};

/// Only trusted host code constructs this value. Policy is current at use,
/// and is checked before observing any part or asking the key owner to open it.
pub const Access = struct {
    principal: t.Id,
    role: enum { trusted_endpoint, blind_holder },
    context: *anyopaque,
    allow: *const fn (*anyopaque, Request) bool,

    fn check(self: Access, operation: Operation, object: Object, index: u64) !void {
        if (self.role != .trusted_endpoint or allZero(&self.principal) or
            !self.allow(self.context, .{ .principal = self.principal, .operation = operation, .object = object, .index = index }))
            return error.AccessDenied;
    }
};

/// The owner supplies a matching key reference out-of-band. Each fresh
/// reference uses a distinct RSSL owner; do not copy, move or share the owner
/// concurrently. Neither this adapter nor its ciphertext exports key bytes.
pub const LocalKey = struct {
    scope: t.Scope,
    reference: KeyRef,
    owner: *session.Session,

    fn bind(self: LocalKey, object: Object) !void {
        if (!self.scope.eql(object.scope) or !std.meta.eql(self.reference, object.key))
            return error.KeyUnavailable;
    }
};

/// The provider sees the actual host-authenticated principal and the exact
/// pinned part. Slices and output buffers are borrowed for one synchronous
/// callback. `wrapper` controls access to the data key without changing RSSL
/// bytes or their authenticated metadata during a wrapping-only rotation.
pub const ManagedPart = struct {
    request: Request,
    wrapper: KeyRef,
    address: rlo.Hash,
    length: u32,
    aad: []const u8,
};

/// The trusted host supplies this capability from an independently authorized
/// provider session. The provider checks live grants, the selected wrapper and
/// the exact key and part before every operation. Operations must check and
/// use the key under the same provider authority. `authorize` checks before
/// and after either operation so revoked output stays in the trusted endpoint. A recovery
/// capability omits `seal`; the service must independently deny sealing too.
/// `open` authenticates the complete RSSL envelope with exactly `part.aad`.
/// Both operations return the bytes written within the supplied output slice.
pub const ManagedProvider = struct {
    context: *anyopaque,
    authorize: *const fn (*anyopaque, ManagedPart) anyerror!void,
    open: *const fn (*anyopaque, ManagedPart, []const u8, []u8) anyerror!usize,
    seal: ?*const fn (*anyopaque, ManagedPart, []const u8, []u8) anyerror!usize = null,
};

/// Opaque data-key and wrapping references, plus a provider session selected
/// by the trusted host. Copying these references supplies no provider grant.
pub const ManagedKey = struct {
    scope: t.Scope,
    reference: KeyRef,
    wrapper: KeyRef,
    provider: ManagedProvider,

    pub fn bind(self: ManagedKey, object: Object) !void {
        if (!self.scope.eql(object.scope) or !std.meta.eql(self.reference, object.key) or
            self.wrapper.version == 0 or allZero(&self.wrapper.id)) return error.KeyUnavailable;
    }
};

const Leaf = struct { address: rlo.Hash, length: u32 };
const aad_label = "RURAL RLO1 sealed part\x00";
const aad_size = aad_label.len + 2 + 48 + 34 + 8 + 2 + 16 + 32 + 8 + 4 + 8 + 8 + 4 + 34;

comptime {
    if (2 * max_part_size + session.overhead + aad_size > session.max_bytes)
        @compileError("sealed RLO1 profile exceeds the RSSL working limit");
}

fn allZero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn validate(object: Object, index: u64) !rlo.Header {
    if (object.format != version) return error.UnsupportedRepresentation;
    if (object.generation == 0 or object.key.version == 0 or allZero(&object.key.id) or
        allZero(&object.scope.store_id) or allZero(&object.scope.tenant_id) or
        allZero(&object.scope.domain_id) or allZero(&object.representation) or
        object.root[0] != 0x1e or object.root[1] != 0x20)
        return error.InvalidObject;
    if (object.part_size > max_part_size) return error.InvalidPartSize;
    const level = try rlo.rootLevel(object.part_size, object.length);
    if (object.length == 0 or index > (object.length - 1) / object.part_size)
        return error.InvalidPart;
    return .{ .level = level, .part_size = object.part_size, .length = object.length };
}

// Follow exactly one root-to-leaf path. Each traversed manifest is authenticated
// by the caller's pinned root or its verified parent, including lengths and level.
fn findLeaf(source: rlo.Source, object: Object, index: u64, root_header: rlo.Header) !Leaf {
    var header = root_header;
    var address = object.root;
    var relative = index * object.part_size;
    var expected: ?rlo.Header = null;
    var buffer: [rlo.max_page_bytes]u8 = undefined;
    while (true) {
        const used = try source.readFn(source.context, address, &buffer);
        if (used > buffer.len) return error.InvalidManifest;
        const raw = buffer[0..used];
        if (!std.meta.eql(address, arena.blake3Multihash(raw))) return error.AddressMismatch;
        const page = try rlo.decode(raw, expected);
        if (!std.meta.eql(header, page.header)) return error.InvalidManifest;
        const child: usize = @intCast(relative / page.child_span);
        const child_start = @as(u64, child) * page.child_span;
        const length = @min(page.child_span, header.length - child_start);
        address = page.children[child];
        if (header.level == 0) return .{ .address = address, .length = @intCast(length) };
        relative -= child_start;
        header.level -= 1;
        header.length = length;
        expected = header;
    }
}

fn number(comptime T: type, value: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .big);
    return bytes;
}

fn associatedData(object: Object, index: u64, leaf: Leaf) [aad_size]u8 {
    return aad_label.* ++ number(u16, object.format) ++
        object.scope.store_id ++ object.scope.tenant_id ++ object.scope.domain_id ++
        object.root ++ number(u64, object.generation) ++ [_]u8{ @intFromEnum(object.kind), @intFromEnum(object.class) } ++
        object.representation ++ object.key.id ++ number(u64, object.key.version) ++
        number(u32, object.part_size) ++ number(u64, object.length) ++
        number(u64, index) ++ number(u32, leaf.length) ++ leaf.address;
}

fn prepareSeal(manifests: rlo.Source, object: Object, index: u64, data: []const u8) !Leaf {
    const header = try validate(object, index);
    if (data.len > object.part_size) return error.InvalidPartLength;
    const leaf = try findLeaf(manifests, object, index, header);
    try verifyPlaintext(leaf, data);
    return leaf;
}

fn prepareOpen(manifests: rlo.Source, object: Object, index: u64, ciphertext: []const u8) !Leaf {
    const header = try validate(object, index);
    if (ciphertext.len > max_ciphertext) return error.InvalidPartLength;
    const leaf = try findLeaf(manifests, object, index, header);
    if (ciphertext.len != leaf.length + session.overhead) return error.InvalidPartLength;
    return leaf;
}

fn verifyPlaintext(leaf: Leaf, bytes: []const u8) !void {
    if (bytes.len != leaf.length) return error.InvalidPartLength;
    if (!std.meta.eql(leaf.address, arena.blake3Multihash(bytes))) return error.AddressMismatch;
}

fn wipePlaintext(a: std.mem.Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    if (bytes.len != 0) a.rawFree(bytes, .fromByteUnits(@alignOf(u8)), @returnAddress());
}

fn validateEnvelope(ciphertext: []const u8, length: u32) !void {
    // Existing RSSL v1 ChaCha20-Poly1305 header. This is format validation;
    // authenticity comes from the approved provider's open operation.
    if (ciphertext.len != length + session.overhead or !std.mem.eql(u8, ciphertext[0..4], "RSSL"))
        return error.InvalidEnvelope;
    if (ciphertext[4] != 1) return error.UnsupportedVersion;
    if (ciphertext[5] != 1) return error.UnsupportedAlgorithm;
    if (std.mem.readInt(u32, ciphertext[34..38], .little) != length) return error.InvalidEnvelope;
}

fn managedPart(access: Access, key: ManagedKey, operation: Operation, object: Object, index: u64, leaf: Leaf, aad: []const u8) ManagedPart {
    return .{
        .request = .{ .principal = access.principal, .operation = operation, .object = object, .index = index },
        .wrapper = key.wrapper,
        .address = leaf.address,
        .length = leaf.length,
        .aad = aad,
    };
}

/// Seal one exact leaf of an already authorized, pinned RLO1 generation.
/// The caller owns the returned RSSL bytes and may send them to blind custody.
pub fn sealPart(
    a: std.mem.Allocator,
    access: Access,
    key: LocalKey,
    manifests: rlo.Source,
    object: Object,
    index: u64,
    data: []const u8,
) ![]u8 {
    try access.check(.seal, object, index);
    try key.bind(object);
    const leaf = try prepareSeal(manifests, object, index, data);
    try access.check(.seal, object, index);
    const ciphertext = try key.owner.seal(a, data, &associatedData(object, index, leaf));
    errdefer a.free(ciphertext);
    try access.check(.seal, object, index);
    return ciphertext;
}

/// The provider seals into an exact, bounded buffer after both authorities
/// approve the pinned leaf. Only a complete supported envelope can leave.
pub fn sealManagedPart(
    a: std.mem.Allocator,
    access: Access,
    key: ManagedKey,
    manifests: rlo.Source,
    object: Object,
    index: u64,
    data: []const u8,
) ![]u8 {
    try access.check(.seal, object, index);
    try key.bind(object);
    const seal = key.provider.seal orelse return error.AccessDenied;
    const leaf = try prepareSeal(manifests, object, index, data);
    const aad = associatedData(object, index, leaf);
    const part = managedPart(access, key, .seal, object, index, leaf, &aad);
    try access.check(.seal, object, index);
    try key.provider.authorize(key.provider.context, part);
    const ciphertext = try a.alloc(u8, leaf.length + session.overhead);
    errdefer a.free(ciphertext);
    @memset(ciphertext, 0);
    try access.check(.seal, object, index);
    if (try seal(key.provider.context, part, data, ciphertext) != ciphertext.len) return error.InvalidPartLength;
    try validateEnvelope(ciphertext, leaf.length);
    try key.provider.authorize(key.provider.context, part);
    try access.check(.seal, object, index);
    return ciphertext;
}

pub const Visitor = struct {
    context: *anyopaque,
    receive: *const fn (*anyopaque, []const u8) anyerror!void,
};

/// Verify a complete encrypted part and deliver only the exact authenticated
/// plaintext. The callback's slice expires on return. Current authority is
/// rechecked after locating the part and again after authentication. Revocation
/// cannot retract bytes already delivered to an authorized callback.
pub fn openPart(
    a: std.mem.Allocator,
    access: Access,
    key: LocalKey,
    manifests: rlo.Source,
    object: Object,
    index: u64,
    ciphertext: []const u8,
    visitor: Visitor,
) !void {
    try access.check(.open, object, index);
    try key.bind(object);
    const leaf = try prepareOpen(manifests, object, index, ciphertext);
    try access.check(.open, object, index);
    const plaintext = try key.owner.open(a, ciphertext, &associatedData(object, index, leaf));
    defer wipePlaintext(a, plaintext);
    try verifyPlaintext(leaf, plaintext);
    try access.check(.open, object, index);
    try visitor.receive(visitor.context, plaintext);
}

/// Deliver only a verified manifest leaf after current, independent provider
/// authorization. The private output buffer is wiped on success and failure.
pub fn openManagedPart(
    a: std.mem.Allocator,
    access: Access,
    key: ManagedKey,
    manifests: rlo.Source,
    object: Object,
    index: u64,
    ciphertext: []const u8,
    visitor: Visitor,
) !void {
    try access.check(.open, object, index);
    try key.bind(object);
    const leaf = try prepareOpen(manifests, object, index, ciphertext);
    try validateEnvelope(ciphertext, leaf.length);
    const aad = associatedData(object, index, leaf);
    const part = managedPart(access, key, .open, object, index, leaf, &aad);
    try access.check(.open, object, index);
    try key.provider.authorize(key.provider.context, part);
    const plaintext = try a.alloc(u8, leaf.length);
    defer wipePlaintext(a, plaintext);
    @memset(plaintext, 0);
    try access.check(.open, object, index);
    if (try key.provider.open(key.provider.context, part, ciphertext, plaintext) != plaintext.len) return error.InvalidPartLength;
    try verifyPlaintext(leaf, plaintext);
    try key.provider.authorize(key.provider.context, part);
    try access.check(.open, object, index);
    try visitor.receive(visitor.context, plaintext);
}
