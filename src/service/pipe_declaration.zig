//! Signed paired enrollment over Format 2.1 kind-18 declarations.
//! A trusted owner serializes enrollment, revocation, membership updates
//! and each use of a freshly resolved permit. No signatures on the wire.
const std = @import("std");
const pipe = @import("peer_pipe.zig");
const peer = @import("peer_session.zig");
const frames = @import("peer_frames.zig");
const transport = @import("../transport/pipe_frame.zig");
const hs = @import("../transport/pipe_handshake.zig");
const checks = @import("../storage/replica_check.zig");
pub const record = @import("../storage/pipe_record.zig");
pub const Address = [36]u8;
const Reader = @import("../storage/store_payload.zig").Reader;
const pq = @import("../security/pq_provider.zig");
pub const Registry = @import("pipe_registry.zig").Registry;
const Ed = std.crypto.sign.Ed25519;
const Ml = pq.Signature;
const Blake3 = std.crypto.hash.Blake3;

const magic = "Rural pipe pairing v1\x00";
const kem_len = pq.Kem.PublicKey.encoded_length;
const endpoint_len = 33 + 33 + 16 + 32 + kem_len;
pub const Shape = [34]u8;
pub const unsigned_len = magic.len + 5 + 48 + 3 * 8 + 32 + @sizeOf(Shape) + 2 * @sizeOf(Address) + 2 * endpoint_len;
pub const signed_len = unsigned_len + 2 * record.encoded_len;

pub const Class = enum(u8) { public = 1, scoped = 2, private = 3 };
pub const Directions = enum(u8) {
    initiator_to_responder = 1,
    responder_to_initiator = 2,
    both = 3,

    fn allows(self: Directions, direction: transport.Direction) bool {
        return switch (direction) {
            .initiator_to_responder => self != .responder_to_initiator,
            .responder_to_initiator => self != .initiator_to_responder,
        };
    }
};

pub const Limits = struct {
    class: Class,
    shape: Shape,
    directions: Directions,
    wire_budget: u64,
};

pub const PublicKeys = struct {
    ed25519: [Ed.PublicKey.encoded_length]u8,
    mldsa65: [Ml.PublicKey.encoded_length]u8,

    pub fn pin(self: *const PublicKeys) peer.Digest {
        var hash = Blake3.init(.{});
        hash.update("Rural pipe approval signing pin v1\x00");
        hash.update(&self.ed25519);
        hash.update(&self.mldsa65);
        var out: peer.Digest = undefined;
        hash.final(&out);
        return out;
    }
    /// Chapter 11 key address of one enrolled node, including its signing
    /// and transport keys. The administrator signing this pair is independent.
    pub fn keyAddress(self: *const PublicKeys, key: *const hs.Public) Address {
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("RURAL-KEY-1");
        hash.update(&self.ed25519);
        hash.update(&self.mldsa65);
        hash.update(&key.x25519);
        hash.update(&key.kem);
        var addr: Address = @splat(0);
        addr[0] = 0x12;
        addr[1] = 0x20;
        hash.final(addr[2..34]);
        return addr;
    }
};

pub const Subjects = struct {
    initiator: PublicKeys,
    responder: PublicKeys,

    pub fn addresses(self: *const Subjects, route: *const pipe.Route) Identities {
        return .{
            .initiator = self.initiator.keyAddress(&route.initiator.key),
            .responder = self.responder.keyAddress(&route.responder.key),
        };
    }
};

pub const Identities = struct {
    initiator: Address,
    responder: Address,
};

pub const Stamp = struct { generation: u64, digest: peer.Digest };
pub const witness_day_ms: u64 = 86_400_000;

pub const Declaration = struct {
    route: pipe.Route,
    generation: u64,
    signer_pin: peer.Digest,
    identities: Identities,
    limits: Limits,

    /// Derive the routing digest from approved fields before requesting
    /// signatures. Any input digest is ignored and recomputed.
    pub fn prepare(route: pipe.Route, generation: u64, limits: Limits, signer: *const PublicKeys, subjects: *const Subjects) !Declaration {
        var decl: Declaration = .{ .route = route, .generation = generation, .limits = limits, .signer_pin = signer.pin(), .identities = subjects.addresses(&route) };
        decl.route.declaration = (try decl.stamp()).digest;
        return decl;
    }

    fn subjectRecord(self: *const Declaration, role: frames.Role) record.Record {
        const endpoint = if (role == .initiator) &self.route.initiator else &self.route.responder;
        return .{
            .budget = self.limits.wire_budget,
            .class = @intFromEnum(self.limits.class),
            .direction = @intFromEnum(self.limits.directions),
            .mlkem768_pub = endpoint.key.kem,
            .peer_key = if (role == .initiator) self.identities.initiator else self.identities.responder,
            .shape = self.limits.shape ++ [_]u8{ 0, 0 },
            .sigs = .{ .context = self.route.declaration, .ed25519 = @splat(0), .mldsa65 = @splat(0) },
            .x25519_pub = endpoint.key.x25519,
        };
    }

    pub fn signingDigest(self: *const Declaration, role: frames.Role) !peer.Digest {
        if (!std.meta.eql((try self.stamp()).digest, self.route.declaration)) return error.StaleDeclaration;
        return self.subjectRecord(role).signingDigest();
    }

    fn validate(self: *const Declaration) !void {
        const route = &self.route;
        if (self.generation == 0 or self.limits.wire_budget == 0 or
            std.mem.allEqual(u8, &self.signer_pin, 0) or std.mem.allEqual(u8, &route.store, 0))
            return error.MalformedDeclaration;
        const shape = self.limits.shape;
        if ((shape[0] != 0x12 and shape[0] != 0x1e) or shape[1] != 0x20) return error.MalformedDeclaration;
        for ([_]Address{ self.identities.initiator, self.identities.responder }) |pin| {
            if (pin[0] != 0x12 or pin[1] != 0x20 or pin[34] != 0 or pin[35] != 0) return error.MalformedDeclaration;
        }
        if (std.meta.eql(self.identities.initiator, self.identities.responder)) return error.DuplicateEndpoint;
        if (route.scope) |scope| {
            if (!std.meta.eql(scope.store_id, route.store)) return error.WrongScope;
        }
        const i = &route.initiator;
        const r = &route.responder;
        if (i.device.node.eql(r.device.node) or std.meta.eql(i.device.machine, r.device.machine) or
            std.meta.eql(i.device.key, r.device.key) or std.meta.eql(i.key.x25519, r.key.x25519) or
            std.meta.eql(i.key.kem, r.key.kem)) return error.DuplicateEndpoint;
        for ([_]*const pipe.Endpoint{ i, r }) |endpoint| {
            _ = try peer.Name.decode(&endpoint.device.node.raw);
            try checks.checkKey(&endpoint.device.key);
            if (std.mem.allEqual(u8, &endpoint.key.x25519, 0)) return error.MalformedDeclaration;
            _ = try pq.publicKey(&endpoint.key.kem);
        }
    }

    /// Fixed-size, little-endian fields. The declaration digest is derived
    /// from this encoding and never appears in it.
    pub fn encodeUnsigned(self: *const Declaration) ![unsigned_len]u8 {
        try self.validate();
        const route = &self.route;
        const tags: [5]u8 = .{
            @intFromBool(route.scope != null),
            if (route.mode == .udp) 1 else 2,
            @intFromEnum(route.suite),
            @intFromEnum(self.limits.class),
            @intFromEnum(self.limits.directions),
        };
        const scope = if (route.scope) |value| value.tenant_id ++ value.domain_id else [_]u8{0} ** 32;
        return magic.* ++ tags ++ route.store ++ scope ++ le(self.generation) ++ le(route.witness_epoch) ++
            le(self.limits.wire_budget) ++ self.signer_pin ++ self.limits.shape ++
            self.identities.initiator ++ self.identities.responder ++
            encodeEndpoint(&route.initiator) ++ encodeEndpoint(&route.responder);
    }

    pub fn stamp(self: *const Declaration) !Stamp {
        const raw = try self.encodeUnsigned();
        return .{ .generation = self.generation, .digest = digest(&raw) };
    }

    pub fn decodeUnsigned(raw: []const u8) !Declaration {
        if (raw.len != unsigned_len) return error.MalformedDeclaration;
        var reader = Reader.init(raw);
        if (!std.mem.eql(u8, try reader.take(magic.len), magic)) return error.MalformedDeclaration;
        const scoped = try reader.boolean();
        const mode: transport.Mode = switch (try reader.int(u8)) {
            1 => .udp,
            2 => .tcp,
            else => return error.MalformedDeclaration,
        };
        const suite = std.enums.fromInt(hs.Suite, try reader.int(u8)) orelse return error.MalformedDeclaration;
        const class = std.enums.fromInt(Class, try reader.int(u8)) orelse return error.MalformedDeclaration;
        const directions = std.enums.fromInt(Directions, try reader.int(u8)) orelse return error.MalformedDeclaration;
        const store = (try reader.id()).*;
        const tenant = (try reader.id()).*;
        const domain = (try reader.id()).*;
        if (!scoped and (!std.mem.allEqual(u8, &tenant, 0) or !std.mem.allEqual(u8, &domain, 0)))
            return error.MalformedDeclaration;
        const generation = try reader.int(u64);
        const epoch = try reader.int(u64);
        const budget = try reader.int(u64);
        const signer_pin = try field(&reader, 32);
        const shape = try field(&reader, @sizeOf(Shape));
        const pins: Identities = .{ .initiator = try field(&reader, 36), .responder = try field(&reader, 36) };
        const declaration: Declaration = .{
            .identities = pins,
            .route = .{
                .declaration = digest(raw),
                .store = store,
                .scope = if (scoped) .{ .store_id = store, .tenant_id = tenant, .domain_id = domain } else null,
                .initiator = try decodeEndpoint(&reader),
                .responder = try decodeEndpoint(&reader),
                .mode = mode,
                .suite = suite,
                .witness_epoch = epoch,
            },
            .generation = generation,
            .signer_pin = signer_pin,
            .limits = .{ .class = class, .shape = shape, .directions = directions, .wire_budget = budget },
        };
        try reader.finish();
        try declaration.validate();
        return declaration;
    }
};

/// Sign each digest separately with the pinned approval authority. Keep
/// long-lived private keys outside Rural and never put them on the wire.
pub const Proof = struct {
    ed25519: [Ed.Signature.encoded_length]u8,
    mldsa65: [Ml.Signature.encoded_length]u8,

    fn verify(self: *const Proof, message: peer.Digest, signer: *const PublicKeys) !void {
        const ed_key = Ed.PublicKey.fromBytes(signer.ed25519) catch return error.BadEd25519Signature;
        const ed_signature = Ed.Signature.fromBytes(self.ed25519);
        ed_signature.verifyStrict(&message, ed_key) catch return error.BadEd25519Signature;
        const ml_key = Ml.PublicKey.fromBytes(signer.mldsa65) catch return error.BadMlDsaSignature;
        const ml_signature = Ml.Signature.fromBytes(self.mldsa65) catch return error.BadMlDsaSignature;
        ml_signature.verify(&message, ml_key) catch return error.BadMlDsaSignature;
    }
};

/// One route context and two complete kind-18 envelopes, in initiator order.
/// Both envelopes commit to the entire context, including each other's
/// enrollment address. The record framing is never sent during a handshake.
pub const Signed = struct {
    declaration: Declaration,
    initiator: Proof,
    responder: Proof,

    fn envelope(self: *const Signed, role: frames.Role) ![record.encoded_len]u8 {
        const proof = if (role == .initiator) &self.initiator else &self.responder;
        var item = self.declaration.subjectRecord(role);
        item.sigs.ed25519 = proof.ed25519;
        item.sigs.mldsa65 = proof.mldsa65;
        return item.encode();
    }

    pub fn encode(self: *const Signed) ![signed_len]u8 {
        const unsigned = try self.declaration.encodeUnsigned();
        if (!std.meta.eql(digest(&unsigned), self.declaration.route.declaration)) return error.StaleDeclaration;
        return unsigned ++ try self.envelope(.initiator) ++ try self.envelope(.responder);
    }

    fn extract(raw: []const u8, decl: *const Declaration, role: frames.Role) !Proof {
        var item = try record.decode(raw);
        const proof: Proof = .{ .ed25519 = item.sigs.ed25519, .mldsa65 = item.sigs.mldsa65 };
        item.sigs.ed25519 = @splat(0);
        item.sigs.mldsa65 = @splat(0);
        if (!std.meta.eql(item, decl.subjectRecord(role))) return error.RecordMismatch;
        return proof;
    }

    /// Decoding checks cross-record bindings. Only a live permit authorizes use.
    pub fn decode(raw: []const u8) !Signed {
        if (raw.len != signed_len) return error.MalformedDeclaration;
        const decl = try Declaration.decodeUnsigned(raw[0..unsigned_len]);
        const second = unsigned_len + record.encoded_len;
        return .{
            .declaration = decl,
            .initiator = try extract(raw[unsigned_len..second], &decl, .initiator),
            .responder = try extract(raw[second..], &decl, .responder),
        };
    }

    fn verify(self: *const Signed, signer: *const PublicKeys) !void {
        try self.initiator.verify(try self.declaration.signingDigest(.initiator), signer);
        try self.responder.verify(try self.declaration.signingDigest(.responder), signer);
    }
};

/// The live owner supplies these fields independently of the signed record
/// and any candidate restored directory. The store supplies the actual bytes.
pub const Observation = struct {
    /// Only read by isolated test gates. A registered gate always uses its
    /// protected record, even when the resolver offers another byte slice.
    bytes: []const u8 = &.{},
    current: Stamp,
    /// Latest independently verified witness observation, never host time.
    latest_witness_ms: ?u64,
    signer: PublicKeys,
    subjects: Subjects,
    membership: peer.DurablePolicy,
    scope: ?peer.Scope,
    limits: Limits,
    revoked: bool,
};

/// A positive signature proof for one exact record and signer pair. Keep
/// this at a stable address under the same owner serialization as the gate.
pub const VerificationCache = struct {
    entry: ?Entry = null,

    const Entry = struct {
        bytes: [signed_len]u8,
        signer: PublicKeys,
        declaration: Declaration,
    };

    fn find(self: *const VerificationCache, bytes: []const u8, signer: *const PublicKeys) ?*const Declaration {
        const entry = if (self.entry) |*value| value else return null;
        if (!std.mem.eql(u8, &entry.bytes, bytes) or
            !std.mem.eql(u8, &entry.signer.ed25519, &signer.ed25519) or
            !std.mem.eql(u8, &entry.signer.mldsa65, &signer.mldsa65)) return null;
        return &entry.declaration;
    }
};

pub const Gate = struct {
    context: *anyopaque,
    /// Borrow bytes and membership through the serialized permit check. Null
    /// denies this role. Never obtain a stamp or pin from the offered object.
    resolve: *const fn (*anyopaque, *const pipe.Route, frames.Role) anyerror!?Observation,
    registry: ?*const Registry = null,
    cache: ?*VerificationCache = null,

    pub fn approve(context: *anyopaque, route: *const pipe.Route, role: frames.Role) !bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        _ = self.permit(route, role) catch return false;
        return true;
    }

    fn forRole(self: *const Gate, route: *const pipe.Route, role: frames.Role) !*const Registry {
        const registry = self.registry orelse return error.RegistryRequired;
        const local = if (role == .initiator) &route.initiator else &route.responder;
        const remote = if (role == .initiator) &route.responder else &route.initiator;
        if (!std.meta.eql(local.key.x25519, registry.local) or !std.meta.eql(remote.key.x25519, registry.remote)) return error.WrongEnrollment;
        // The register, counter and meter each retain their own last reply.
        if (registry.store.config.max_replies < 3) return error.InsufficientReplyCapacity;
        return registry;
    }

    /// Install only a fully verified pair for this owner. After lost results,
    /// recheck the protected cut with a fresh handle and the current pins.
    pub fn install(self: *const Gate, route: *const pipe.Route, role: frames.Role, candidate: []const u8) !void {
        const registry = try self.forRole(route, role);
        if (candidate.len != signed_len) return error.MalformedDeclaration;
        const owned = candidate[0..signed_len].*;
        var observed = try self.live(route, role);
        observed.bytes = &owned;
        _ = try self.verify(route, &observed);
        try registry.install(observed.current, &owned);
    }

    fn live(self: *const Gate, route: *const pipe.Route, role: frames.Role) !Observation {
        const observed = (try self.resolve(self.context, route, role)) orelse return error.UnapprovedPipe;
        if (observed.revoked) return error.RevokedPipe;
        return observed;
    }

    pub fn permit(self: *const Gate, route: *const pipe.Route, role: frames.Role) !Permit {
        var observed = try self.live(route, role);
        var raw: [signed_len]u8 = undefined;
        if (self.registry != null or !@import("builtin").is_test) {
            const registry = try self.forRole(route, role);
            const entry = (try registry.load(&raw)) orelse return error.MissingEnrollment;
            if (entry.revoked) return error.RevokedPipe;
            if (!std.meta.eql(entry.stamp, observed.current)) return error.StaleDeclaration;
            observed.bytes = entry.bytes;
        }
        return self.verify(route, &observed);
    }

    fn verify(self: *const Gate, route: *const pipe.Route, observed: *const Observation) !Permit {
        if (self.cache) |cache| {
            if (cache.find(observed.bytes, &observed.signer)) |decl| return checkCurrent(route, observed, decl);
        }

        if (observed.bytes.len != signed_len) return error.MalformedDeclaration;
        // Verify the exact owned bytes that can later satisfy a cache lookup.
        const bytes = observed.bytes[0..signed_len].*;
        const signed = try Signed.decode(&bytes);
        const verified = try checkCurrent(route, observed, &signed.declaration);
        try signed.verify(&observed.signer);
        if (self.cache) |cache| cache.entry = .{ .bytes = bytes, .signer = observed.signer, .declaration = signed.declaration };
        return verified;
    }

    fn checkCurrent(route: *const pipe.Route, observed: *const Observation, decl: *const Declaration) !Permit {
        const actual: Stamp = .{ .generation = decl.generation, .digest = decl.route.declaration };
        if (!std.meta.eql(observed.current, actual)) return error.StaleDeclaration;
        // The issued epoch is a floor. A witnessed day change requires a
        // fresh transport life but never grants the same record a new budget.
        const latest = observed.latest_witness_ms orelse return error.WitnessUnavailable;
        const epoch = latest / witness_day_ms;
        if (epoch < decl.route.witness_epoch) return error.WitnessBeforeApproval;
        var current = decl.route;
        current.witness_epoch = epoch;
        if (!std.meta.eql(current, route.*)) return error.WrongRoute;
        if (!std.meta.eql(observed.scope, decl.route.scope)) return error.WrongScope;
        if (!std.meta.eql(observed.limits, decl.limits)) return error.UnapprovedLimits;
        if (!std.meta.eql(observed.signer.pin(), decl.signer_pin)) return error.WrongSigningPin;
        if (!std.meta.eql(observed.subjects.addresses(route), decl.identities)) return error.WrongEndpointPin;
        _ = try observed.membership.stamp(route.store);
        _ = try checks.checkPeerDevices(observed.membership.table.?, route.initiator.device, route.responder.device);
        return .{ .scope = decl.route.scope, .limits = decl.limits, .identities = decl.identities };
    }
};

/// Trusted metadata for one datum. Its class, scope and shape must come from
/// the application admission path, never from an unchecked peer assertion.
pub const Flow = struct {
    scope: ?peer.Scope,
    shape: Shape,
    class: Class,
    direction: transport.Direction,
};

/// Valid only for the current serialized use. Re-resolve the gate for each
/// admission. Carrier wire accounting includes retries and control frames.
pub const Permit = struct {
    scope: ?peer.Scope,
    limits: Limits,
    identities: Identities,

    pub fn checkType(self: Permit, flow: Flow) !void {
        if (!std.meta.eql(self.scope, flow.scope)) return error.WrongScope;
        if (!std.meta.eql(self.limits.shape, flow.shape)) return error.WrongShape;
        if (@intFromEnum(flow.class) > @intFromEnum(self.limits.class)) return error.ClassDenied;
    }

    pub fn authorize(self: Permit, flow: Flow) !void {
        try self.checkType(flow);
        if (!self.limits.directions.allows(flow.direction)) return error.DirectionDenied;
    }

    /// Returns the next aggregate total. The caller retains the spent total
    /// for the entire metered admission and serializes the debit with use.
    pub fn charge(self: Permit, spent: u64, wire_bytes: u64) !u64 {
        if (wire_bytes == 0) return error.InvalidByteCount;
        const next = std.math.add(u64, spent, wire_bytes) catch return error.WireBudgetExceeded;
        if (next > self.limits.wire_budget) return error.WireBudgetExceeded;
        return next;
    }
};

fn digest(raw: []const u8) peer.Digest {
    var out: peer.Digest = undefined;
    Blake3.hash(raw, &out, .{});
    return out;
}

fn le(value: u64) [8]u8 {
    var out: [8]u8 = undefined;
    std.mem.writeInt(u64, &out, value, .little);
    return out;
}

fn field(reader: *Reader, comptime len: usize) ![len]u8 {
    return (try reader.take(len))[0..len].*;
}

fn encodeEndpoint(endpoint: *const pipe.Endpoint) [endpoint_len]u8 {
    const claim = endpoint.device;
    return claim.node.raw ++ claim.key ++ claim.machine ++ endpoint.key.x25519 ++ endpoint.key.kem;
}

fn decodeEndpoint(reader: *Reader) !pipe.Endpoint {
    return .{
        .device = .{ .node = .{ .raw = try field(reader, 33) }, .key = try field(reader, 33), .machine = try field(reader, 16) },
        .key = .{ .x25519 = try field(reader, 32), .kem = try field(reader, kem_len) },
    };
}
