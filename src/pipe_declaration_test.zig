const std = @import("std");
const declaration = @import("service/pipe_declaration.zig");
const pipe = @import("service/peer_pipe.zig");
const peer = @import("service/peer_session.zig");
const frames = @import("service/peer_frames.zig");
const member = @import("peer_session_test.zig");
const identity = @import("pipe_handshake_test.zig").identity;
const Ed = std.crypto.sign.Ed25519;
const Ml = @import("security/pq_provider.zig").Signature;
const shape = [_]u8{ 0x1e, 0x20 } ++ [_]u8{0x85} ** 32;
const e = std.testing;

pub const Approval = struct {
    route: pipe.Route,
    current: declaration.Stamp,
    signer: declaration.PublicKeys,
    subjects: declaration.Subjects,
    limits: declaration.Limits,
    bytes: [declaration.signed_len]u8,
};

fn nodeKeys(seed: u8) !declaration.PublicKeys {
    var ed = try Ed.KeyPair.generateDeterministic(@splat(seed));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ed));
    var ml = try Ml.KeyPair.generateDeterministic(@splat(seed +% 1));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ml));
    return .{ .ed25519 = ed.public_key.toBytes(), .mldsa65 = ml.public_key.toBytes() };
}

fn proof(ed: *const Ed.KeyPair, ml: *const Ml.KeyPair, message: peer.Digest) !declaration.Proof {
    return .{ .ed25519 = (try ed.sign(&message, null)).toBytes(), .mldsa65 = (try ml.sign(&message, null)).toBytes() };
}

/// Deterministic test keys, separate from the handshake identities.
pub fn sign(route: pipe.Route, generation: u64, limits: declaration.Limits, seed: u8) !Approval {
    var ed = try Ed.KeyPair.generateDeterministic(@splat(seed));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ed));
    var ml = try Ml.KeyPair.generateDeterministic(@splat(seed +% 1));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ml));
    const signer: declaration.PublicKeys = .{ .ed25519 = ed.public_key.toBytes(), .mldsa65 = ml.public_key.toBytes() };
    const subjects: declaration.Subjects = .{ .initiator = try nodeKeys(121), .responder = try nodeKeys(131) };
    const decl = try declaration.Declaration.prepare(route, generation, limits, &signer, &subjects);
    const signed: declaration.Signed = .{
        .declaration = decl,
        .initiator = try proof(&ed, &ml, try decl.signingDigest(.initiator)),
        .responder = try proof(&ed, &ml, try decl.signingDigest(.responder)),
    };
    return .{ .route = decl.route, .current = try decl.stamp(), .subjects = subjects, .signer = signer, .limits = limits, .bytes = try signed.encode() };
}

pub const Source = struct {
    approval: Approval,
    membership: peer.DurablePolicy,
    observed_scope: ?peer.Scope,
    disk: ?[]const u8 = null,
    allowed_role: ?frames.Role = null,
    latest_witness_ms: ?u64 = 345 * declaration.witness_day_ms,
    revoked: bool = false,
    present: bool = true,
    calls: usize = 0,

    pub fn gate(self: *Source) declaration.Gate {
        return .{ .context = self, .resolve = resolve };
    }

    fn resolve(context: *anyopaque, _: *const pipe.Route, role: frames.Role) !?declaration.Observation {
        const self: *Source = @ptrCast(@alignCast(context));
        self.calls += 1;
        if (!self.present or (self.allowed_role != null and self.allowed_role.? != role)) return null;
        return .{
            .bytes = self.disk orelse &self.approval.bytes,
            .current = self.approval.current,
            .latest_witness_ms = self.latest_witness_ms,
            .signer = self.approval.signer,
            .subjects = self.approval.subjects,
            .membership = self.membership,
            .scope = self.observed_scope,
            .limits = self.approval.limits,
            .revoked = self.revoked,
        };
    }
};

fn fixture() !Source {
    var initial = try identity(11);
    defer initial.deinit();
    var answer = try identity(29);
    defer answer.deinit();
    const membership = try member.canonicalPolicy();
    const enrolled = member.carrier(membership, 1);
    const route: pipe.Route = .{
        .declaration = @splat(0),
        .store = enrolled.store,
        .scope = .{ .store_id = enrolled.store, .tenant_id = @splat(4), .domain_id = @splat(5) },
        .initiator = .{ .device = enrolled.local.device, .key = initial.public() },
        .responder = .{ .device = enrolled.remote.device, .key = answer.public() },
        .mode = .udp,
        .suite = .chacha20_poly1305,
        .witness_epoch = 345,
    };
    const limits: declaration.Limits = .{
        .class = .scoped,
        .shape = shape,
        .directions = .initiator_to_responder,
        .wire_budget = 2_500,
    };
    return .{ .approval = try sign(route, 7, limits, 41), .membership = membership, .observed_scope = route.scope };
}

test "peer pipe declaration verifies both signatures on disk and binds the canonical route digest" {
    var source = try fixture();
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(e.io, .{ .sub_path = "approval", .data = &source.approval.bytes });
    const on_disk = try tmp.dir.readFileAlloc(e.io, "approval", e.allocator, .limited(declaration.signed_len + 1));
    defer e.allocator.free(on_disk);
    source.disk = on_disk;
    var gate = source.gate();
    const decoded = try declaration.Signed.decode(on_disk);
    try e.expectEqualDeep(source.approval.route, decoded.declaration.route);
    try e.expectEqualSlices(u8, on_disk, &try decoded.encode());
    var expected: peer.Digest = undefined;
    std.crypto.hash.Blake3.hash(on_disk[0..declaration.unsigned_len], &expected, .{});
    try e.expectEqual(expected, decoded.declaration.route.declaration);
    var other = decoded.declaration;
    other.route.declaration = @splat(0);
    try e.expectEqualSlices(u8, on_disk[0..declaration.unsigned_len], &try other.encodeUnsigned());
    try e.expect(try declaration.Gate.approve(&gate, &source.approval.route, .initiator));
    try e.expect(try declaration.Gate.approve(&gate, &source.approval.route, .responder));
    try e.expectEqual(2, source.calls);
}

test "peer pipe declaration cache misses on changed signature bytes and either signing key" {
    var source = try fixture();
    var cache: declaration.VerificationCache = .{};
    var gate = source.gate();
    gate.cache = &cache;
    const route = &source.approval.route;
    const encoded = source.approval.bytes;
    var tampered = encoded;
    source.disk = &tampered;
    _ = try gate.permit(route, .initiator);
    try e.expectEqualSlices(u8, &encoded, &cache.entry.?.bytes);

    // Reseal both envelopes so these cases require signature verification.
    for ([_]frames.Role{ .initiator, .responder }) |role| {
        var changed = try declaration.Signed.decode(&encoded);
        const target = if (role == .initiator) &changed.initiator else &changed.responder;
        target.ed25519[0] ^= 0x80;
        tampered = try changed.encode();
        try e.expectError(error.BadEd25519Signature, gate.permit(route, .initiator));
        target.ed25519[0] ^= 0x80;
        target.mldsa65[0] ^= 1;
        tampered = try changed.encode();
        try e.expectError(error.BadMlDsaSignature, gate.permit(route, .initiator));
    }
    try e.expectEqualSlices(u8, &encoded, &cache.entry.?.bytes);

    source.disk = null;
    source.approval.signer.ed25519[0] ^= 1;
    try e.expectError(error.WrongSigningPin, gate.permit(route, .initiator));
    source.approval.signer.ed25519[0] ^= 1;
    source.approval.signer.mldsa65[0] ^= 1;
    try e.expectError(error.WrongSigningPin, gate.permit(route, .initiator));
    source.approval.signer.mldsa65[0] ^= 1;
    try e.expectEqualDeep(source.approval.signer, cache.entry.?.signer);
    _ = try gate.permit(route, .initiator);
}

test "peer pipe declaration requires the exact route including both device and hybrid key claims" {
    var source = try fixture();
    var cache: declaration.VerificationCache = .{};
    var gate = source.gate();
    gate.cache = &cache;
    const route = source.approval.route;
    _ = try gate.permit(&route, .responder);
    for (0..13) |which| {
        var changed = route;
        switch (which) {
            0 => changed.declaration[0] ^= 1,
            1 => changed.store[0] ^= 1,
            2 => changed.scope = null,
            3 => changed.initiator.device.node = try peer.Name.init("elsewhere"),
            4 => changed.initiator.device.machine[0] ^= 1,
            5 => changed.responder.device.key[0] ^= 1,
            6 => changed.initiator.key.x25519[0] ^= 1,
            7 => changed.initiator.key.kem[0] ^= 1,
            8 => changed.responder.key.x25519[0] ^= 1,
            9 => changed.responder.key.kem[0] ^= 1,
            10 => changed.mode = .tcp,
            11 => changed.suite = .aes_256_gcm,
            12 => changed.witness_epoch += 1,
            else => unreachable,
        }
        try e.expectError(error.WrongRoute, gate.permit(&changed, .responder));
    }
    var changed = route;
    std.mem.swap(pipe.Endpoint, &changed.initiator, &changed.responder);
    try e.expectError(error.WrongRoute, gate.permit(&changed, .responder));
}

test "peer pipe declaration cache replaces a valid proof for a new route and signer pair" {
    var source = try fixture();
    var cache: declaration.VerificationCache = .{};
    var gate = source.gate();
    gate.cache = &cache;
    const previous = source.approval;
    _ = try gate.permit(&previous.route, .initiator);
    var route = previous.route;
    route.mode = .tcp;
    source.approval = try sign(route, previous.current.generation + 1, previous.limits, 91);
    try e.expectError(error.WrongRoute, gate.permit(&previous.route, .initiator));
    try e.expectEqualDeep(previous.signer, cache.entry.?.signer);
    _ = try gate.permit(&source.approval.route, .initiator);
    try e.expectEqualDeep(source.approval.route, cache.entry.?.declaration.route);
    try e.expectEqualDeep(source.approval.signer, cache.entry.?.signer);
    try e.expectEqualSlices(u8, &source.approval.bytes, &cache.entry.?.bytes);
}

test "peer pipe declaration rechecks independent floors, scope, limits and membership" {
    var source = try fixture();
    var cache: declaration.VerificationCache = .{};
    var gate = source.gate();
    gate.cache = &cache;
    const route = source.approval.route;
    _ = try gate.permit(&route, .initiator);
    source.approval.current.generation += 1;
    try e.expectError(error.StaleDeclaration, gate.permit(&route, .initiator));
    source.approval.current.generation -= 1;
    source.approval.current.digest[0] ^= 1;
    try e.expectError(error.StaleDeclaration, gate.permit(&route, .initiator));
    source.approval.current.digest[0] ^= 1;
    source.observed_scope = null;
    try e.expectError(error.WrongScope, gate.permit(&route, .initiator));
    source.observed_scope = route.scope;
    source.approval.limits.class = .public;
    try e.expectError(error.UnapprovedLimits, gate.permit(&route, .initiator));
    source.approval.limits.class = .scoped;
    source.membership.trust.current.version += 1;
    try e.expectError(error.TableReplayed, gate.permit(&route, .initiator));
    source.membership.trust.current.version -= 1;
    source.membership.pin = null;
    try e.expectError(error.NoPin, gate.permit(&route, .initiator));
    source.membership = try member.canonicalPolicy();
    source.revoked = true;
    try e.expectError(error.RevokedPipe, gate.permit(&route, .initiator));
    try e.expect(!try declaration.Gate.approve(&gate, &route, .initiator));
    source.revoked = false;
    source.allowed_role = .initiator;
    try e.expectError(error.UnapprovedPipe, gate.permit(&route, .responder));
    _ = try gate.permit(&route, .initiator);
    source.present = false;
    try e.expectError(error.UnapprovedPipe, gate.permit(&route, .initiator));
}

test "peer pipe declaration refuses resigned unrecognized device claims and retired enrollment" {
    var source = try fixture();
    const gate = source.gate();
    var route = source.approval.route;
    route.responder.device.machine[0] ^= 1;
    source.approval = try sign(route, 8, source.approval.limits, 41);
    try e.expectError(error.DeviceMismatch, gate.permit(&source.approval.route, .initiator));
    const retired = source.membership.table.?.find(try peer.Name.init("old-mac")).?;
    route.responder.device = .{ .node = retired.node, .key = retired.key, .machine = retired.machine };
    source.approval = try sign(route, 9, source.approval.limits, 41);
    try e.expectError(error.NodeRetired, gate.permit(&source.approval.route, .initiator));
}

test "peer pipe declaration authorizes only the declared flow and bounded aggregate wire bytes" {
    var source = try fixture();
    const gate = source.gate();
    const route = &source.approval.route;
    const permit = try gate.permit(route, .initiator);
    const flow: declaration.Flow = .{ .scope = route.scope, .shape = shape, .class = .scoped, .direction = .initiator_to_responder };
    try permit.authorize(flow);
    var changed = flow;
    changed.class = .public;
    try permit.authorize(changed);
    changed.class = .private;
    try e.expectError(error.ClassDenied, permit.authorize(changed));
    changed = flow;
    changed.direction = .responder_to_initiator;
    try e.expectError(error.DirectionDenied, permit.authorize(changed));
    changed = flow;
    changed.shape[2] ^= 1;
    try e.expectError(error.WrongShape, permit.authorize(changed));
    changed = flow;
    changed.scope = null;
    try e.expectError(error.WrongScope, permit.authorize(changed));
    try e.expectEqual(@as(u64, 2500), try permit.charge(try permit.charge(0, 1232), 1268));
    try e.expectError(error.WireBudgetExceeded, permit.charge(2500, 1));
    try e.expectError(error.WireBudgetExceeded, permit.charge(std.math.maxInt(u64), 1));
    try e.expectError(error.InvalidByteCount, permit.charge(0, 0));
}

test "peer pipe declaration rejects malformed encoding and a zero budget" {
    const source = try fixture();
    const raw = source.approval.bytes;
    try e.expectError(error.MalformedDeclaration, declaration.Signed.decode(raw[0 .. raw.len - 1]));
    try e.expectError(error.MalformedDeclaration, declaration.Signed.decode(&(raw ++ [_]u8{0})));
    var decl = (try declaration.Signed.decode(&raw)).declaration;
    decl.limits.wire_budget = 0;
    try e.expectError(error.MalformedDeclaration, decl.encodeUnsigned());
    decl.limits.wire_budget = 1;
    decl.route.scope = null;
    const canonical = try decl.encodeUnsigned();
    const store = std.mem.indexOf(u8, &canonical, &decl.route.store).?;
    var noncanonical = canonical;
    noncanonical[store + decl.route.store.len] = 1;
    try e.expectError(error.MalformedDeclaration, declaration.Declaration.decodeUnsigned(&noncanonical));
}
fn pairImage() ![3 * (Ed.PublicKey.encoded_length + Ml.PublicKey.encoded_length) + declaration.signed_len]u8 {
    const source = try fixture();
    const p = &source.approval;
    const i = &p.subjects.initiator;
    const r = &p.subjects.responder;
    return p.signer.ed25519 ++ p.signer.mldsa65 ++ i.ed25519 ++ i.mldsa65 ++ r.ed25519 ++ r.mldsa65 ++ p.bytes;
}

test "peer pipe declaration deterministic kind-18 pair matches the Go verifier input" {
    const bytes = try pairImage();
    var expected: [18411]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, @embedFile("pipe_vectors/pair.hex"));
    try e.expectEqualSlices(u8, &expected, &bytes);
}
test "peer pipe declaration pair blocks swapped envelopes, mixed generations and changed endpoint pins" {
    var source = try fixture();
    const previous = source.approval;
    const newer = try sign(previous.route, 8, previous.limits, 41);
    const split = declaration.unsigned_len + declaration.record.encoded_len;
    var wrong = previous.bytes;
    @memcpy(wrong[split..], newer.bytes[split..]);
    try e.expectError(error.RecordMismatch, declaration.Signed.decode(&wrong));
    @memcpy(wrong[split..], previous.bytes[declaration.unsigned_len..split]);
    try e.expectError(error.RecordMismatch, declaration.Signed.decode(&wrong));

    // A changed but canonical record, even with a fresh envelope checksum,
    // must not silently change the declared limit.
    var item = try declaration.record.decode(previous.bytes[split..]);
    item.budget += 1;
    wrong[split..].* = try item.encode();
    try e.expectError(error.RecordMismatch, declaration.Signed.decode(&wrong));
    var cache: declaration.VerificationCache = .{};
    var gate = source.gate();
    gate.cache = &cache;
    _ = try gate.permit(&previous.route, .initiator);
    source.approval.subjects.initiator.ed25519[3] ^= 1;
    try e.expectError(error.WrongEndpointPin, gate.permit(&previous.route, .initiator));
    source.approval.subjects = previous.subjects;
    source.approval.subjects.responder.mldsa65[2] ^= 1;
    try e.expectError(error.WrongEndpointPin, gate.permit(&previous.route, .responder));
    source.approval.subjects = previous.subjects;
    std.mem.swap(declaration.PublicKeys, &source.approval.subjects.initiator, &source.approval.subjects.responder);
    try e.expectError(error.WrongEndpointPin, gate.permit(&previous.route, .initiator));
}

test "peer pipe declaration protected pair verifies before publishing and retains revocation across restart" {
    const tx = @import("storage/transaction_commit.zig");
    const journal = @import("pipe_counters_test.zig");
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: journal.Witness = .{};
    var config = witness.config();
    config.max_replies = 3;
    try tx.create(e.allocator, e.io, tmp.dir, "paired", config, &.{});
    var source = try fixture();
    const prev = source.approval;
    const route = &prev.route;
    const next = try sign(route.*, prev.current.generation + 1, prev.limits, 43);
    for (0..3) |step| {
        var store = try tx.open(e.allocator, e.io, tmp.dir, "paired", config);
        defer store.close();
        var gate = source.gate();
        const registry: declaration.Registry = .{ .local = route.initiator.key.x25519, .remote = route.responder.key.x25519, .access = journal.access, .store = &store };
        gate.registry = &registry;
        var cache: declaration.VerificationCache = .{};
        gate.cache = &cache;
        try e.expectError(error.WrongEnrollment, gate.permit(route, .responder));
        if (step == 0) {
            try e.expectError(error.MissingEnrollment, gate.permit(route, .initiator));
            var altered = try declaration.Signed.decode(&prev.bytes);
            altered.responder.mldsa65[0] ^= 1;
            try e.expectError(error.BadMlDsaSignature, gate.install(route, .initiator, &try altered.encode()));
            try e.expectEqual(0, witness.cut.?.generation);
            try gate.install(route, .initiator, &prev.bytes);
            try e.expectEqual(1, witness.cut.?.generation);
            try gate.install(route, .initiator, &prev.bytes);
            try e.expectEqual(1, witness.cut.?.generation);
            try registry.revoke(prev.current);
            try e.expectError(error.RevokedPipe, gate.permit(route, .initiator));
        } else if (step == 1) {
            try e.expectError(error.RevokedPipe, gate.permit(route, .initiator));
            try e.expectError(error.RevokedPipe, gate.install(route, .initiator, &prev.bytes));
            try e.expectError(error.StaleDeclaration, gate.install(&next.route, .initiator, &next.bytes));
            source.approval = next;
            try gate.install(&next.route, .initiator, &next.bytes);
        } else {
            // The resolver supplies only current policy. It cannot replace
            // the durable pair, including with another valid signed one.
            source.disk = &prev.bytes;
            _ = try gate.permit(&next.route, .initiator);
            source.approval = prev;
            try e.expectError(error.StaleDeclaration, gate.permit(route, .initiator));
            try e.expectError(error.StaleGeneration, gate.install(route, .initiator, &prev.bytes));
            source.approval = next;
            source.revoked = true;
            try e.expectError(error.RevokedPipe, gate.permit(&next.route, .initiator));
        }
    }
}
test "peer pipe declaration rotates from independent witness time without resetting the allowance" {
    const tx = @import("storage/transaction_commit.zig");
    const Meter = @import("service/pipe_meter.zig").Meter;
    const journal = @import("pipe_counters_test.zig");
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: journal.Witness = .{};
    var config = witness.config();
    config.max_replies = 3;
    try tx.create(e.allocator, e.io, tmp.dir, "epoch", config, &.{});
    var store = try tx.open(e.allocator, e.io, tmp.dir, "epoch", config);
    defer store.close();
    var source = try fixture();
    const original = source.approval.route;
    const registry: declaration.Registry = .{ .local = original.initiator.key.x25519, .remote = original.responder.key.x25519, .access = journal.access, .store = &store };
    var gate = source.gate();
    gate.registry = &registry;
    var cache: declaration.VerificationCache = .{};
    gate.cache = &cache;
    try gate.install(&original, .initiator, &source.approval.bytes);
    const permit = try gate.permit(&original, .initiator);
    var account = journal.access;
    account.client = @splat(22);
    var meter: Meter = .{ .store = &store, .access = account, .local = registry.local, .declaration = original.declaration, .limit = permit.limits.wire_budget, .block = 1 };
    try meter.spend(2499);
    const cut = witness.cut;
    source.latest_witness_ms = null;
    try e.expectError(error.WitnessUnavailable, gate.permit(&original, .initiator));
    const day = declaration.witness_day_ms;
    source.latest_witness_ms = 345 * day - 1;
    try e.expectError(error.WitnessBeforeApproval, gate.permit(&original, .initiator));
    source.latest_witness_ms = 346 * day - 1;
    _ = try gate.permit(&original, .initiator);
    source.latest_witness_ms = 346 * day;
    try e.expectError(error.WrongRoute, gate.permit(&original, .initiator));
    var rotated = original;
    rotated.witness_epoch = 346;
    try e.expectEqual(permit, try gate.permit(&rotated, .initiator));
    var next: Meter = .{ .store = &store, .access = account, .local = registry.local, .declaration = rotated.declaration, .limit = permit.limits.wire_budget, .block = 1 };
    try e.expectError(error.WireBudgetExceeded, next.spend(2));
    try e.expectEqual(cut, witness.cut);
    try next.spend(1);
    try e.expectEqual(2500, try next.reserved());
}

test "peer pipe declaration preflights three client windows before enrolling" {
    const tx = @import("storage/transaction_commit.zig");
    const journal = @import("pipe_counters_test.zig");
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: journal.Witness = .{};
    var config = witness.config();
    config.max_replies = 2;
    try tx.create(e.allocator, e.io, tmp.dir, "narrow", config, &.{});
    var store = try tx.open(e.allocator, e.io, tmp.dir, "narrow", config);
    defer store.close();
    var source = try fixture();
    const route = &source.approval.route;
    const registry: declaration.Registry = .{ .local = route.initiator.key.x25519, .remote = route.responder.key.x25519, .access = journal.access, .store = &store };
    var gate = source.gate();
    gate.registry = &registry;
    try e.expectError(error.InsufficientReplyCapacity, gate.install(route, .initiator, &source.approval.bytes));
    try e.expectEqual(0, witness.cut.?.generation);
}

pub const Transmission = struct {
    const Fixture = @import("pipe_grant_test.zig").Fixture;
    first: Fixture,
    second: Fixture,
    sent: usize = 0,
    received: usize = 0,
    revoke_receive: bool = false,
    missing: bool = false,
    revoked: [1]declaration.Address = undefined,

    pub fn init(approval: *const Approval) !Transmission {
        const ids = approval.subjects.addresses(&approval.route);
        const object = approval.limits.shape ++ [_]u8{ 0, 0 };
        var first = try Fixture.init(e.allocator, ids.initiator, object);
        errdefer first.deinit();
        return .{ .first = first, .second = try Fixture.init(e.allocator, ids.responder, object) };
    }

    pub fn deinit(self: *Transmission) void {
        self.first.deinit();
        self.second.deinit();
    }

    pub fn witness(self: *Transmission) pipe.Transmit {
        return .{ .context = self, .allocator = e.allocator, .current = observe };
    }

    fn observe(ctx: *anyopaque, q: pipe.Release) !?pipe.grant.Proof {
        const self: *Transmission = @ptrCast(@alignCast(ctx));
        if (self.missing) return null;
        if (q.receiving) self.received += 1 else self.sent += 1;
        const f = if (q.flow.direction == .initiator_to_responder) &self.first else &self.second;
        var current = f.proof();
        if (q.receiving and self.revoke_receive) {
            self.revoked[0] = @import("storage/authority_grant.zig").address(current.chain[0].record);
            current.revoked = &self.revoked;
        }
        return current;
    }
};
