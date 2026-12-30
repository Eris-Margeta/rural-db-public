//! RU-20 optional cold custody. The caller supplies authoritative catalog,
//! enrollment, policy and independently observed durability. This layer
//! neither activates a capability nor deletes or publishes a full copy.
const std = @import("std");
const arena = @import("arena.zig");
const placement = @import("custody_placement.zig");
const replica = @import("replica_check.zig");
const replica_codec = @import("replica_codec.zig");
const receipts = @import("custody_receipts.zig");
const rs = @import("coded_reed_solomon.zig");

pub const Id = placement.Id;
pub const Digest = placement.Digest;
pub const Hash = arena.Hash;
pub const max_shards = rs.max_n;
pub const max_group_bytes = 8 << 20;
const absent: Id = @splat(0);
const missing_digest: Digest = @splat(0);

pub const Profile = enum {
    laboratory,
    production,

    pub fn k(self: Profile) u8 {
        return switch (self) {
            .laboratory => 3,
            .production => 10,
        };
    }

    pub fn n(self: Profile) u8 {
        return switch (self) {
            .laboratory => 5,
            .production => 14,
        };
    }
};

/// Hosts supply this only after checking current release evidence and owner
/// authorization for the exact candidate. Qualification runs never grant
/// retirement permission. The default admits neither profile.
pub const Access = union(enum) {
    disabled,
    qualification: Profile,
    qualified: Digest,

    fn profile(self: Access) !Profile {
        return switch (self) {
            .disabled => error.ProfileDisabled,
            .qualification => |requested| requested,
            .qualified => |evidence| if (equal(evidence, missing_digest))
                error.MissingQualification
            else
                .production,
        };
    }
};

pub const default_access: Access = .disabled;
pub const profile_version: u16 = 1;
pub const codec_id: u8 = 1;
const magic = "RUCODE1\x00";
const header_bytes = 171;
const entry_bytes = 1 + @sizeOf(Digest);
pub const max_manifest_bytes = header_bytes + max_shards * entry_bytes;

fn equal(a: anytype, b: @TypeOf(a)) bool {
    return std.meta.eql(a, b);
}

fn addressValid(address: Hash) bool {
    return address[0] == 0x1e and address[1] == 0x20;
}

/// Metadata of one independently authenticated source group. For a direct
/// object the root and group address coincide. For a paged object the
/// trusted catalog must bind the group's address, length and position to
/// the root. The input to the codec is the exact canonical representation.
pub const Source = struct {
    root: Hash,
    group_address: Hash,
    scope: @FieldType(placement.Ref, "scope"),
    generation: u64,
    group_index: u64,
    original_length: u64,
    class: placement.Class,
    encoding: placement.Encoding,
    representation: Id = absent,

    fn validate(self: Source) !void {
        if (!addressValid(self.root) or !addressValid(self.group_address) or self.generation == 0)
            return error.InvalidSource;
        if (self.original_length > max_group_bytes) return error.GroupTooLarge;
        switch (self.encoding) {
            .plain => if (self.class != .public or !equal(self.representation, absent)) return error.InvalidSource,
            .sealed => if (equal(self.representation, absent)) return error.InvalidSource,
        }
    }

    fn verify(self: Source, bytes: []const u8) !void {
        if (bytes.len != self.original_length or !equal(arena.blake3Multihash(bytes), self.group_address))
            return error.WrongOriginalIdentity;
    }
};

/// Each entry is encoded as its explicit index (ascending from zero) and
/// a BLAKE3 shard digest. All unsigned integers are little-endian.
pub const Manifest = struct {
    profile: Profile,
    source: Source,
    digests: [max_shards]Digest = @splat(missing_digest),

    fn validate(self: Manifest, access: Access) !void {
        if (self.profile != try access.profile()) return error.ProfileMismatch;
        try self.source.validate();
        for (self.digests[self.profile.n()..]) |digest| {
            if (!equal(digest, missing_digest)) return error.InvalidManifest;
        }
    }

    fn shardBytes(self: Manifest) usize {
        const length: usize = @intCast(self.source.original_length);
        return (length + self.profile.k() - 1) / self.profile.k();
    }

    pub fn serialize(self: Manifest, access: Access, buffer: []u8) ![]const u8 {
        try self.validate(access);
        const size = header_bytes + @as(usize, self.profile.n()) * entry_bytes;
        if (buffer.len < size) return error.BufferTooSmall;
        const out = buffer[0..size];
        const source = self.source;
        out[0..8].* = magic.*;
        std.mem.writeInt(u16, out[8..10], profile_version, .little);
        out[10..13].* = .{ codec_id, self.profile.k(), self.profile.n() };
        std.mem.writeInt(u64, out[13..21], source.original_length, .little);
        std.mem.writeInt(u64, out[21..29], source.group_index, .little);
        out[29..63].* = source.root;
        out[63..97].* = source.group_address;
        out[97..113].* = source.scope.store_id;
        out[113..129].* = source.scope.tenant_id;
        out[129..145].* = source.scope.domain_id;
        std.mem.writeInt(u64, out[145..153], source.generation, .little);
        out[153] = @intFromEnum(source.class);
        out[154] = if (source.encoding == .plain) 1 else 2;
        out[155..171].* = source.representation;
        for (self.digests[0..self.profile.n()], 0..) |digest, index| {
            const entry = out[header_bytes + index * entry_bytes ..][0..entry_bytes];
            entry[0] = @intCast(index);
            entry[1..entry_bytes].* = digest;
        }
        return out;
    }

    pub fn parse(access: Access, raw: []const u8) !Manifest {
        const profile = try access.profile();
        if (raw.len < header_bytes or !std.mem.eql(u8, raw[0..8], magic)) return error.InvalidManifest;
        if (std.mem.readInt(u16, raw[8..10], .little) != profile_version) return error.UnknownProfileVersion;
        if (raw[10] != codec_id) return error.UnknownCodec;
        if (raw[11] != profile.k() or raw[12] != profile.n()) return error.ProfileMismatch;
        if (raw.len != header_bytes + @as(usize, profile.n()) * entry_bytes) return error.InvalidManifest;
        var manifest: Manifest = .{
            .profile = profile,
            .source = .{
                .original_length = std.mem.readInt(u64, raw[13..21], .little),
                .group_index = std.mem.readInt(u64, raw[21..29], .little),
                .root = raw[29..63].*,
                .group_address = raw[63..97].*,
                .scope = .{ .store_id = raw[97..113].*, .tenant_id = raw[113..129].*, .domain_id = raw[129..145].* },
                .generation = std.mem.readInt(u64, raw[145..153], .little),
                .class = std.enums.fromInt(placement.Class, raw[153]) orelse return error.InvalidManifest,
                .encoding = switch (raw[154]) {
                    1 => .plain,
                    2 => .sealed,
                    else => return error.InvalidManifest,
                },
                .representation = raw[155..171].*,
            },
        };
        for (manifest.digests[0..profile.n()], 0..) |*digest, index| {
            const entry = raw[header_bytes + index * entry_bytes ..][0..entry_bytes];
            if (entry[0] != index) return error.InvalidShardIndex;
            digest.* = entry[1..entry_bytes].*;
        }
        try manifest.validate(access);
        return manifest;
    }

    pub fn identity(self: Manifest, access: Access) !Digest {
        var buffer: [max_manifest_bytes]u8 = undefined;
        var digest: Digest = undefined;
        std.crypto.hash.Blake3.hash(try self.serialize(access, &buffer), &digest, .{});
        return digest;
    }
};

pub const Piece = struct { index: u8, bytes: []const u8 };

fn shardDigest(bytes: []const u8) Digest {
    var hash: Digest = undefined;
    std.crypto.hash.Blake3.hash(bytes, &hash, .{});
    return hash;
}

fn pieceValid(manifest: Manifest, piece: Piece) bool {
    return piece.index < manifest.profile.n() and piece.bytes.len == manifest.shardBytes() and
        equal(shardDigest(piece.bytes), manifest.digests[piece.index]);
}

pub const Encoded = struct {
    manifest: Manifest,
    storage: []u8,

    pub fn piece(self: Encoded, index: u8) !Piece {
        if (index >= self.manifest.profile.n()) return error.InvalidShardIndex;
        const width = self.manifest.shardBytes();
        return .{ .index = index, .bytes = self.storage[@as(usize, index) * width ..][0..width] };
    }

    pub fn deinit(self: Encoded, allocator: std.mem.Allocator) void {
        allocator.free(self.storage);
    }
};

pub fn encode(access: Access, allocator: std.mem.Allocator, source: Source, original: []const u8) !Encoded {
    const profile = try access.profile();
    try source.validate();
    try source.verify(original);
    var result: Encoded = .{ .manifest = .{ .profile = profile, .source = source }, .storage = undefined };
    const width = result.manifest.shardBytes();
    result.storage = try allocator.alloc(u8, @as(usize, profile.n()) * width);
    @memcpy(result.storage[0..original.len], original);
    @memset(result.storage[original.len .. @as(usize, profile.k()) * width], 0);
    rs.encode(result.storage, profile.k(), profile.n(), width);
    for (result.manifest.digests[0..profile.n()], 0..) |*digest, index| {
        digest.* = shardDigest(result.storage[index * width ..][0..width]);
    }
    return result;
}

pub const Recovered = struct {
    storage: []u8,
    length: usize,
    verified: u8,

    pub fn bytes(self: Recovered) []const u8 {
        return self.storage[0..self.length];
    }

    pub fn deinit(self: Recovered, allocator: std.mem.Allocator) void {
        allocator.free(self.storage);
    }
};

/// Check caller-trusted source metadata separately from the mutable shard
/// manifest. A corrupt or repeated shard never contributes to the threshold.
/// When enough pieces survive, the returned bytes have the original address.
pub fn reconstruct(access: Access, allocator: std.mem.Allocator, source: Source, manifest: Manifest, pieces: []const Piece) !Recovered {
    try manifest.validate(access);
    if (!equal(source, manifest.source)) return error.WrongSource;
    if (pieces.len > 2 * max_shards) return error.TooManyPieces;
    var found: [max_shards]?[]const u8 = @splat(null);
    for (pieces) |piece| {
        if (piece.index >= manifest.profile.n()) return error.InvalidShardIndex;
        if (found[piece.index] != null or !pieceValid(manifest, piece)) continue;
        found[piece.index] = piece.bytes;
    }
    var selected: [rs.max_k]u8 = undefined;
    var data: [rs.max_k][]const u8 = undefined;
    const k = manifest.profile.k();
    var count: u8 = 0;
    for (found[0..manifest.profile.n()], 0..) |value, index| {
        const bytes = value orelse continue;
        if (count < k) {
            selected[count] = @intCast(index);
            data[count] = bytes;
        }
        count += 1;
    }
    if (count < k) return error.InsufficientVerifiedPieces;
    const width = manifest.shardBytes();
    const length: usize = @intCast(source.original_length);
    const storage = try allocator.alloc(u8, @as(usize, k) * width);
    errdefer allocator.free(storage);
    try rs.decode(storage, selected[0..k], data[0..k], width);
    try source.verify(storage[0..length]);
    for (storage[length..]) |byte| if (byte != 0) return error.NoncanonicalPadding;
    return .{ .storage = storage, .length = length, .verified = count };
}

/// Rebuild the canonical encoded group and compare every expected digest.
/// The origin identity alone does not establish that each parity shard is
/// genuine. Re-encoding checks parity before authorizing a replacement.
pub fn rebuild(access: Access, allocator: std.mem.Allocator, source: Source, manifest: Manifest, pieces: []const Piece) !Encoded {
    const recovered = try reconstruct(access, allocator, source, manifest, pieces);
    defer recovered.deinit(allocator);
    const encoded = try encode(access, allocator, source, recovered.bytes());
    errdefer encoded.deinit(allocator);
    if (!equal(encoded.manifest.digests, manifest.digests)) return error.NoncanonicalCodeword;
    return encoded;
}

pub const Holder = struct {
    custody: placement.Holder,
    device: receipts.Device,
    enrollment_batch: Id,
    subnet24: ?u24,
    autonomous_system: u32,
};

pub const Inventory = struct { version: u64, holders: []const Holder };

/// The authenticated caller supplies the currently applicable policy and
/// its floor. Explicit correlated failures are bound by the policy digest.
pub const Policy = struct {
    id: Id,
    version: u64,
    floor: u64,
    inventory_version: u64,
    scope: @FieldType(Source, "scope"),
    class: placement.Class,
    encoding: placement.Encoding,
    failure_set: Digest,
    max_observation_age: u64,
    sealed_overhead: u64 = 0,
    qualification: ?Digest = null,
    allow_full_copy_replacement: bool = false,
    retain_full_copy_until: u64 = std.math.maxInt(u64),
};

pub const Assignment = struct { index: u8, holder: Id };

pub const Plan = struct {
    manifest: Digest,
    policy_id: Id,
    policy_version: u64,
    inventory_version: u64,
    count: u8,
    holders: [max_shards]Id = @splat(absent),

    pub fn assignment(self: Plan, index: u8) !Assignment {
        if (index >= self.count or index >= max_shards) return error.InvalidShardIndex;
        return .{ .index = index, .holder = self.holders[index] };
    }

    /// Commits the exact index-to-holder mapping for an observation record.
    pub fn identity(self: Plan) Digest {
        var hash = std.crypto.hash.Blake3.init(.{});
        hash.update("RURAL/RU20/PLAN/1\x00" ++ self.manifest ++ self.policy_id ++
            integer(self.policy_version) ++ integer(self.inventory_version) ++ [1]u8{self.count});
        for (self.holders) |holder| hash.update(&holder);
        var digest: Digest = undefined;
        hash.final(&digest);
        return digest;
    }
};

fn validateInputs(access: Access, manifest: Manifest, inventory: Inventory, p: Policy, losses: []const placement.Loss) !Digest {
    const identity = try manifest.identity(access);
    if (p.version == 0 or p.floor == 0 or p.version < p.floor or equal(p.id, absent) or
        !equal(p.failure_set, try placement.lossDigest(losses))) return error.StalePolicy;
    if (!manifest.source.scope.eql(p.scope) or manifest.source.class != p.class or manifest.source.encoding != p.encoding)
        return error.WrongSource;
    if (inventory.version == 0 or inventory.version != p.inventory_version) return error.StaleInventory;
    if (inventory.holders.len > placement.max_inventory) return error.InvalidInventory;
    if (p.encoding == .sealed and p.sealed_overhead == 0) return error.InvalidPolicy;
    for (inventory.holders, 0..) |holder, i| {
        if (equal(holder.custody.id, absent) or !equal(holder.custody.id, holder.device.holder))
            return error.InvalidInventory;
        for (inventory.holders[0..i]) |earlier| {
            const a = holder.custody.physical;
            const b = earlier.custody.physical;
            if (equal(holder.custody.id, earlier.custody.id) or equal(holder.device.node, earlier.device.node))
                return error.InvalidInventory;
            if (!knownPhysical(a) or !knownPhysical(b)) continue;
            if ((equal(a.parent, b.parent) and !equal(a.controller, b.controller)) or
                (equal(a.controller, b.controller) and !equal(a.site, b.site))) return error.InvalidTopology;
        }
    }
    for (losses) |loss| {
        for (loss.targets) |target| {
            // Key recovery, when needed, is verified separately against the
            // same loss policy. This list checks data holder failure only.
            if (target.domain == .key_recovery) return error.InvalidLoss;
            for (inventory.holders) |holder| {
                if (placement.affected(holder.custody, target)) break;
            } else return error.UnknownLossTarget;
        }
    }
    return identity;
}

fn knownPhysical(physical: placement.Physical) bool {
    return !equal(physical.parent, absent) and !equal(physical.controller, absent) and !equal(physical.site, absent);
}

fn eligible(holder: Holder, manifest: Manifest, policy: Policy) bool {
    const h = holder.custody;
    if (!h.enrolled or !h.durable or h.tier != .zero or h.use != .data or h.classes & policy.class.bit() == 0 or
        !knownPhysical(h.physical) or equal(holder.enrollment_batch, absent) or holder.subnet24 == null or
        holder.autonomous_system == 0 or equal(holder.device.machine, absent)) return false;
    const overhead = if (policy.encoding == .sealed) policy.sealed_overhead else 0;
    const needed = std.math.add(u64, manifest.shardBytes(), overhead) catch return false;
    return h.use.data.capacity >= needed and
        (policy.class != .private or h.isolated) and
        (if (policy.encoding == .plain) !h.blind else h.use.data.sealed_per_holder);
}

fn sharesDomain(a: Holder, b: Holder) bool {
    return equal(a.custody.id, b.custody.id) or equal(a.device.key, b.device.key) or
        equal(a.enrollment_batch, b.enrollment_batch) or
        a.subnet24 == b.subnet24 or a.autonomous_system == b.autonomous_system or
        equal(a.device.machine, b.device.machine) or equal(a.custody.physical.parent, b.custody.physical.parent) or
        equal(a.custody.physical.controller, b.custody.physical.controller);
}

fn affected(holder: Holder, loss: placement.Loss) bool {
    for (loss.targets) |target| if (placement.affected(holder.custody, target)) return true;
    return false;
}

const Selected = [max_shards]?*const Holder;

fn fits(selected: Selected, candidate: *const Holder, manifest: Manifest, losses: []const placement.Loss) bool {
    const redundant = manifest.profile.n() - manifest.profile.k();
    var site_shards: u8 = 1;
    for (selected) |maybe_holder| {
        const holder = maybe_holder orelse continue;
        if (sharesDomain(holder.*, candidate.*)) return false;
        site_shards += @intFromBool(equal(holder.custody.physical.site, candidate.custody.physical.site));
    }
    if (site_shards > redundant) return false;
    for (losses) |loss| {
        if (!affected(candidate.*, loss)) continue;
        var count: u8 = 1;
        for (selected) |maybe_holder| if (maybe_holder) |holder| {
            count += @intFromBool(affected(holder.*, loss));
        };
        if (count > redundant) return false;
    }
    return true;
}

fn findHolder(inventory: Inventory, id: Id) ?*const Holder {
    for (inventory.holders) |*holder| if (equal(holder.custody.id, id)) return holder;
    return null;
}

fn rank(identity: Digest, index: u8, holder: Id) Digest {
    var digest: Digest = undefined;
    std.crypto.hash.Blake3.hash("RURAL/RU20/CODED/1\x00" ++ identity ++ [1]u8{index} ++ holder, &digest, .{});
    return digest;
}

/// Reuse still-eligible verified assignments as retained indices during repair.
/// Fill the empty indices in order using rendezvous rank, with node ID as the
/// final tie break. A constrained greedy search can refuse a feasible plan.
pub fn plan(access: Access, manifest: Manifest, inventory: Inventory, p: Policy, losses: []const placement.Loss, retained: []const Assignment) !Plan {
    const identity = try validateInputs(access, manifest, inventory, p, losses);
    const n = manifest.profile.n();
    if (retained.len > n) return error.InvalidPlacement;
    var selected: Selected = @splat(null);
    for (retained) |assignment| {
        if (assignment.index >= n or selected[assignment.index] != null) return error.InvalidShardIndex;
        const holder = findHolder(inventory, assignment.holder) orelse return error.IneligibleHolder;
        if (!eligible(holder.*, manifest, p)) return error.IneligibleHolder;
        if (!fits(selected, holder, manifest, losses)) return error.InsufficientDiversity;
        selected[assignment.index] = holder;
    }
    var result: Plan = .{
        .manifest = identity,
        .policy_id = p.id,
        .policy_version = p.version,
        .inventory_version = inventory.version,
        .count = n,
    };
    for (selected[0..n], result.holders[0..n], 0..) |*slot, *output, index| {
        if (slot.* == null) {
            var best_rank: Digest = missing_digest;
            for (inventory.holders) |*candidate| {
                if (!eligible(candidate.*, manifest, p) or !fits(selected, candidate, manifest, losses)) continue;
                const score = rank(identity, @intCast(index), candidate.custody.id);
                if (!equal(output.*, absent) and !std.mem.lessThan(u8, &best_rank, &score) and
                    (!equal(score, best_rank) or !std.mem.lessThan(u8, &candidate.custody.id, output))) continue;
                best_rank = score;
                output.* = candidate.custody.id;
            }
            if (equal(output.*, absent)) return error.InsufficientDiversity;
            slot.* = findHolder(inventory, output.*).?;
        }
        output.* = slot.*.?.custody.id;
    }
    return result;
}

fn validatePlan(identity: Digest, manifest: Manifest, inventory: Inventory, policy: Policy, losses: []const placement.Loss, current: Plan) !Selected {
    const n = manifest.profile.n();
    if (!equal(current.manifest, identity) or current.count != n) return error.InvalidPlacement;
    if (current.inventory_version != inventory.version) return error.StaleInventory;
    if (!equal(current.policy_id, policy.id) or current.policy_version != policy.version) return error.StalePolicy;
    for (current.holders[n..]) |id| if (!equal(id, absent)) return error.InvalidPlacement;
    var selected: Selected = @splat(null);
    for (current.holders[0..n], 0..) |id, index| {
        const holder = findHolder(inventory, id) orelse return error.IneligibleHolder;
        if (!eligible(holder.*, manifest, policy)) return error.IneligibleHolder;
        if (!fits(selected, holder, manifest, losses)) return error.InsufficientDiversity;
        selected[index] = holder;
    }
    return selected;
}

const receipt_domain = "rural/coded-custody/1\x00";
pub const receipt_bytes = receipt_domain.len + 32 + 1 + 16 + 33 + 33 + 16 + 8 + 32 + 8 + 16 + 8 + 8;

fn integer(value: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    return bytes;
}

/// A signed claim for one index and the exact canonical manifest, enrollment
/// stamp, policy and observation time. Independent byte and durability
/// observations are still required.
pub const Statement = struct {
    manifest: Digest,
    index: u8,
    device: receipts.Device,
    table: replica.TableStamp,
    inventory_version: u64,
    policy_id: Id,
    policy_version: u64,
    observed_at: u64,

    pub fn message(self: Statement) [receipt_bytes]u8 {
        return receipt_domain.* ++ self.manifest ++ [1]u8{self.index} ++ self.device.holder ++
            self.device.node.raw ++ self.device.key ++ self.device.machine ++ integer(self.table.version) ++
            self.table.digest ++ integer(self.inventory_version) ++ self.policy_id ++
            integer(self.policy_version) ++ integer(self.observed_at);
    }
};

pub const Signed = struct { statement: Statement, signature: replica_codec.Signature };

pub const Enrollment = struct {
    table: replica.InForce,
    /// Independently pinned current owner enrollment table.
    current: replica.TableStamp,
};

pub const Confirmation = struct {
    /// Canonical shard bytes after any necessary holder-envelope decoding.
    bytes: []const u8,
    durable: bool,
    per_holder_sealed: bool = false,
};

pub const Evidence = struct {
    context: *anyopaque,
    /// Independent host observation of this holder and exact signed claim.
    /// Returned bytes must remain valid and immutable through the operation.
    confirm: *const fn (*anyopaque, Statement) anyerror!?Confirmation,
    /// Checks the current independent key-recovery evidence for this exact
    /// sealed source, policy and correlated loss set.
    keysRecoverable: ?*const fn (*anyopaque, Source, Policy, []const placement.Loss, u64) anyerror!bool = null,
};

pub const observation_bytes = 112;

pub const Assessment = struct {
    status: enum(u8) { healthy = 1, degraded = 2, unrecoverable = 3 },
    verified: u8,
    missing: std.StaticBitSet(max_shards),
    corrupt: std.StaticBitSet(max_shards),
    failed_loss: ?Id,
    pieces: [max_shards]Piece,
    plan_id: Digest,
    table: replica.TableStamp,
    observed_at: u64,
    shard_count: u8,

    /// Canonical historical observation for the caller's evidence journal.
    /// This record includes no borrowed shard bytes and grants no custody.
    pub fn record(self: Assessment) [observation_bytes]u8 {
        var raw: [observation_bytes]u8 = undefined;
        raw[0..8].* = "RUCOBS1\x00".*;
        raw[8..40].* = self.plan_id;
        raw[40..48].* = integer(self.table.version);
        raw[48..80].* = self.table.digest;
        raw[80..88].* = integer(self.observed_at);
        raw[88..92].* = .{ @intFromEnum(self.status), self.verified, self.shard_count, @intFromBool(self.failed_loss != null) };
        std.mem.writeInt(u16, raw[92..94], bitMask(self.missing), .little);
        std.mem.writeInt(u16, raw[94..96], bitMask(self.corrupt), .little);
        raw[96..112].* = self.failed_loss orelse absent;
        return raw;
    }
};

fn bitMask(set: std.StaticBitSet(max_shards)) u16 {
    var mask: u16 = 0;
    var iterator = set.iterator(.{});
    while (iterator.next()) |index| mask |= @as(u16, 1) << @as(u4, @intCast(index));
    return mask;
}

/// Verify a live plan against independent enrollment and observations. A
/// receipt alone cannot establish durability, even with a valid signature.
pub fn evaluate(access: Access, manifest: Manifest, inventory: Inventory, p: Policy, losses: []const placement.Loss, current: Plan, enrollment: Enrollment, now: u64, claims: []const Signed, evidence: Evidence) !Assessment {
    const identity = try validateInputs(access, manifest, inventory, p, losses);
    const selected = try validatePlan(identity, manifest, inventory, p, losses, current);
    if (!equal(replica.TableStamp.fromTable(enrollment.table), enrollment.current) or
        !equal(enrollment.table.table.storeId(), manifest.source.scope.store_id))
        return error.StaleEnrollment;
    if (claims.len > current.count) return error.InvalidPlacement;
    var result: Assessment = .{
        .status = .healthy,
        .verified = 0,
        .missing = .initEmpty(),
        .corrupt = .initEmpty(),
        .failed_loss = null,
        .pieces = @splat(.{ .index = 0, .bytes = &.{} }),
        .plan_id = current.identity(),
        .table = enrollment.current,
        .observed_at = now,
        .shard_count = current.count,
    };
    var seen = std.StaticBitSet(max_shards).initEmpty();
    for (0..current.count) |index| result.missing.set(index);
    for (claims) |claim| {
        const s = claim.statement;
        if (s.index >= current.count or seen.isSet(s.index)) return error.InvalidShardIndex;
        seen.set(s.index);
        if (!equal(s.manifest, identity)) return error.InvalidManifest;
        if (s.inventory_version != inventory.version) return error.StaleInventory;
        if (!equal(s.policy_id, p.id) or s.policy_version != p.version) return error.StalePolicy;
        if (s.observed_at > now or now - s.observed_at > p.max_observation_age) return error.StaleObservation;
        if (!equal(s.table, enrollment.current)) return error.StaleEnrollment;
        if (!equal(s.device, selected[s.index].?.device)) return error.WrongHolder;
        const row = enrollment.table.find(s.device.node) orelse return error.NodeNotEnrolled;
        if (row.closing != null) return error.NodeRetired;
        if (!equal(row.key, s.device.key)) return error.KeyNotEnrolled;
        if (!equal(row.machine, s.device.machine)) return error.DeviceMismatch;
        if (row.role == .witness or row.classes & p.class.bit() == 0) return error.IneligibleHolder;
        try replica.checkSignature(row.key, &s.message(), claim.signature);
        const confirmation = try evidence.confirm(evidence.context, s) orelse continue;
        if (!confirmation.durable or (p.encoding == .sealed and !confirmation.per_holder_sealed)) continue;
        const piece: Piece = .{ .index = s.index, .bytes = confirmation.bytes };
        if (!pieceValid(manifest, piece)) {
            result.corrupt.set(s.index);
            continue;
        }
        result.missing.unset(s.index);
        result.pieces[result.verified] = piece;
        result.verified += 1;
    }
    if (result.verified < current.count) result.status = .degraded;
    const k = manifest.profile.k();
    if (result.verified < k) result.status = .unrecoverable;
    for (losses) |loss| {
        var survivors = result.verified;
        for (result.pieces[0..result.verified]) |piece| {
            survivors -= @intFromBool(affected(selected[piece.index].?.*, loss));
        }
        if (survivors < k and (result.failed_loss == null or std.mem.lessThan(u8, &loss.id, &result.failed_loss.?))) {
            result.failed_loss = loss.id;
        }
    }
    return result;
}

pub const Replacement = enum { retain_full_copy, group_replacement_ready };

/// A caller may use readiness only after every group of the protected
/// original has passed under the same current policy. Existing retention
/// and full-copy deletion authorities still apply at publication.
pub fn replacement(access: Access, allocator: std.mem.Allocator, source: Source, manifest: Manifest, inventory: Inventory, p: Policy, losses: []const placement.Loss, current: Plan, enrollment: Enrollment, now: u64, claims: []const Signed, evidence: Evidence) !Replacement {
    const profile = try access.profile();
    if (profile != .production or access != .qualified or !p.allow_full_copy_replacement or now < p.retain_full_copy_until)
        return .retain_full_copy;
    if (p.qualification == null or !equal(p.qualification.?, access.qualified)) return .retain_full_copy;
    if (!equal(source, manifest.source)) return error.WrongSource;
    const observed = try evaluate(access, manifest, inventory, p, losses, current, enrollment, now, claims, evidence);
    if (observed.status != .healthy or observed.failed_loss != null) return .retain_full_copy;
    if (p.encoding == .sealed) {
        const check = evidence.keysRecoverable orelse return .retain_full_copy;
        if (!try check(evidence.context, source, p, losses, now)) return .retain_full_copy;
    }
    const canonical = try rebuild(access, allocator, source, manifest, observed.pieces[0..observed.verified]);
    canonical.deinit(allocator);
    return .group_replacement_ready;
}
