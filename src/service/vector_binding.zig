//! Pure public-vector binding derivation (Bot04 candidate leaf P5 r2, V4; not integrated).
//! r2 (Bot05 P5 note): Capture also carries the visibility-digest context.
//! No Database, IO, allocation, clock or authority. The caller passes one
//! coherent captured observation and the authenticated session; this module
//! only validates and encodes it. Every hashed field is fixed-width, except
//! the variable byte strings, which are le16-length-prefixed. Each domain is
//! u8-length-prefixed, so no two inputs share an encoding.
const std = @import("std");
const v = @import("../query/vector_search.zig");
const numeric = @import("../model/canonical_value.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Error = error{ MissingLifetime, PolicyEpochOverflow, InvalidBinding, InvalidDefinition };

/// Profile tag hashed into every derived identity; RAM and native never alias.
pub const Profile = enum(u8) { ram = 1, native = 2 };

/// RAM-binding invalidation scope (V-SCOPE-INVALIDATION, opt-in). `engine_global`
/// is the current rule and the default: the root digest hashes the engine-global
/// observed_sequence, so ANY commit unbinds. `scoped` binds to the indexed
/// branch (branch_id + head) and, through the visibility filter, the collection:
/// commits on other branches no longer unbind. Exact mode never trusts the index
/// (VECTOR-DECISIONS D4.5, D7.4), so the scope changes latency, never answers.
pub const Invalidation = enum(u8) { engine_global = 0, scoped = 1 };

/// Durable definition fields that enter the binding. `generation` is the
/// definition generation (catalog-versioned), never a storage generation.
pub const Definition = struct {
    space: u64,
    generation: u64,
    dimension: usize,
    metric: v.Metric,
    codec_version: u32 = numeric.exact_f32_codec_version,
    /// Opt-in scope; RAM only. The default keeps every binding byte-identical.
    invalidation: Invalidation = .engine_global,
};

/// Binding inputs from exactly one capture (CONTRACT-V4 §3). Either the S2 hold
/// (engine.snapshot(branch) + engine.branchInfo(2)) or one statusWithBranches(branch, 2);
/// never fields mixed from two captures. Both yield identical values for one engine
/// state: status.sequence == snapshot.observed_sequence (database.zig:1306, state.zig:923),
/// BranchInfo.head == snapshot.head (state.zig:359-366, 922).
pub const Capture = struct {
    head: u64,
    /// Engine-global sequence: ANY commit on ANY branch changes it, so a RAM seal is
    /// invalidated conservatively by unrelated commits (ROOT1303 OPEN2). Intended for M1.
    observed_sequence: u64,
    authority_head: u64,
    /// Visibility-digest inputs from the same capture: snapshot.authorization_epoch /
    /// catalog_version (state.zig:924-925) or status.context (= currentContext(),
    /// state.zig:616-618). catalog_version changes only via advance_versions (state.zig:1100-1103).
    authorization_epoch: u64,
    catalog_version: u64,

    pub const Context = struct { authorization_epoch: u64, catalog_version: u64 };
    /// The context this capture observed; P8 uses it for the visibility digest and
    /// for revalidation, so no second capture supplies it.
    pub fn context(self: Capture) Context {
        return .{ .authorization_epoch = self.authorization_epoch, .catalog_version = self.catalog_version };
    }
};

/// One coherent RAM observation (same publication): status, data branch and branch 2.
pub const RamObservation = struct {
    store_id: [16]u8,
    /// Authenticated process session (Application.session_id, checked at handle()).
    session_id: [16]u8,
    /// Database open lifetime (nextOpenId, starts at 1).
    open_id: u64,
    branch_id: u64,
    head: u64,
    observed_sequence: u64,
    authority_head: u64,

    pub fn fromCapture(store_id: [16]u8, session_id: [16]u8, open_id: u64, branch_id: u64, capture: Capture) RamObservation {
        return .{ .store_id = store_id, .session_id = session_id, .open_id = open_id, .branch_id = branch_id, .head = capture.head, .observed_sequence = capture.observed_sequence, .authority_head = capture.authority_head };
    }
};

/// One native read: selected root plus branch 2 head from the same captured context.
pub const NativeObservation = struct {
    store_id: [16]u8,
    incarnation: [16]u8,
    root_digest: [32]u8,
    /// Publication sequence of the selected root.
    sequence: u64,
    branch_id: u64,
    authority_head: u64,
};

pub const Visibility = struct {
    profile: Profile,
    collection: []const u8,
    field: []const u8,
    principal_id: []const u8,
    policy_epoch: u64,
    authorization_epoch: u64,
    catalog_version: u64,
    can_write: bool,
};

const ram_incarnation_domain = "rural.vector-ram-incarnation/1";
const ram_root_domain = "rural.vector-ram-root/1";
const ram_root_scoped_domain = "rural.vector-ram-root-scoped/1";
const visibility_domain = "rural.vector-visibility/2";

fn domain(h: *Sha256, name: []const u8) void {
    h.update(&[_]u8{@intCast(name.len)});
    h.update(name);
}
fn le64(h: *Sha256, value: u64) void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    h.update(&bytes);
}
fn prefixed(h: *Sha256, value: []const u8) Error!void {
    if (value.len > std.math.maxInt(u16)) return error.InvalidBinding;
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, @intCast(value.len), .little);
    h.update(&bytes);
    h.update(value);
}
fn zero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

/// Encoding of the observed policy epoch (branch-2 head + 1). It grants nothing.
pub fn policyEpoch(authority_head: u64) Error!u64 {
    return std.math.add(u64, authority_head, 1) catch error.PolicyEpochOverflow;
}

fn checkDefinition(d: Definition) Error!void {
    if (d.space == 0 or d.generation == 0 or d.dimension == 0 or d.dimension > 256) return error.InvalidDefinition;
    if (d.codec_version != numeric.exact_f32_codec_version) return error.InvalidDefinition;
}

pub fn ramIncarnation(o: RamObservation) Error![16]u8 {
    if (zero(&o.store_id) or zero(&o.session_id) or o.open_id == 0) return error.MissingLifetime;
    var h = Sha256.init(.{});
    domain(&h, ram_incarnation_domain);
    h.update(&[_]u8{@intFromEnum(Profile.ram)});
    h.update(&o.store_id);
    h.update(&o.session_id);
    le64(&h, o.open_id);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    const out: [16]u8 = digest[0..16].*;
    if (zero(&out)) return error.InvalidBinding;
    return out;
}

pub fn ramRootDigest(incarnation: [16]u8, o: RamObservation) Error![32]u8 {
    if (zero(&incarnation)) return error.MissingLifetime;
    var h = Sha256.init(.{});
    domain(&h, ram_root_domain);
    h.update(&[_]u8{@intFromEnum(Profile.ram)});
    h.update(&incarnation);
    le64(&h, o.branch_id);
    le64(&h, o.head);
    le64(&h, o.observed_sequence);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    if (zero(&digest)) return error.InvalidBinding;
    return digest;
}

/// Scoped root: the indexed branch at its head only. observed_sequence is not
/// hashed, so unrelated-branch commits keep the binding; a commit on this
/// branch moves head and unbinds. A distinct domain means a scoped root never
/// equals an engine-global root, so switching modes always unbinds.
pub fn ramRootDigestScoped(incarnation: [16]u8, o: RamObservation) Error![32]u8 {
    if (zero(&incarnation)) return error.MissingLifetime;
    var h = Sha256.init(.{});
    domain(&h, ram_root_scoped_domain);
    h.update(&[_]u8{@intFromEnum(Profile.ram)});
    h.update(&incarnation);
    le64(&h, o.branch_id);
    le64(&h, o.head);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    if (zero(&digest)) return error.InvalidBinding;
    return digest;
}

pub fn ramBinding(o: RamObservation, d: Definition) Error!v.Binding {
    try checkDefinition(d);
    if (o.branch_id == 0 or o.branch_id == 2) return error.InvalidBinding;
    const incarnation = try ramIncarnation(o);
    const root = switch (d.invalidation) {
        .engine_global => try ramRootDigest(incarnation, o),
        .scoped => try ramRootDigestScoped(incarnation, o),
    };
    return .{ .store_id = o.store_id, .incarnation = incarnation, .root_digest = root, .branch_id = o.branch_id, .snapshot = o.head, .policy_epoch = try policyEpoch(o.authority_head), .space = d.space, .generation = d.generation, .dimension = d.dimension, .metric = d.metric, .codec_version = d.codec_version };
}

pub fn nativeBinding(o: NativeObservation, d: Definition) Error!v.Binding {
    try checkDefinition(d);
    if (zero(&o.store_id) or zero(&o.incarnation) or zero(&o.root_digest)) return error.MissingLifetime;
    if (o.branch_id == 0 or o.branch_id == 2) return error.InvalidBinding;
    return .{ .store_id = o.store_id, .incarnation = o.incarnation, .root_digest = o.root_digest, .branch_id = o.branch_id, .snapshot = o.sequence, .policy_epoch = try policyEpoch(o.authority_head), .space = d.space, .generation = d.generation, .dimension = d.dimension, .metric = d.metric, .codec_version = d.codec_version };
}

/// Server-derived filter digest. authorization_epoch is kept independently of policy_epoch.
pub fn visibilityDigest(x: Visibility) Error![32]u8 {
    if (x.collection.len == 0 or x.collection.len > 160 or x.field.len == 0 or x.field.len > 160 or x.principal_id.len == 0) return error.InvalidBinding;
    var h = Sha256.init(.{});
    domain(&h, visibility_domain);
    h.update(&[_]u8{@intFromEnum(x.profile)});
    try prefixed(&h, x.collection);
    try prefixed(&h, x.field);
    try prefixed(&h, x.principal_id);
    le64(&h, x.policy_epoch);
    le64(&h, x.authorization_epoch);
    le64(&h, x.catalog_version);
    h.update(&[_]u8{@intFromBool(x.can_write)});
    var digest: [32]u8 = undefined;
    h.final(&digest);
    if (zero(&digest)) return error.InvalidBinding;
    return digest;
}

const t = std.testing;
fn ram() RamObservation {
    return .{ .store_id = .{1} ** 16, .session_id = .{2} ** 16, .open_id = 1, .branch_id = 1, .head = 0, .observed_sequence = 5, .authority_head = 0 };
}
const def: Definition = .{ .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2 };

test "ram binding is nonzero at head 0 and authority head 0" {
    const b = try ramBinding(ram(), def);
    try t.expectEqual(@as(u64, 1), b.policy_epoch);
    try t.expectEqual(@as(u64, 0), b.snapshot);
    try t.expect(!zero(&b.incarnation) and !zero(&b.root_digest));
}
test "ram binding changes with session, open lifetime, head and sequence" {
    const base = try ramBinding(ram(), def);
    var o = ram();
    o.session_id[0] = 9;
    try t.expect(!std.mem.eql(u8, &base.incarnation, &(try ramBinding(o, def)).incarnation));
    o = ram();
    o.open_id = 2;
    try t.expect(!std.mem.eql(u8, &base.incarnation, &(try ramBinding(o, def)).incarnation));
    o = ram();
    o.head = 1;
    try t.expect(!std.mem.eql(u8, &base.root_digest, &(try ramBinding(o, def)).root_digest));
    o = ram();
    o.observed_sequence = 6;
    try t.expect(!std.mem.eql(u8, &base.root_digest, &(try ramBinding(o, def)).root_digest));
}
test "missing lifetime identity refuses" {
    var o = ram();
    o.open_id = 0;
    try t.expectError(error.MissingLifetime, ramBinding(o, def));
    o = ram();
    o.session_id = .{0} ** 16;
    try t.expectError(error.MissingLifetime, ramBinding(o, def));
}
test "policy epoch overflow refuses" {
    var o = ram();
    o.authority_head = std.math.maxInt(u64);
    try t.expectError(error.PolicyEpochOverflow, ramBinding(o, def));
}
test "control branch and bad definitions refuse" {
    var o = ram();
    o.branch_id = 2;
    try t.expectError(error.InvalidBinding, ramBinding(o, def));
    var d = def;
    d.space = 0;
    try t.expectError(error.InvalidDefinition, ramBinding(ram(), d));
    d = def;
    d.generation = 0;
    try t.expectError(error.InvalidDefinition, ramBinding(ram(), d));
}
test "captures with equal fields bind equally; any sequence change unbinds" {
    const capture: Capture = .{ .head = 3, .observed_sequence = 9, .authority_head = 0, .authorization_epoch = 1, .catalog_version = 1 };
    const a = try ramBinding(RamObservation.fromCapture(.{1} ** 16, .{2} ** 16, 1, 1, capture), def);
    const b = try ramBinding(RamObservation.fromCapture(.{1} ** 16, .{2} ** 16, 1, 1, capture), def);
    try t.expect(std.meta.eql(a, b));
    var unrelated = capture;
    unrelated.observed_sequence = 10;
    const c = try ramBinding(RamObservation.fromCapture(.{1} ** 16, .{2} ** 16, 1, 1, unrelated), def);
    try t.expect(!std.mem.eql(u8, &a.root_digest, &c.root_digest));
    try t.expectEqual(a.snapshot, c.snapshot);
    try t.expectEqual(Capture.Context{ .authorization_epoch = 1, .catalog_version = 1 }, capture.context());
}
test "native binding pins root digest and publication sequence" {
    const n: NativeObservation = .{ .store_id = .{1} ** 16, .incarnation = .{3} ** 16, .root_digest = .{4} ** 32, .sequence = 77, .branch_id = 1, .authority_head = 4 };
    const b = try nativeBinding(n, def);
    try t.expectEqual(@as(u64, 77), b.snapshot);
    try t.expectEqual(@as(u64, 5), b.policy_epoch);
    try t.expectEqual(@as(u64, 1), b.generation);
}
test "visibility digest is length-delimited" {
    const a: Visibility = .{ .profile = .ram, .collection = "ab", .field = "c", .principal_id = "owner", .policy_epoch = 1, .authorization_epoch = 1, .catalog_version = 1, .can_write = true };
    var b = a;
    b.collection = "a";
    b.field = "bc";
    try t.expect(!std.mem.eql(u8, &(try visibilityDigest(a)), &(try visibilityDigest(b))));
    var c = a;
    c.profile = .native;
    try t.expect(!std.mem.eql(u8, &(try visibilityDigest(a)), &(try visibilityDigest(c))));
}
