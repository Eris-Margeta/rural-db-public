//! RU-16 policy-first gate for one domain and one authenticated channel.
//! The serialized host supplies independent current authority, durable local
//! observations and verification evidence. This gate performs no transfer,
//! installation or authorization of a writer. Every use rechecks the host.
const std = @import("std");
const peer = @import("peer_session.zig");
const codec = @import("../storage/replica_codec.zig");
const check = @import("../storage/replica_check.zig");
const t = @import("../storage/transaction_types.zig");
const records = @import("../storage/transaction_records.zig");

pub const Binding = struct {
    scope: t.Scope,
    /// The local endpoint coordinates rejoin. The remote endpoint is returning.
    channel: peer.AuthenticatedChannel,
};

pub const Key = struct { id: t.Id, version: u64 };
pub const KeyPolicy = union(enum) {
    unsealed,
    allowed: Key,
    revoked,
};

pub const Rules = struct {
    revision: u64,
    digest: t.Digest,
    epoch: u64,
    /// Earliest retained frontier from which a continuous suffix can be read.
    retention: u64,
    erasure: u64,
    revocation: u64,
    read_format: u16,
    write_format: u16,
    key: KeyPolicy,
};

pub const Policy = struct {
    membership: peer.PolicyStamp,
    administrator: codec.Key,
    rules: Rules,
};

pub const Seed = struct { cut: codec.Position, image: t.Hash };

pub const Current = struct {
    binding: Binding,
    membership: peer.DurablePolicy,
    rules: Rules,
    /// Independently verified authoritative frontier in rules.epoch.
    head: codec.Position,
    /// An independently selected snapshot with an exact immutable identity.
    seed: ?Seed = null,
};

pub const SeedTarget = struct {
    scope: t.Scope,
    node: check.DeviceClaim,
    policy: Policy,
    seed: Seed,
};

pub const SeedReceipt = struct { target: SeedTarget, install_record: t.Hash };

pub const Data = struct {
    epoch: u64,
    erasure: u64,
    revocation: u64,
    key: ?Key,
    frontier: codec.Position,
    /// Set from durable install/recovery state and retained across restart.
    reseeding: bool = false,
    seed_receipt: ?SeedReceipt = null,
};

pub const Observed = struct {
    /// Independently confirmed durable policy, including policy records and
    /// revocations. In particular a policy echoed by the peer is insufficient.
    policy: ?Policy,
    readable: peer.Versions,
    writable: peer.Versions,
    data: ?Data,
};

pub const FrontierTarget = struct {
    binding: Binding,
    policy: Policy,
    observed: Data,
    head: codec.Position,
    prior_local: ?codec.Position,
    prior_head: ?codec.Position,
    required_seed: ?SeedTarget,
};

pub const Host = struct {
    context: *anyopaque,
    /// Confirm the current authority and head, including descent from the
    /// previously established authoritative anchor when supplied.
    current: *const fn (*anyopaque, Binding, ?codec.Position) anyerror!Current,
    observed: *const fn (*anyopaque, Binding) anyerror!Observed,
    /// Confirm the exact installed image and cut under current independent
    /// policy, including complete closure, applied erasures/revocations and
    /// durable publication. A receipt received from the returning node is
    /// merely a locator until this check succeeds.
    confirmSeed: *const fn (*anyopaque, SeedTarget, SeedReceipt) anyerror!bool,
    /// Verify the actual durable, contiguous local prefix and authoritative
    /// ancestry, including both prior anchors when supplied. If a seed is
    /// required, verify that this frontier descends from that installed cut.
    /// This also confirms that observed epoch, key and sanitation counters
    /// describe that precise prefix, including after any restart or restore.
    confirmFrontier: *const fn (*anyopaque, FrontierTarget) anyerror!bool,
};

pub const Reason = enum {
    authority_unavailable,
    invalid_authority,
    authority_changed,
    wrong_identity,
    retired_node,
    revoked_key,
    incompatible_format,
    contradictory_policy,
    untrusted_frontier,
    regressed_frontier,
};

pub const Suffix = struct { from: codec.Position, through: codec.Position };
pub const Decision = union(enum) {
    isolated: Reason,
    needs_policy: Policy,
    needs_verified_reseed: ?SeedTarget,
    needs_suffix: Suffix,
    ready: codec.Position,
};

/// Keep this adapter and its gate at stable addresses for the bound session
/// life. RU-08 policy verification remains independently supplied by the
/// original authority. Rejoin grants no data access on another carrier.
pub const SessionGuard = struct {
    gate: *Gate,
    host: Host,

    pub fn authority(self: *SessionGuard, base: peer.Authority) peer.Authority {
        var result = base;
        result.rejoin = .{ .channel = self.gate.binding.channel, .context = self, .approve = approve };
        return result;
    }

    fn approve(context: *anyopaque, target: peer.RejoinTarget) peer.RejoinError!void {
        const self: *SessionGuard = @ptrCast(@alignCast(context));
        if (!std.meta.eql(self.gate.binding.channel, target.channel) or
            !self.gate.binding.scope.eql(target.scope)) return error.RejoinBindingMismatch;
        const decision = self.gate.evaluate(self.host);
        if (self.gate.authority) |policy| {
            if (!std.meta.eql(policy.membership, target.policy) or
                !std.meta.eql(policy.administrator, target.administrator)) return error.PolicyChanged;
            // These are the current permitted formats for the returning node.
            if (policy.rules.read_format != target.send_format or
                policy.rules.write_format != target.receive_format) return error.RejoinFormatMismatch;
        }
        return switch (decision) {
            .ready => {},
            .isolated => error.PeerIsolated,
            .needs_policy => error.PolicyRequired,
            .needs_verified_reseed => error.VerifiedReseedRequired,
            .needs_suffix => error.SuffixRequired,
        };
    }
};

pub const Gate = struct {
    binding: Binding,
    authority: ?Policy = null,
    local_head: ?codec.Position = null,
    authority_head: ?codec.Position = null,
    reseed_required: bool = false,
    fenced: ?Reason = null,

    pub fn init(binding: Binding) Gate {
        return .{ .binding = binding };
    }

    fn fence(self: *Gate, reason: Reason) Decision {
        self.fenced = reason;
        return .{ .isolated = reason };
    }

    /// The host serializes this recheck with service admission and current
    /// policy publication. Keep the authoritative floors independently across
    /// restarts. A gate is bound to this one channel life.
    pub fn evaluate(self: *Gate, host: Host) Decision {
        if (self.fenced) |reason| return .{ .isolated = reason };
        const prior_head = self.authority_head;
        const current = host.current(host.context, self.binding, prior_head) catch return .{ .isolated = .authority_unavailable };
        if (!std.meta.eql(current.binding, self.binding) or
            !std.meta.eql(self.binding.scope.store_id, self.binding.channel.store) or
            !std.meta.eql(self.binding.channel.scope, @as(?t.Scope, self.binding.scope)) or
            !validChannel(self.binding.channel))
            return self.fence(.wrong_identity);
        const membership = current.membership.stamp(self.binding.channel.store) catch
            return self.fence(.invalid_authority);
        _ = check.checkPeerDevices(current.membership.table.?, self.binding.channel.local.device, self.binding.channel.remote.device) catch |err|
            return self.fence(if (err == error.NodeRetired) .retired_node else .wrong_identity);
        if (!validCurrent(current, membership)) return self.fence(.invalid_authority);
        if (current.rules.key == .revoked) return self.fence(.revoked_key);

        const policy: Policy = .{
            .membership = membership,
            .administrator = current.membership.trust.pin.admin_key,
            .rules = current.rules,
        };
        if (self.authority) |old| {
            if (!std.meta.eql(old, policy)) return self.fence(.authority_changed);
        } else self.authority = policy;
        if (regressed(prior_head, current.head)) return self.fence(.regressed_frontier);
        self.authority_head = current.head;

        const observed = host.observed(host.context, self.binding) catch return .{ .isolated = .authority_unavailable };
        // Policy synchronization cannot erase the knowledge that the returning
        // image was below a floor or had an incomplete installation.
        const below_floor = if (observed.data) |data| belowRules(data, current.rules) else true;
        const interrupted = if (observed.data) |data| data.reseeding or data.seed_receipt != null else false;
        self.reseed_required = self.reseed_required or below_floor or interrupted;
        const installed = observed.policy orelse return .{ .needs_policy = policy };
        if (!std.meta.eql(installed, policy)) {
            if (installed.membership.table.version > policy.membership.table.version or
                installed.rules.revision > policy.rules.revision or
                (installed.membership.table.version == policy.membership.table.version and
                    !std.meta.eql(installed.membership.table.digest, policy.membership.table.digest)) or
                (installed.rules.revision == policy.rules.revision and !std.meta.eql(installed.rules, policy.rules)) or
                (installed.membership.table.version == policy.membership.table.version and
                    installed.rules.revision == policy.rules.revision))
                return self.fence(.contradictory_policy);
            return .{ .needs_policy = policy };
        }
        if (!contains(observed.readable, current.rules.read_format) or !contains(observed.writable, current.rules.write_format))
            return self.fence(.incompatible_format);

        const seed_target: ?SeedTarget = if (current.seed) |seed| .{
            .scope = self.binding.scope,
            .node = self.binding.channel.remote.device,
            .policy = policy,
            .seed = seed,
        } else null;
        const data = observed.data orelse {
            if (self.local_head != null) return self.fence(.regressed_frontier);
            return .{ .needs_verified_reseed = seed_target };
        };
        if (!validPosition(data.frontier) or data.epoch > current.rules.epoch or
            data.erasure > current.rules.erasure or data.revocation > current.rules.revocation)
            return self.fence(.untrusted_frontier);
        if (data.epoch == current.rules.epoch and
            (data.frontier.seq > current.head.seq or
                (data.frontier.seq == current.head.seq and !data.frontier.eql(current.head))))
            return self.fence(.untrusted_frontier);
        if (self.local_head != null and (data.epoch != current.rules.epoch or regressed(self.local_head, data.frontier)))
            return self.fence(.regressed_frontier);

        var required_seed: ?SeedTarget = null;
        if (self.reseed_required) {
            const target = seed_target orelse return .{ .needs_verified_reseed = null };
            const receipt = data.seed_receipt orelse return .{ .needs_verified_reseed = target };
            if (below_floor or data.reseeding or !std.meta.eql(receipt.target, target) or !validAddress(receipt.install_record) or
                target.seed.cut.seq > data.frontier.seq or
                (target.seed.cut.seq == data.frontier.seq and !target.seed.cut.eql(data.frontier)))
                return .{ .needs_verified_reseed = target };
            if (!(host.confirmSeed(host.context, target, receipt) catch false))
                return .{ .needs_verified_reseed = target };
            required_seed = target;
        }

        const progress: FrontierTarget = .{
            .binding = self.binding,
            .policy = policy,
            .observed = data,
            .head = current.head,
            .prior_local = self.local_head,
            .prior_head = prior_head,
            .required_seed = required_seed,
        };
        if (!(host.confirmFrontier(host.context, progress) catch false))
            return self.fence(.untrusted_frontier);
        self.local_head = data.frontier;
        if (data.frontier.seq < current.head.seq)
            return .{ .needs_suffix = .{ .from = data.frontier, .through = current.head } };
        return .{ .ready = data.frontier };
    }

    /// Authorize application use only on a fresh ready decision.
    pub fn requireReady(self: *Gate, host: Host) !codec.Position {
        return switch (self.evaluate(host)) {
            .ready => |position| position,
            .isolated => error.PeerIsolated,
            .needs_policy => error.PolicyRequired,
            .needs_verified_reseed => error.VerifiedReseedRequired,
            .needs_suffix => error.SuffixRequired,
        };
    }
};

fn belowRules(data: Data, rules: Rules) bool {
    const key: ?Key = switch (rules.key) {
        .unsealed => null,
        .allowed => |allowed| allowed,
        .revoked => unreachable,
    };
    return data.epoch < rules.epoch or data.frontier.seq < rules.retention or
        data.erasure < rules.erasure or data.revocation < rules.revocation or !std.meta.eql(data.key, key);
}

fn validAddress(value: t.Hash) bool {
    _ = records.valid(value) catch return false;
    return true;
}

fn validPosition(position: codec.Position) bool {
    _ = position.encode() catch return false;
    return true;
}

pub fn validChannel(channel: peer.AuthenticatedChannel) bool {
    return channel.incarnation != 0 and
        !std.mem.allEqual(u8, &channel.binding, 0) and
        !std.mem.allEqual(u8, &channel.local.life, 0) and
        !std.mem.allEqual(u8, &channel.remote.life, 0) and
        !std.meta.eql(channel.local.life, channel.remote.life);
}

pub fn validCurrent(current: Current, membership: peer.PolicyStamp) bool {
    const rules = current.rules;
    if (rules.revision == 0 or rules.epoch == 0 or std.mem.allEqual(u8, &rules.digest, 0) or
        rules.read_format < membership.formats.reader or rules.write_format < membership.formats.writer or
        !validPosition(current.head) or rules.retention > current.head.seq) return false;
    if (rules.key == .allowed) {
        const key = rules.key.allowed;
        if (key.version == 0 or std.mem.allEqual(u8, &key.id, 0)) return false;
    }
    if (current.seed) |seed| {
        if (!validPosition(seed.cut) or !validAddress(seed.image) or seed.cut.seq < rules.retention or
            seed.cut.seq > current.head.seq or (seed.cut.seq == current.head.seq and !seed.cut.eql(current.head)))
            return false;
    }
    return true;
}

pub fn contains(versions: peer.Versions, value: u16) bool {
    return versions.min != 0 and versions.min <= value and value <= versions.max;
}

pub fn regressed(previous: ?codec.Position, current: codec.Position) bool {
    const old = previous orelse return false;
    return current.seq < old.seq or (current.seq == old.seq and !current.eql(old));
}

const e = std.testing;
const fixture = @import("../storage/replica_codec_test.zig");
const image = .{ 0x1e, 0x20 } ++ [_]u8{11} ** 32;
const installed_image = .{ 0x1e, 0x20 } ++ [_]u8{12} ** 32;
const fixture_key: Key = .{ .id = @splat(13), .version = 4 };

fn at(seq: u64) codec.Position {
    return .{ .seq = seq, .hash = .{ 0x12, 0x20 } ++ @as([32]u8, @splat(@intCast(seq))) };
}

const TestHost = struct {
    live: Current,
    state: Observed,
    current_available: bool = true,
    seed_ok: bool = false,
    frontier_ok: bool = true,
    seed_checks: usize = 0,
    frontier_checks: usize = 0,
    prior_authority: ?codec.Position = null,
    revoke_on_sync: bool = false,
    peer_policy: ?peer.DurablePolicy = null,

    fn init() !TestHost {
        const admin = try fixture.Id.init("administrator");
        const pin: check.Pin = .{ .admin_key = admin.key, .floor = 7 };
        const table = (try check.checkTable(fixture.store_id, &fixture.example_table, pin, null)).accepted;
        const atlas = table.find(fixture.name("atlas")).?;
        const harbor = table.find(fixture.name("harbor")).?;
        const scope: t.Scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
        const initial: Current = .{
            .binding = .{
                .scope = scope,
                .channel = .{
                    .incarnation = 1,
                    .binding = @splat(3),
                    .store = fixture.store_id,
                    .local = .{ .device = .{ .node = atlas.node, .key = atlas.key, .machine = atlas.machine }, .life = @splat(4) },
                    .remote = .{ .device = .{ .node = harbor.node, .key = harbor.key, .machine = harbor.machine }, .life = @splat(5) },
                    .outer_payload = 4096,
                    .scope = scope,
                },
            },
            .membership = .{
                .pin = pin,
                .table = table,
                .trust = .{ .store_id = fixture.store_id, .pin = pin, .current = check.TableStamp.fromTable(table) },
                .formats = .{ .reader = 2, .writer = 2 },
            },
            .rules = .{
                .revision = 6,
                .digest = @splat(7),
                .epoch = 8,
                .retention = 7,
                .erasure = 12,
                .revocation = 14,
                .read_format = 2,
                .write_format = 2,
                .key = .{ .allowed = fixture_key },
            },
            .head = at(15),
            .seed = .{ .cut = at(10), .image = image },
        };
        return .{
            .live = initial,
            .state = .{
                .policy = .{
                    .membership = try initial.membership.stamp(fixture.store_id),
                    .administrator = pin.admin_key,
                    .rules = initial.rules,
                },
                .readable = .{ .min = 1, .max = 2 },
                .writable = .{ .min = 2, .max = 2 },
                .data = .{
                    .epoch = initial.rules.epoch,
                    .erasure = initial.rules.erasure,
                    .revocation = initial.rules.revocation,
                    .key = fixture_key,
                    .frontier = initial.head,
                },
            },
        };
    }

    fn host(self: *TestHost) Host {
        return .{ .context = self, .current = current, .observed = observed, .confirmSeed = seed, .confirmFrontier = frontier };
    }

    fn peerAuthority(self: *TestHost) peer.Authority {
        return .{ .context = self, .currentPolicy = currentPolicy, .confirmPeerDurablePolicy = confirmPolicy };
    }

    fn currentPolicy(context: *anyopaque, store: codec.StoreId) !peer.DurablePolicy {
        const self: *TestHost = @ptrCast(@alignCast(context));
        if (!std.meta.eql(store, self.live.binding.channel.store)) return error.WrongStore;
        return self.peer_policy orelse self.live.membership;
    }

    fn confirmPolicy(context: *anyopaque, target: peer.SyncTarget) !bool {
        const self: *TestHost = @ptrCast(@alignCast(context));
        if (!std.meta.eql(self.live.binding.channel, target.channel)) return false;
        const policy = try currentPolicy(context, target.channel.store);
        if (!std.meta.eql(try policy.stamp(target.channel.store), target.policy)) return false;
        if (self.revoke_on_sync) self.live.rules.key = .revoked;
        return true;
    }

    fn hello(self: *TestHost, local: bool, updating: bool, high: u16) !peer.Hello {
        const channel = self.live.binding.channel;
        const here = if (local) channel.local else channel.remote;
        const there = if (local) channel.remote else channel.local;
        const policy = try currentPolicy(self, channel.store);
        const versions: peer.Versions = .{ .min = 2, .max = high };
        const policy_feature = &[_]peer.Feature{.{ .name = peer.policy_only, .protocols = .{ .min = 1, .max = 1 } }};
        return .{
            .local = here.device.node,
            .expected_remote = there.device.node,
            .store = channel.store,
            .life = here.life,
            .expected_remote_life = there.life,
            .policy = try policy.stamp(channel.store),
            .protocols = .{ .min = 1, .max = 1 },
            .readable = versions,
            .writable = versions,
            .required = if (updating) &.{peer.policy_only} else &.{},
            .features = if (updating) policy_feature else &.{},
            .objects = peer.blob,
            .limits = .{ .outer_payload = channel.outer_payload },
        };
    }

    fn current(context: *anyopaque, binding: Binding, prior: ?codec.Position) !Current {
        const self: *TestHost = @ptrCast(@alignCast(context));
        if (!self.current_available or !std.meta.eql(binding, self.live.binding)) return error.AuthorityUnavailable;
        self.prior_authority = prior;
        return self.live;
    }

    fn observed(context: *anyopaque, _: Binding) !Observed {
        const self: *TestHost = @ptrCast(@alignCast(context));
        return self.state;
    }

    fn seed(context: *anyopaque, target: SeedTarget, proof: SeedReceipt) !bool {
        const self: *TestHost = @ptrCast(@alignCast(context));
        self.seed_checks += 1;
        try e.expectEqual(self.live.binding.scope, target.scope);
        try e.expectEqual(self.state.policy.?, target.policy);
        try e.expectEqual(self.live.seed.?, target.seed);
        try e.expectEqual(self.live.binding.channel.remote.device, target.node);
        try e.expectEqual(installed_image, proof.install_record);
        return self.seed_ok;
    }

    fn frontier(context: *anyopaque, target: FrontierTarget) !bool {
        const self: *TestHost = @ptrCast(@alignCast(context));
        self.frontier_checks += 1;
        try e.expectEqual(self.live.binding, target.binding);
        try e.expectEqual(self.state.policy.?, target.policy);
        try e.expectEqual(self.state.data.?, target.observed);
        try e.expectEqual(self.live.head, target.head);
        if (target.required_seed) |required| try e.expectEqual(self.live.seed.?, required.seed);
        return self.frontier_ok;
    }
};

test "peer session rejoin requires current durable policy before any application use" {
    var control = try TestHost.init();
    var gate = Gate.init(control.live.binding);
    const policy = control.state.policy.?;
    control.state.policy = null;
    try e.expectEqual(policy, gate.evaluate(control.host()).needs_policy);
    try e.expectError(error.PolicyRequired, gate.requireReady(control.host()));
    try e.expectEqual(0, control.frontier_checks);

    control.state.policy = policy;
    control.state.policy.?.rules.revision -= 1;
    try e.expect(gate.evaluate(control.host()) == .needs_policy);
    control.state.policy = policy;
    try e.expectEqual(at(15), try gate.requireReady(control.host()));
    try e.expectEqual(at(15), control.prior_authority.?);
    try e.expectEqual(1, control.frontier_checks);

    control.live.rules.revision += 1;
    control.live.rules.digest = @splat(17);
    control.state.policy.?.rules = control.live.rules;
    try e.expectEqual(Reason.authority_changed, gate.evaluate(control.host()).isolated);
    control.live.rules = policy.rules;
    try e.expectError(error.PeerIsolated, gate.requireReady(control.host()));
}

test "peer session rejoin below floor requires an exact independently verified seed and suffix" {
    var control = try TestHost.init();
    var gate = Gate.init(control.live.binding);
    control.state.data.?.frontier = at(6);
    control.state.data.?.erasure -= 1;
    control.state.data.?.revocation -= 1;
    control.state.data.?.epoch -= 1;
    control.state.data.?.key.?.version -= 1;
    const target = gate.evaluate(control.host()).needs_verified_reseed.?;
    try e.expectEqual(at(10), target.seed.cut);
    control.state.data.?.frontier = at(10);
    control.state.data.?.epoch = control.live.rules.epoch;
    control.state.data.?.erasure = control.live.rules.erasure;
    control.state.data.?.revocation = control.live.rules.revocation;
    control.state.data.?.key = fixture_key;
    // Raising counters without a durable seed receipt cannot finish rejoin.
    try e.expectError(error.VerifiedReseedRequired, gate.requireReady(control.host()));

    control.state.data.?.seed_receipt = .{ .target = target, .install_record = installed_image };
    control.state.data.?.seed_receipt.?.target.scope.tenant_id[0] ^= 1;
    try e.expect(gate.evaluate(control.host()) == .needs_verified_reseed);
    control.state.data.?.seed_receipt.?.target = target;
    control.state.data.?.seed_receipt.?.target.seed.cut = at(9);
    try e.expect(gate.evaluate(control.host()) == .needs_verified_reseed);
    control.state.data.?.seed_receipt.?.target = target;
    control.state.data.?.seed_receipt.?.target.policy.rules.digest[0] ^= 1;
    try e.expect(gate.evaluate(control.host()) == .needs_verified_reseed);
    try e.expectEqual(0, control.seed_checks);
    control.state.data.?.seed_receipt.?.target = target;
    control.state.data.?.reseeding = true;
    try e.expect(gate.evaluate(control.host()) == .needs_verified_reseed);
    control.state.data.?.reseeding = false;
    try e.expect(gate.evaluate(control.host()) == .needs_verified_reseed);
    try e.expectEqual(1, control.seed_checks);
    try e.expectEqual(0, control.frontier_checks);

    control.seed_ok = true;
    const suffix = gate.evaluate(control.host()).needs_suffix;
    try e.expectEqual(at(10), suffix.from);
    try e.expectEqual(at(15), suffix.through);
    try e.expectError(error.SuffixRequired, gate.requireReady(control.host()));
    control.state.data.?.frontier = at(15);
    try e.expectEqual(at(15), try gate.requireReady(control.host()));
    control.seed_ok = false;
    try e.expectError(error.VerifiedReseedRequired, gate.requireReady(control.host()));
}

test "peer session rejoin retains each reseed requirement across policy synchronization" {
    const Floor = enum { epoch, retention, erasure, revocation, key };
    for (std.enums.values(Floor)) |floor| {
        var control = try TestHost.init();
        var gate = Gate.init(control.live.binding);
        const installed = control.state.policy;
        const original = control.state.data.?;
        control.state.policy = null;
        switch (floor) {
            .epoch => control.state.data.?.epoch -= 1,
            .retention => control.state.data.?.frontier = at(control.live.rules.retention - 1),
            .erasure => control.state.data.?.erasure -= 1,
            .revocation => control.state.data.?.revocation -= 1,
            .key => control.state.data.?.key.?.version -= 1,
        }
        try e.expect(gate.evaluate(control.host()) == .needs_policy);
        control.state.policy = installed;
        control.state.data = original;
        try e.expectError(error.VerifiedReseedRequired, gate.requireReady(control.host()));
        try e.expectEqual(0, control.frontier_checks);
    }
}

test "peer session rejoin fences retired or wrong devices, revoked keys and incompatible formats" {
    var control = try TestHost.init();
    const retired = control.live.membership.table.?.find(fixture.name("old-mac")).?;
    control.live.binding.channel.remote.device = .{ .node = retired.node, .key = retired.key, .machine = retired.machine };
    var gate = Gate.init(control.live.binding);
    try e.expectEqual(Reason.retired_node, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    control.live.binding.channel.remote.device.machine[0] ^= 1;
    gate = Gate.init(control.live.binding);
    try e.expectEqual(Reason.wrong_identity, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    control.live.rules.key = .revoked;
    gate = Gate.init(control.live.binding);
    try e.expectEqual(Reason.revoked_key, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    control.state.writable.max = 1;
    gate = Gate.init(control.live.binding);
    try e.expectEqual(Reason.incompatible_format, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    control.live.membership.trust.current.version += 1;
    gate = Gate.init(control.live.binding);
    try e.expectEqual(Reason.invalid_authority, gate.evaluate(control.host()).isolated);
}

test "peer session rejoin rejects untrusted or regressed frontiers on every use" {
    var control = try TestHost.init();
    var gate = Gate.init(control.live.binding);
    control.frontier_ok = false;
    try e.expectEqual(Reason.untrusted_frontier, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    gate = Gate.init(control.live.binding);
    try e.expectEqual(at(15), try gate.requireReady(control.host()));
    control.state.data.?.frontier = at(14);
    try e.expectEqual(Reason.regressed_frontier, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    gate = Gate.init(control.live.binding);
    control.state.policy = null;
    try e.expect(gate.evaluate(control.host()) == .needs_policy);
    control.live.head = at(14);
    try e.expectEqual(Reason.regressed_frontier, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    gate = Gate.init(control.live.binding);
    control.state.data.?.frontier.hash[2] ^= 1;
    try e.expectEqual(Reason.untrusted_frontier, gate.evaluate(control.host()).isolated);

    control = try TestHost.init();
    gate = Gate.init(control.live.binding);
    try e.expectEqual(at(15), try gate.requireReady(control.host()));
    control.current_available = false;
    try e.expectError(error.PeerIsolated, gate.requireReady(control.host()));
    control.current_available = true;
    control.live.head = at(16);
    try e.expectError(error.SuffixRequired, gate.requireReady(control.host()));
    control.state.data.?.frontier = at(16);
    try e.expectEqual(at(16), try gate.requireReady(control.host()));
}

test "peer session rejoin blocks invalid seed and missing suffix, then revokes live requests" {
    var control = try TestHost.init();
    control.state.data.?.frontier = at(6);
    var gate = Gate.init(control.live.binding);
    var adapter: SessionGuard = .{ .gate = &gate, .host = control.host() };
    var session: peer.Session = .{};
    const handle = try session.bind(control.live.binding.channel, adapter.authority(control.peerAuthority()));
    try session.authorizeKind(handle, @intFromEnum(peer.Kind.hello));
    _ = try session.negotiate(handle, try control.hello(true, false, 2), try control.hello(false, false, 2));
    try e.expectError(error.VerifiedReseedRequired, session.synchronize(handle));
    try e.expectError(error.PolicyRequired, session.startRequest(handle, @intFromEnum(peer.Kind.fetch), 1));
    try session.authorizeKind(handle, @intFromEnum(peer.Kind.policy));
    const target = gate.evaluate(control.host()).needs_verified_reseed.?;
    control.state.data.?.frontier = target.seed.cut;
    control.state.data.?.seed_receipt = .{ .target = target, .install_record = installed_image };
    control.state.data.?.seed_receipt.?.target.seed.image[2] ^= 1;
    control.seed_ok = true;
    try e.expectError(error.VerifiedReseedRequired, session.synchronize(handle));
    try e.expectEqual(0, control.seed_checks);
    control.state.data.?.seed_receipt.?.target = target;
    try e.expectError(error.SuffixRequired, session.synchronize(handle));
    control.state.data.?.frontier = at(15);
    try session.synchronize(handle);

    control.live.head = at(16);
    try e.expectError(error.SuffixRequired, session.ready(handle));
    control.state.data.?.frontier = at(16);
    try session.ready(handle);
    try session.authorizeScope(handle, control.live.binding.scope);
    const first = try session.startRequest(handle, @intFromEnum(peer.Kind.fetch), 1);
    const second = try session.startRequest(handle, @intFromEnum(peer.Kind.want), 2);
    try session.checkRequest(first);
    control.live.rules.key = .revoked;
    try e.expectError(error.PeerIsolated, session.checkRequest(first));
    try e.expectEqual(peer.Phase.draining, session.phase);
    try e.expectError(error.RequestInactive, session.checkRequest(first));
    try e.expectError(error.RequestInactive, session.finish(second));
    try e.expectError(error.SessionDraining, session.authorizeKind(handle, @intFromEnum(peer.Kind.records)));
}

test "peer session rejoin guard is bound to the exact scoped carrier and negotiated formats" {
    var control = try TestHost.init();
    var gate = Gate.init(control.live.binding);
    var adapter: SessionGuard = .{ .gate = &gate, .host = control.host() };
    var session: peer.Session = .{};
    const original = control.live.binding.channel;
    const authority = adapter.authority(control.peerAuthority());
    var other = original;
    other.incarnation += 1;
    other.binding[0] ^= 1;
    other.remote.life[0] ^= 1;
    try e.expectError(error.RejoinBindingMismatch, session.bind(other, authority));
    other = original;
    other.scope.?.tenant_id[0] ^= 1;
    try e.expectError(error.RejoinBindingMismatch, session.bind(other, authority));
    other = original;
    other.scope = null;
    try e.expectError(error.RejoinBindingMismatch, session.bind(other, authority));
    try e.expectError(error.RejoinGuardRequired, session.bind(original, control.peerAuthority()));

    const handle = try session.bind(original, authority);
    _ = try session.negotiate(handle, try control.hello(true, false, 3), try control.hello(false, false, 3));
    try e.expectError(error.RejoinFormatMismatch, session.synchronize(handle));
    try e.expectEqual(peer.Phase.draining, session.phase);

    session = .{};
    gate = Gate.init(control.live.binding);
    const exact = try session.bind(original, authority);
    _ = try session.negotiate(exact, try control.hello(true, false, 2), try control.hello(false, false, 2));
    try session.synchronize(exact);
    try session.ready(exact);
    const request = try session.startRequest(exact, @intFromEnum(peer.Kind.fetch), 1);
    var foreign = control.live.binding.scope;
    foreign.domain_id[0] ^= 1;
    try e.expectError(error.WrongScope, session.authorizeScope(exact, foreign));
    try e.expectError(error.RequestInactive, session.checkRequest(request));
}

test "peer session rejoin uses the same policy stamp and rechecks during synchronization" {
    var control = try TestHost.init();
    var gate = Gate.init(control.live.binding);
    var adapter: SessionGuard = .{ .gate = &gate, .host = control.host() };
    var session: peer.Session = .{};
    control.peer_policy = control.live.membership;
    control.peer_policy.?.formats.writer += 1;
    const handle = try session.bind(control.live.binding.channel, adapter.authority(control.peerAuthority()));
    _ = try session.negotiate(handle, try control.hello(true, false, 3), try control.hello(false, false, 3));
    try e.expectError(error.PolicyChanged, session.synchronize(handle));
    try e.expectEqual(peer.Phase.draining, session.phase);

    control = try TestHost.init();
    gate = Gate.init(control.live.binding);
    session = .{};
    control.revoke_on_sync = true;
    const next = try session.bind(control.live.binding.channel, adapter.authority(control.peerAuthority()));
    _ = try session.negotiate(next, try control.hello(true, false, 2), try control.hello(false, false, 2));
    try e.expectError(error.PeerIsolated, session.synchronize(next));
    try e.expectEqual(peer.Phase.draining, session.phase);
}

test "peer session rejoin keeps a policy-only route with no data readiness" {
    var control = try TestHost.init();
    control.state.policy = null;
    control.state.data = null;
    var gate = Gate.init(control.live.binding);
    var adapter: SessionGuard = .{ .gate = &gate, .host = control.host() };
    var session: peer.Session = .{};
    const handle = try session.bind(control.live.binding.channel, adapter.authority(control.peerAuthority()));
    _ = try session.negotiate(handle, try control.hello(true, true, 2), try control.hello(false, true, 2));
    try session.authorizeKind(handle, @intFromEnum(peer.Kind.policy));
    _ = try session.updateTarget(handle);
    try e.expectError(error.PolicyRequired, session.startRequest(handle, @intFromEnum(peer.Kind.fetch), 1));
    try e.expectError(error.WrongPhase, session.synchronize(handle));
    try e.expectError(error.WrongPhase, session.ready(handle));
    try e.expectEqual(peer.Phase.updating_policy, session.phase);
    try e.expectEqual(0, control.frontier_checks);
    try e.expect(gate.authority == null);
}
