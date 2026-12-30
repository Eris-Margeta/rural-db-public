//! RU-08 session state behind an already authenticated, approved pipe.
//! No carrier, key exchange or peer policy verifier is implemented here.
//! The host serializes session methods with policy installation and work
//! admission. It authenticates endpoints and fresh life bindings independently
//! of Hello, and supplies independently verified durable policy observations.
const std = @import("std");
const codec = @import("../storage/replica_codec.zig");
const check = @import("../storage/replica_check.zig");
const tx = @import("../storage/transaction_types.zig");
const frames = @import("peer_frames.zig");

pub const StoreId = codec.StoreId;
pub const Name = codec.Name;
pub const Key = codec.Key;
pub const Life = frames.Life;
pub const Digest = [32]u8;
pub const Phase = enum { closed, authenticated, updating_policy, negotiated, policy_synchronized, ready, draining };
pub const policy_only = "policy-only";
pub const object_confirmation = "rlo1-confirm-v1";
pub const Kind = frames.Kind;
pub const Limits = frames.Limits;
pub const Scope = tx.Scope;
const max_features = 64;
const max_feature_name = 255;

pub const Endpoint = struct {
    device: check.DeviceClaim,
    life: Life,
};

/// Verified outer channel binding supplied only by the approved pipe adapter.
/// Its increasing incarnation and fresh life IDs come from that adapter's
/// authenticated handshake, never from untrusted Hello bytes. One Session
/// may observe successive incarnations of the same host's carrier registry.
pub const AuthenticatedChannel = struct {
    incarnation: u64,
    binding: Digest,
    store: StoreId,
    local: Endpoint,
    remote: Endpoint,
    outer_payload: u32,
    /// The carrier authenticates this optional scope with the endpoint lives.
    /// A scoped carrier must constrain its application routing to this domain.
    scope: ?Scope = null,
};

pub const TableAnchor = check.TableStamp;

pub const Floors = struct { reader: u16, writer: u16 };
pub const PolicyStamp = struct {
    table: TableAnchor,
    enrollment_floor: u64,
    formats: Floors,
    required_features: Digest,
};

/// Verified from durable local storage and an independent current authority.
/// A pending handover, uncertain write, restored stale copy or unpinned store
/// cannot be returned as authoritative here.
pub const DurablePolicy = struct {
    pin: ?check.Pin,
    table: ?check.InForce,
    handovers: []const check.InForce = &.{},
    trust: check.AdmissionTrust,
    formats: Floors,
    required: []const []const u8 = &.{},

    pub fn stamp(policy: DurablePolicy, store: StoreId) !PolicyStamp {
        if (!std.meta.eql(policy.trust.store_id, store)) return error.WrongStore;
        if (policy.trust.pin.floor == 0 or policy.trust.pin.floor > codec.max_sequence or
            policy.formats.reader == 0 or policy.formats.writer == 0) return error.InvalidFloor;
        const table = try check.checkAdmission(policy.trust, policy.pin, policy.table, policy.handovers);
        try validateNames(policy.required);
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        for (policy.required) |name| {
            hash.update(&.{@intCast(name.len)});
            hash.update(name);
        }
        return .{ .table = table, .enrollment_floor = policy.trust.pin.floor, .formats = policy.formats, .required_features = hash.finalResult() };
    }
};

pub const SyncTarget = struct { channel: AuthenticatedChannel, policy: PolicyStamp };

pub const RejoinTarget = struct {
    channel: AuthenticatedChannel,
    scope: Scope,
    policy: PolicyStamp,
    administrator: Key,
    send_format: u16,
    receive_format: u16,
};

pub const RejoinError = error{
    RejoinBindingMismatch,
    RejoinFormatMismatch,
    PolicyChanged,
    PeerIsolated,
    PolicyRequired,
    VerifiedReseedRequired,
    SuffixRequired,
};

/// Supplied only by the trusted host for this precise authenticated carrier.
/// The callback must recheck independent current policy and durable rejoin
/// evidence on every invocation. It runs under the same serialization as
/// policy publication and application admission and may not reenter Session.
pub const RejoinGuard = struct {
    channel: AuthenticatedChannel,
    context: *anyopaque,
    approve: *const fn (*anyopaque, RejoinTarget) RejoinError!void,
};

pub const Authority = struct {
    context: *anyopaque,
    currentPolicy: *const fn (*anyopaque, StoreId) anyerror!DurablePolicy,
    /// A positive callback result requires independent, trusted confirmation
    /// of the peer's durable policy for the whole target (channel, endpoint
    /// identities, both lives and policy stamp). A raw Hello, unsigned claim,
    /// or Policy body received on the carrier is not a confirmation.
    confirmPeerDurablePolicy: *const fn (*anyopaque, SyncTarget) anyerror!bool,
    rejoin: ?RejoinGuard = null,
    /// An installed pipe must still own the latest handshake ticket. Keep
    /// this separate from membership and independent durable confirmation.
    live: ?struct {
        context: *anyopaque,
        check: *const fn (*anyopaque, AuthenticatedChannel) anyerror!void,
    } = null,
};

pub const Versions = struct {
    min: u16,
    max: u16,

    fn valid(self: Versions) bool {
        return self.min != 0 and self.min <= self.max;
    }

    fn overlap(self: Versions, other: Versions) ?Versions {
        const result: Versions = .{ .min = @max(self.min, other.min), .max = @min(self.max, other.max) };
        return if (result.valid()) result else null;
    }
};

pub const Feature = struct { name: []const u8, protocols: Versions };

fn intersectLimits(x: Limits, y: Limits, carrier: u32) Limits {
    const caps: Limits = .{ .outer_payload = frames.max_outer_payload };
    return .{
        .outer_payload = @min(x.outer_payload, y.outer_payload, carrier, caps.outer_payload),
        .control_body = @min(x.control_body, y.control_body, caps.control_body),
        .part_body = @min(x.part_body, y.part_body, caps.part_body),
        .records_body = @min(x.records_body, y.records_body, caps.records_body),
        .requests = @min(x.requests, y.requests, caps.requests),
        .in_flight_decoded = @min(x.in_flight_decoded, y.in_flight_decoded, caps.in_flight_decoded),
    };
}

pub const Credits = struct {
    wire: u64 = 0,
    decoded: u64 = 0,
    visits: u64 = 0,
};

pub const blob: u64 = 1;
pub const rlo1: u64 = 2;

/// Decoded Hello. Both endpoint names and lives are carried explicitly in
/// this typed view of the authenticated handshake. Slice fields need only
/// live until negotiate returns. Features and requirements sort bytewise.
pub const Hello = struct {
    local: Name,
    expected_remote: Name,
    store: StoreId,
    life: Life,
    expected_remote_life: Life,
    policy: PolicyStamp,
    protocols: Versions,
    readable: Versions,
    writable: Versions,
    features: []const Feature = &.{},
    required: []const []const u8 = &.{},
    objects: u64,
    limits: Limits,
    credit: Credits = .{},
};

pub const Agreement = struct {
    confirm_objects: bool = false,
    protocol: u16,
    send_format: u16,
    receive_format: u16,
    objects: u64,
    limits: Limits,
    credit: Credits,

    pub fn frameLimits(self: Agreement) frames.Limits {
        return self.limits;
    }
};

pub const Handle = struct { owner: *const Session, incarnation: u64, binding: Digest };
pub const Request = struct { session: Handle, id: u64 };

pub const Session = struct {
    phase: Phase = .closed,
    channel: ?AuthenticatedChannel = null,
    authority: ?Authority = null,
    policy: ?PolicyStamp = null,
    agreement: ?Agreement = null,
    pin_key: ?Key = null,
    live: [frames.max_requests]u64 = @splat(0),
    last_request: [2]u64 = @splat(0),

    /// Attach a newly authenticated carrier. Keep Session at a stable
    /// address while its handles exist. Invalid replacement attempts never
    /// authorize themselves or replace the current binding.
    pub fn bind(s: *Session, carrier: AuthenticatedChannel, authority: Authority) !Handle {
        if (carrier.incarnation == 0 or allZero(&carrier.binding) or allZero(&carrier.store) or
            allZero(&carrier.local.life) or allZero(&carrier.remote.life) or
            std.meta.eql(carrier.local.life, carrier.remote.life)) return error.InvalidBinding;
        _ = try Name.decode(&carrier.local.device.node.raw);
        _ = try Name.decode(&carrier.remote.device.node.raw);
        if (carrier.local.device.node.eql(carrier.remote.device.node) or allZero(&carrier.local.device.key) or
            allZero(&carrier.remote.device.key) or std.meta.eql(carrier.local.device.key, carrier.remote.device.key)) return error.WrongIdentity;
        if (carrier.outer_payload <= frames.header_size or carrier.outer_payload > frames.max_outer_payload) return error.InvalidLimits;
        if (carrier.scope) |scope| {
            if (!std.meta.eql(scope.store_id, carrier.store)) return error.RejoinBindingMismatch;
            const guard = authority.rejoin orelse return error.RejoinGuardRequired;
            if (!std.meta.eql(guard.channel, carrier)) return error.RejoinBindingMismatch;
        } else if (authority.rejoin != null) return error.RejoinBindingMismatch;
        if (s.channel) |old| {
            if (!std.meta.eql(old.store, carrier.store)) return error.WrongStore;
            if (!std.meta.eql(old.scope, carrier.scope)) return error.RejoinBindingMismatch;
            if (!old.local.device.node.eql(carrier.local.device.node) or !old.remote.device.node.eql(carrier.remote.device.node)) return error.WrongIdentity;
            if (carrier.incarnation <= old.incarnation or std.meta.eql(carrier.binding, old.binding) or
                std.meta.eql(carrier.local.life, old.local.life) or std.meta.eql(carrier.remote.life, old.remote.life) or
                std.meta.eql(carrier.local.life, old.remote.life) or std.meta.eql(carrier.remote.life, old.local.life)) return error.ReplayedLife;
        }
        if (authority.live) |live| try live.check(live.context, carrier);
        const handle: Handle = .{ .owner = s, .incarnation = carrier.incarnation, .binding = carrier.binding };
        s.* = .{ .phase = .authenticated, .channel = carrier, .authority = authority };
        return handle;
    }

    pub fn negotiate(s: *Session, handle: Handle, local: Hello, remote: Hello) !Agreement {
        try s.require(handle);
        if (s.phase != .authenticated) return error.WrongPhase;
        errdefer s.beginDrain();
        const carrier = s.channel.?;
        try verifyEndpoint(local, carrier.store, carrier.local, carrier.remote);
        try verifyEndpoint(remote, carrier.store, carrier.remote, carrier.local);
        const policy = try s.current();
        const stamp = policy.stamp;
        try matchPolicy(local.policy, stamp);
        try matchPolicy(remote.policy, stamp);
        try checkHello(local);
        try checkHello(remote);
        // A policy-only life never becomes a data life. Both sides must
        // explicitly request this isolation and agree on the trusted target.
        const updating = wantsPolicyOnly(local.required);
        if (updating != wantsPolicyOnly(remote.required)) return error.PolicyModeMismatch;
        var common = local.protocols.overlap(remote.protocols) orelse return error.NoProtocol;
        for ([_][]const []const u8{ local.required, remote.required, policy.required }) |requirements| {
            for (requirements) |required| {
                const l = supported(local.features, required) orelse return error.FeatureUnsupported;
                const r = supported(remote.features, required) orelse return error.FeatureUnsupported;
                common = common.overlap(l) orelse return error.FeatureUnsupported;
                common = common.overlap(r) orelse return error.FeatureUnsupported;
            }
        }
        const floor = @max(stamp.formats.reader, stamp.formats.writer);
        const send_format = try chooseFormat(local.writable, remote.readable, floor);
        const receive_format = try chooseFormat(remote.writable, local.readable, floor);
        const objects = local.objects & remote.objects & (blob | rlo1);
        if (objects == 0) return error.NoObjectTypes;
        const agreement: Agreement = .{
            .confirm_objects = supportsConfirmation(local, common.max) and supportsConfirmation(remote, common.max),
            .protocol = common.max,
            .send_format = send_format,
            .receive_format = receive_format,
            .objects = objects,
            .limits = intersectLimits(local.limits, remote.limits, carrier.outer_payload),
            .credit = .{
                .wire = @min(local.credit.wire, remote.credit.wire),
                .decoded = @min(local.credit.decoded, remote.credit.decoded),
                .visits = @min(local.credit.visits, remote.credit.visits),
            },
        };
        try agreement.frameLimits().validate();
        s.policy = stamp;
        s.pin_key = policy.pin_key;
        s.agreement = agreement;
        s.phase = if (updating) .updating_policy else .negotiated;
        return agreement;
    }

    /// Only a separate, independently verified current enrollment can
    /// authorize catch-up of an older store. Never infer it from a Hello.
    pub fn updateTarget(s: *Session, handle: Handle) !check.AdmissionTrust {
        try s.require(handle);
        if (s.phase != .updating_policy) return error.WrongPhase;
        try s.checkCurrent();
        return .{
            .store_id = s.channel.?.store,
            .pin = .{ .admin_key = s.pin_key.?, .floor = s.policy.?.enrollment_floor },
            .current = s.policy.?.table,
        };
    }

    pub fn synchronize(s: *Session, handle: Handle) !void {
        try s.require(handle);
        if (s.phase != .negotiated) return error.WrongPhase;
        try s.checkCurrent();
        try s.checkRejoinPending();
        const host = s.authority.?;
        if (!try host.confirmPeerDurablePolicy(host.context, .{ .channel = s.channel.?, .policy = s.policy.? })) return error.PolicyPending;
        try s.checkCurrent();
        try s.checkRejoinPending();
        s.phase = .policy_synchronized;
    }

    pub fn ready(s: *Session, handle: Handle) !void {
        try s.require(handle);
        if (s.phase != .policy_synchronized) return error.WrongPhase;
        try s.checkCurrent();
        try s.checkRejoinPending();
        s.phase = .ready;
    }

    /// Validate the transport before replaying a previously admitted fragment
    /// or its ACK. The original kind may have advanced the session already.
    pub fn checkCarrier(s: *Session, handle: Handle) !void {
        try s.require(handle);
        switch (s.phase) {
            .closed => return error.SessionClosed,
            .draining => return error.SessionDraining,
            .authenticated => {},
            else => try s.checkCurrent(),
        }
    }

    /// The application adapter uses this when a decoded body names a scope.
    /// The carrier itself must also keep scoped routing inside that domain.
    pub fn authorizeScope(s: *Session, handle: Handle, scope: Scope) !void {
        try s.require(handle);
        if (s.phase != .ready) return error.PolicyRequired;
        const channel = s.channel.?;
        if (!std.meta.eql(channel.store, scope.store_id) or
            (channel.scope != null and !channel.scope.?.eql(scope)))
        {
            s.beginDrain();
            return error.WrongScope;
        }
        try s.checkCurrent();
    }

    /// Check before admitting body bytes to higher-level work. Control
    /// remains possible with zero initial bulk credit. A policy transition
    /// invalidates data work and requires fresh Hello on a new binding.
    pub fn authorizeKind(s: *Session, handle: Handle, kind_code: u16) !void {
        try s.require(handle);
        if (s.phase == .closed) return error.SessionClosed;
        const kind = std.enums.fromInt(Kind, kind_code) orelse {
            s.beginDrain();
            return error.UnknownKind;
        };
        if (kind == .failure or kind == .close) return;
        switch (s.phase) {
            .closed => unreachable,
            .authenticated => if (kind != .hello) return error.PolicyRequired,
            .updating_policy => {
                if (kind != .policy) return error.PolicyRequired;
                try s.checkCurrent();
            },
            .negotiated, .policy_synchronized => if (kind != .policy) return error.PolicyRequired,
            .ready => {
                if (kind == .hello) {
                    s.beginDrain();
                    return error.UnexpectedHello;
                }
                try s.checkCurrent();
            },
            .draining => if (kind != .cancel) return error.SessionDraining,
        }
    }

    /// Invalidation affects only this pending request. The host stops its
    /// work and drops scratch buffers, retaining its earlier durable effects.
    pub fn cancel(s: *Session, request: Request) !void {
        try s.require(request.session);
        const index = s.findRequest(request.id) orelse return error.RequestInactive;
        s.live[index] = 0;
    }

    /// Track original data requests, after the frame parser checks direction
    /// and request parity. Replies reuse the corresponding Request handle.
    pub fn startRequest(s: *Session, handle: Handle, kind_code: u16, id: u64) !Request {
        try s.authorizeKind(handle, kind_code);
        if (s.phase != .ready) return error.PolicyRequired;
        if (id == 0) return error.InvalidRequest;
        switch (std.enums.fromInt(Kind, kind_code).?) {
            .have, .fetch, .want, .fence => {},
            else => return error.InvalidRequest,
        }
        const parity: usize = @intCast(id & 1);
        if (id <= s.last_request[parity]) return error.ReplayedRequest;
        const limit = s.agreement.?.limits.requests;
        const index = std.mem.indexOfScalar(u64, s.live[0..limit], 0) orelse return error.RequestCapacity;
        s.live[index] = id;
        s.last_request[parity] = id;
        return .{ .session = handle, .id = id };
    }

    pub fn checkRequest(s: *Session, request: Request) !void {
        try s.require(request.session);
        if (s.findRequest(request.id) == null) return error.RequestInactive;
        try s.checkCurrent();
    }

    pub fn finish(s: *Session, request: Request) !void {
        try s.checkRequest(request);
        try s.cancel(request);
    }

    fn findRequest(s: *Session, id: u64) ?usize {
        if (id == 0) return null;
        return std.mem.indexOfScalar(u64, &s.live, id);
    }

    pub fn drain(s: *Session, handle: Handle) !void {
        try s.require(handle);
        if (s.phase == .closed) return error.SessionClosed;
        s.beginDrain();
    }

    fn beginDrain(s: *Session) void {
        s.live = @splat(0);
        s.phase = .draining;
    }

    pub fn close(s: *Session, handle: Handle) !void {
        // A superseded or revoked pipe must remain locally closable.
        try s.requireHandle(handle);
        s.beginDrain();
        s.phase = .closed;
        s.authority = null;
    }

    fn require(s: *Session, handle: Handle) !void {
        try s.requireHandle(handle);
        const authority = s.authority orelse return;
        const live = authority.live orelse return;
        errdefer s.beginDrain();
        try live.check(live.context, s.channel.?);
    }

    fn requireHandle(s: *const Session, handle: Handle) !void {
        const carrier = s.channel orelse return error.StaleSession;
        if (s != handle.owner or handle.incarnation != carrier.incarnation or
            !std.meta.eql(handle.binding, carrier.binding)) return error.StaleSession;
    }

    fn current(s: *const Session) !struct { stamp: PolicyStamp, pin_key: Key, required: []const []const u8 } {
        const host = s.authority.?;
        const carrier = s.channel.?;
        const policy = try host.currentPolicy(host.context, carrier.store);
        const stamp = try policy.stamp(carrier.store);
        _ = try check.checkPeerDevices(policy.table.?, carrier.local.device, carrier.remote.device);
        return .{ .stamp = stamp, .pin_key = policy.trust.pin.admin_key, .required = policy.required };
    }

    fn checkCurrent(s: *Session) !void {
        errdefer s.beginDrain();
        const current_policy = try s.current();
        try matchPolicy(current_policy.stamp, s.policy.?);
        if (!std.meta.eql(current_policy.pin_key, s.pin_key.?)) return error.PolicyChanged;
        if (s.phase == .ready) try s.checkRejoin();
    }

    fn checkRejoin(s: *Session) RejoinError!void {
        const channel = s.channel.?;
        const guard = s.authority.?.rejoin orelse {
            if (channel.scope != null) return error.RejoinBindingMismatch;
            return;
        };
        const scope = channel.scope orelse return error.RejoinBindingMismatch;
        if (!std.meta.eql(channel, guard.channel)) return error.RejoinBindingMismatch;
        const agreement = s.agreement.?;
        try guard.approve(guard.context, .{
            .channel = channel,
            .scope = scope,
            .policy = s.policy.?,
            .administrator = s.pin_key.?,
            .send_format = agreement.send_format,
            .receive_format = agreement.receive_format,
        });
    }

    fn checkRejoinPending(s: *Session) RejoinError!void {
        s.checkRejoin() catch |err| {
            // Before readiness, the host may complete policy, reseed or
            // suffix work while the data session remains unavailable.
            switch (err) {
                error.PolicyRequired, error.VerifiedReseedRequired, error.SuffixRequired => {},
                else => s.beginDrain(),
            }
            return err;
        };
    }
};

fn wantsPolicyOnly(names: []const []const u8) bool {
    for (names) |name| if (std.mem.eql(u8, name, policy_only)) return true;
    return false;
}

fn chooseFormat(writer: Versions, reader: Versions, floor: u16) !u16 {
    const overlap = writer.overlap(reader) orelse return error.NoCommonFormat;
    if (overlap.max < floor) return error.FormatBelowFloor;
    return overlap.max;
}

fn allZero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn verifyEndpoint(hello: Hello, store: StoreId, local: Endpoint, remote: Endpoint) !void {
    if (!std.meta.eql(hello.store, store)) return error.WrongStore;
    if (!hello.local.eql(local.device.node) or !hello.expected_remote.eql(remote.device.node)) return error.WrongIdentity;
    if (!std.meta.eql(hello.life, local.life) or !std.meta.eql(hello.expected_remote_life, remote.life)) return error.WrongLife;
}

fn matchPolicy(claim: PolicyStamp, expected: PolicyStamp) !void {
    if (claim.table.version < expected.table.version) return error.TableReplayed;
    if (claim.table.version != expected.table.version) return error.PolicyChanged;
    if (!std.meta.eql(claim.table.digest, expected.table.digest)) return error.TableForked;
    if (claim.enrollment_floor != expected.enrollment_floor or !std.meta.eql(claim.formats, expected.formats) or
        !std.meta.eql(claim.required_features, expected.required_features)) return error.FloorMismatch;
}

fn checkHello(hello: Hello) !void {
    if (!hello.protocols.valid() or !hello.readable.valid() or !hello.writable.valid()) return error.InvalidVersions;
    try hello.limits.validate();
    if (hello.features.len > max_features) return error.MalformedFeatures;
    var previous: []const u8 = "";
    for (hello.features) |feature| {
        try checkName(previous, feature.name);
        if (!feature.protocols.valid()) return error.InvalidVersions;
        previous = feature.name;
    }
    try validateNames(hello.required);
}

fn validateNames(names: []const []const u8) !void {
    if (names.len > max_features) return error.MalformedFeatures;
    var previous: []const u8 = "";
    for (names) |name| {
        try checkName(previous, name);
        previous = name;
    }
}

fn checkName(previous: []const u8, name: []const u8) !void {
    if (name.len > max_feature_name or std.mem.order(u8, previous, name) != .lt) return error.MalformedFeatures;
}

fn supportsConfirmation(hello: Hello, version: u16) bool {
    const range = supported(hello.features, object_confirmation) orelse return false;
    return version >= range.min and version <= range.max;
}

fn supported(features: []const Feature, name: []const u8) ?Versions {
    for (features) |feature| switch (std.mem.order(u8, feature.name, name)) {
        .eq => return feature.protocols,
        .lt => continue,
        .gt => break,
    };
    return null;
}
