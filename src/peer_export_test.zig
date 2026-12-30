const std = @import("std");
const format = @import("storage/grove_format.zig");
const codec = @import("storage/replica_codec.zig");
const receipts = @import("storage/receipt_log.zig");
const fixture = @import("storage/replica_codec_test.zig");
const peer = @import("service/peer_session.zig");
const wire = @import("service/peer_records.zig");
const export_log = @import("service/peer_export.zig");
const peers = @import("peer_session_test.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

pub const identity: format.Format = .{ .store_id = fixture.store_id, .node = "atlas" };
pub const timestamp = "2026-10-24T00:00:00Z";
const request_id = 1;

pub fn open(dir: std.Io.Dir) !export_log.Log {
    const marker = try format.encodeFormat(a, identity);
    defer a.free(marker);
    try dir.writeFile(io, .{ .sub_path = "FORMAT", .data = marker });
    try dir.createDir(io, "log", .default_dir);
    try dir.writeFile(io, .{ .sub_path = "log/heads.bin", .data = &format.legacyRefusalSentinel() });
    return export_log.Log.open(a, io, dir, identity, .{});
}

pub fn signed(comptime node: []const u8, end: codec.Position) ![codec.head_len]u8 {
    // Fixture-only writer key. Export never accesses or invokes a signer.
    const signer = try fixture.Id.init(node);
    const head: codec.Head = .{ .store_id = fixture.store_id, .key = signer.key, .node = fixture.name(node), .at = end };
    const message = try head.message();
    return message ++ try signer.sign(&message);
}

pub fn at(row: receipts.Receipt) codec.Position {
    return .{ .seq = row.seq, .hash = row.hash };
}

/// This fixture treats catch-up as independently confirmed. The rejoin
/// tests exercise the production Gate's decisions with the same session API.
pub fn scopedWitness(host: *peers.AuthorityFixture) peer.Authority {
    var witness = host.witness();
    const channel = host.confirmed_binding.?;
    if (channel.scope != null)
        witness.rejoin = .{ .channel = channel, .context = host, .approve = approveScope };
    return witness;
}

fn approveScope(context: *anyopaque, target: peer.RejoinTarget) peer.RejoinError!void {
    const host: *peers.AuthorityFixture = @ptrCast(@alignCast(context));
    const channel = host.confirmed_binding orelse return error.RejoinBindingMismatch;
    if (!std.meta.eql(channel, target.channel) or !std.meta.eql(channel.scope, @as(?peer.Scope, target.scope)))
        return error.RejoinBindingMismatch;
    const stamp = host.local.stamp(channel.store) catch return error.PolicyChanged;
    if (!std.meta.eql(stamp, target.policy) or !std.meta.eql(host.local.trust.pin.admin_key, target.administrator))
        return error.PolicyChanged;
}

const Harness = struct {
    session: peer.Session = .{},
    trust: peers.AuthorityFixture = undefined,
    owner: *export_log.Log = undefined,
    bound: export_log.Binding = undefined,
    exact: [codec.head_len]u8 = undefined,
    frontier: codec.Position = .empty,
    change: enum { no, revoke_scope, revoke_session, advance_frontier } = .no,
    calls: usize = 0,

    fn serve(self: *Harness, log: *export_log.Log, signed_end: [codec.head_len]u8, frontier: codec.Position) !export_log.Export {
        return self.serveScoped(log, signed_end, frontier, null);
    }

    fn serveScoped(self: *Harness, log: *export_log.Log, signed_end: [codec.head_len]u8, frontier: codec.Position, scope: ?peer.Scope) !export_log.Export {
        const policy = try peers.canonicalPolicy();
        var channel = peers.carrier(policy, 1);
        channel.scope = scope;
        self.* = .{
            .owner = log,
            .exact = signed_end,
            .frontier = frontier,
            .trust = .{ .local = policy, .remote = policy, .confirmed_binding = channel },
            .bound = .{
                .log = .{
                    .scope = .{ .store_id = channel.store, .tenant_id = @splat(1), .domain_id = @splat(2) },
                    .author = channel.local.device.node,
                    .writer_epoch = 3,
                },
                .remote = channel.remote.device.node,
                .table = (try policy.stamp(channel.store)).table,
            },
        };
        const handle = try self.session.bind(channel, scopedWitness(&self.trust));
        const hello = try peers.hellos(channel, policy);
        _ = try self.session.negotiate(handle, hello[0], hello[1]);
        try self.session.synchronize(handle);
        try self.session.ready(handle);
        _ = try self.session.startRequest(handle, @intFromEnum(peer.Kind.fetch), request_id);
        return .{
            .source = log,
            .session = &self.session,
            .handle = handle,
            .binding = self.bound,
            .table = policy.table.?,
            .authority = .{ .context = self, .current = current },
        };
    }

    fn current(context: *anyopaque, binding: export_log.Binding, owner: *const export_log.Log, statement: *const [codec.head_len]u8) anyerror!codec.Position {
        const self: *Harness = @ptrCast(@alignCast(context));
        if (owner != self.owner or !std.meta.eql(binding, self.bound) or !std.mem.eql(u8, &self.exact, statement))
            return error.AccessDenied;
        self.calls += 1;
        if (self.calls == 2) {
            switch (self.change) {
                .no => {},
                .revoke_scope => return error.AccessDenied,
                .revoke_session => self.trust.local.table = null,
                .advance_frontier => return .empty,
            }
        }
        return self.frontier;
    }

    fn fetch(self: *const Harness, predecessor: codec.Position) wire.Fetch {
        return .{
            .log = self.bound.log,
            .next = predecessor.seq + 1,
            .prev = predecessor.hash,
            .max_rows = wire.max_rows,
            .credit = 3072,
        };
    }
};

test "RU-09 import export durable history with exact signed end and whole body credit" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var log = try open(tmp.dir);
    defer log.close();
    const first = try log.append(identity.node, "event", timestamp, "{\"x\":1}");
    defer receipts.freeReceipt(a, first);
    const second = try log.append(identity.node, "event", timestamp, "{\"x\":2}");
    defer receipts.freeReceipt(a, second);
    const third = try log.append(identity.node, "event", timestamp, "{\"x\":3}");
    defer receipts.freeReceipt(a, third);
    const proof = try signed(identity.node, at(second));
    var fixture_host: Harness = .{};
    const export_service = try fixture_host.serve(&log, proof, at(third));
    var fetch = fixture_host.fetch(at(first));
    var out: [3072]u8 = undefined;
    const body = try export_service.serve(request_id, fetch, &proof, &out);
    var scratch: [wire.max_rows]receipts.Receipt = undefined;
    const got = try wire.Records.decode(body, &scratch);
    try e.expectEqual(request_id, got.request);
    try e.expectEqual(@as(u64, 2), got.first);
    try e.expectEqual(first.hash, got.prev);
    try e.expectEqualSlices(u8, &proof, got.proof);
    try e.expectEqualDeep(@as([]const receipts.Receipt, &.{second}), got.rows);

    const exact_size = body.len;
    fetch.credit = exact_size;
    try e.expectEqual(exact_size, (try export_service.serve(request_id, fetch, &proof, &out)).len);
    try e.expectError(error.BufferTooSmall, export_service.serve(request_id, fetch, &proof, out[0 .. exact_size - 1]));
    fetch.credit -= 1;
    @memset(&out, 0x7f);
    try e.expectError(error.CreditTooSmall, export_service.serve(request_id, fetch, &proof, &out));
    try e.expect(std.mem.allEqual(u8, &out, 0x7f));
    const calls_before = fixture_host.calls;
    fetch.credit = wire.records_header_bytes + wire.min_framed_row_bytes - 1;
    try e.expectError(error.CreditTooSmall, export_service.serve(request_id, fetch, &proof, &out));
    try e.expectEqual(calls_before, fixture_host.calls);

    fetch = fixture_host.fetch(.empty);
    fetch.max_rows = 1;
    try e.expectError(error.RowLimitExceeded, export_service.serve(request_id, fetch, &proof, &out));
    fetch = fixture_host.fetch(at(first));
    fetch.prev[2] ^= 1;
    try e.expectError(error.PredecessorMismatch, export_service.serve(request_id, fetch, &proof, &out));
    try e.expectEqual(@as(u64, 3), try log.durable(identity.node));
}

test "RU-09 import export denies soft, recovery-only and poisoned sources and noncanonical rows" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var log = try open(tmp.dir);
    defer log.close();
    const first = try log.append(identity.node, "event", timestamp, "{\"x\":1}");
    defer receipts.freeReceipt(a, first);
    const soft = try log.appendSoft(identity.node, "event", timestamp, "{\"x\":2}");
    defer receipts.freeReceipt(a, soft);
    const soft_proof = try signed(identity.node, at(soft));
    var fixture_host: Harness = .{};
    var exporter = try fixture_host.serve(&log, soft_proof, at(first));
    var out: [3072]u8 = undefined;
    try e.expectError(error.BeyondTrustedFrontier, exporter.serve(request_id, fixture_host.fetch(.empty), &soft_proof, &out));
    fixture_host.frontier = at(soft);
    try e.expectError(error.SourceNotDurable, exporter.serve(request_id, fixture_host.fetch(.empty), &soft_proof, &out));
    try e.expectEqual(@as(u64, 1), try log.durable(identity.node));
    try log.wait(identity.node, soft.seq);
    _ = try exporter.serve(request_id, fixture_host.fetch(.empty), &soft_proof, &out);

    var reader = try export_log.Log.openReadOnly(a, io, tmp.dir, identity);
    defer reader.close();
    exporter = try fixture_host.serve(&reader, soft_proof, at(soft));
    try e.expectError(error.SourceNotDurable, exporter.serve(request_id, fixture_host.fetch(.empty), &soft_proof, &out));

    const noncanonical = try log.append(identity.node, "event", timestamp, "{\"x\": 3}");
    defer receipts.freeReceipt(a, noncanonical);
    const malformed = try signed(identity.node, at(noncanonical));
    exporter = try fixture_host.serve(&log, malformed, at(noncanonical));
    try e.expectError(error.InvalidRecord, exporter.serve(request_id, fixture_host.fetch(at(soft)), &malformed, &out));
    exporter = try fixture_host.serve(&log, soft_proof, at(noncanonical));
    try e.expectError(error.InvalidRecord, exporter.serve(request_id, fixture_host.fetch(at(first)), &soft_proof, &out));

    const Fault = struct {
        fn inject(_: *anyopaque, step: format.PublicationStep) anyerror!void {
            if (step == .commit_directory_sync) return error.InjectedFailure;
        }
    };
    var fault_context: u8 = 0;
    log.hook = .{ .context = &fault_context, .visit = Fault.inject };
    try e.expectError(error.AppendOutcomeUnknown, log.append(identity.node, "event", timestamp, "{}"));
    exporter = try fixture_host.serve(&log, soft_proof, at(soft));
    try e.expectError(error.AppendOutcomeUnknown, exporter.serve(request_id, fixture_host.fetch(.empty), &soft_proof, &out));
}

test "RU-09 import export enforces binding, signature, frontier and live request through handoff" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var log = try open(tmp.dir);
    defer log.close();
    const row = try log.append(identity.node, "event", timestamp, "{}");
    defer receipts.freeReceipt(a, row);
    const proof = try signed(identity.node, at(row));
    var fixture_host: Harness = .{};
    var exporter = try fixture_host.serve(&log, proof, at(row));
    const valid = fixture_host.fetch(.empty);
    var out: [3072]u8 = undefined;

    var other = valid;
    other.log.scope.tenant_id[0] ^= 1;
    try e.expectError(error.AccessDenied, exporter.serve(request_id, other, &proof, &out));
    other = valid;
    other.log.writer_epoch += 1;
    try e.expectError(error.AccessDenied, exporter.serve(request_id, other, &proof, &out));
    other = valid;
    other.log.author = fixture.name("harbor");
    try e.expectError(error.AccessDenied, exporter.serve(request_id, other, &proof, &out));
    const relayed = try signed("harbor", at(row));
    try e.expectError(error.SourceNotProven, exporter.serve(request_id, valid, &relayed, &out));
    var forged = proof;
    forged[codec.head_len - 1] ^= 1;
    try e.expectError(error.BadSignature, exporter.serve(request_id, valid, &forged, &out));
    try e.expectError(error.RequestInactive, exporter.serve(request_id + 1, valid, &proof, &out));
    fixture_host.frontier.hash[2] ^= 1;
    try e.expectError(error.FrontierConflict, exporter.serve(request_id, valid, &proof, &out));

    var fork = at(row);
    fork.hash[2] ^= 1;
    const fork_proof = try signed(identity.node, fork);
    const later = try log.append(identity.node, "event", timestamp, "{}");
    defer receipts.freeReceipt(a, later);
    exporter = try fixture_host.serve(&log, fork_proof, at(later));
    try e.expectError(error.HeadMismatch, exporter.serve(request_id, valid, &fork_proof, &out));

    for ([_]@TypeOf(fixture_host.change){ .revoke_scope, .revoke_session, .advance_frontier }) |change| {
        exporter = try fixture_host.serve(&log, proof, at(row));
        fixture_host.change = change;
        const expected = switch (change) {
            .revoke_scope => error.AccessDenied,
            .revoke_session => error.NoTable,
            .advance_frontier => error.FrontierChanged,
            .no => unreachable,
        };
        @memset(&out, 0x7f);
        try e.expectError(expected, exporter.serve(request_id, valid, &proof, &out));
        try e.expectEqual(@as(usize, 2), fixture_host.calls);
        try e.expect(std.mem.allEqual(u8, &out, 0x7f));
    }
}

test "RU-09 import export checks guarded scope before exposing a signed prefix" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var log = try open(tmp.dir);
    defer log.close();
    const row = try log.append(identity.node, "event", timestamp, "{\"x\":1}");
    defer receipts.freeReceipt(a, row);
    const proof = try signed(identity.node, at(row));
    var host: Harness = .{};
    const scope: peer.Scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
    const export_service = try host.serveScoped(&log, proof, at(row), scope);
    var out: [3072]u8 = undefined;
    _ = try export_service.serve(request_id, host.fetch(.empty), &proof, &out);

    var other_fetch = host.fetch(.empty);
    other_fetch.log.scope.tenant_id[0] ^= 1;
    var request_bytes: [wire.fetch_bytes]u8 = undefined;
    const foreign = try wire.Fetch.decode(try other_fetch.encode(&request_bytes));
    const calls_before = host.calls;
    @memset(&out, 0x7f);
    try e.expectError(error.WrongScope, export_service.serve(request_id, foreign, &proof, &out));
    try e.expectEqual(calls_before, host.calls);
    try e.expect(std.mem.allEqual(u8, &out, 0x7f));

    var foreign_domain = scope;
    foreign_domain.domain_id[0] ^= 1;
    const second = try host.serveScoped(&log, proof, at(row), foreign_domain);
    // The local owner and the signed Fetch agree on this real log's scope,
    // but that scope is not the scope authenticated for this carrier.
    try e.expectError(error.WrongScope, second.serve(request_id, host.fetch(.empty), &proof, &out));
    try e.expectEqual(0, host.calls);
}
