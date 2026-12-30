//! Standalone subprocess test. Run with `zig test -lc src/transaction_process_test.zig --test-filter 'transaction process '`.
//! SIGKILL exercises process recovery with the running kernel's page cache
//! intact. Physical power loss requires a separate device qualification rig.
const std = @import("std");
const builtin = @import("builtin");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const arena = @import("storage/arena.zig");
const r = @import("storage/transaction_records.zig");
const slots = @import("storage/transaction_slots.zig");
const outcome = @import("storage/transaction_outcome.zig");
const register_floor = @import("storage/register_floor.zig");
const majority = @import("storage/register_majority.zig");
const projection = @import("storage/register_projection.zig");
const replica_log = @import("storage/register_replica.zig");
const consensus = @import("service/register_consensus.zig");
const LocalLog = consensus.LocalLog;

const a = std.testing.allocator;
const io = std.testing.io;
const leaf = "process-cut-store";
const marker = "transaction-process-test-nonce";
const child_case_env = "RURAL_TRANSACTION_TEST_CHILD_CASE";
const child_token_env = "RURAL_TRANSACTION_TEST_CHILD_TOKEN";
const child_ticket_env = "RURAL_TRANSACTION_TEST_CHILD_HANDOFF";
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const client: t.Id = @splat(5);
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = client, .authority = config.authority, .read = true, .write = true, .maintain = true };
const resource: g.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7) };
const parent_id: t.Id = @splat(8);
const reservation_id: t.Id = @splat(9);
const pin_id: t.Id = @splat(10);
const initial: u64 = 100;
const debit: u64 = 37;
const key = "process/head";
const stream = "process/decisions";

const Case = enum {
    write,
    file_sync,
    rename,
    directory_sync,
    after_commit,

    fn published(self: Case) bool {
        return switch (self) {
            .write, .file_sync => false,
            .rename, .directory_sync, .after_commit => true,
        };
    }

    fn inject(context: *anyopaque, step: slots.Step) !void {
        const selected: *Case = @ptrCast(@alignCast(context));
        if (std.mem.eql(u8, @tagName(selected.*), @tagName(step))) try die(selected.*);
    }
};

const Fixture = struct {
    const value_bytes = "test key value";
    const fact_bytes = "test fact payload";
    const pin_bytes = "test pinned object";
    const reply_bytes = "test application reply";

    expected: [1]t.Expected = .{.{ .key = key, .generation = 0 }},
    writes: [1]t.Write,
    facts: [1]t.Fact,
    pins: [1]t.Pin,
    allocations: [1]g.Allocation = .{.{
        .scope = scope,
        .resource = resource,
        .reservation_id = reservation_id,
        .parent_reservation_id = parent_id,
        .previous_generation = 1,
        .operation = .reserve,
        .quantity = debit,
    }},
    reply: t.Hash,

    fn init() Fixture {
        return .{
            .writes = .{.{ .key = key, .address = arena.blake3Multihash(value_bytes) }},
            .facts = .{.{ .stream = stream, .sequence = 1, .kind = 9, .schema = 1, .payload = arena.blake3Multihash(fact_bytes) }},
            .pins = .{.{ .id = pin_id, .kind = .blob, .root = arena.blake3Multihash(pin_bytes), .owner = client, .op = .acquire }},
            .reply = arena.blake3Multihash(reply_bytes),
        };
    }

    fn stage(self: *const Fixture, writer: *tx.Store) !void {
        try std.testing.expectEqual(self.writes[0].address.?, try writer.stage(access, value_bytes));
        try std.testing.expectEqual(self.facts[0].payload, try writer.stage(access, fact_bytes));
        try std.testing.expectEqual(self.pins[0].root, try writer.stage(access, pin_bytes));
        try std.testing.expectEqual(self.reply, try writer.stage(access, reply_bytes));
    }

    fn request(self: *const Fixture) t.Commit {
        return .{
            .scope = scope,
            .client = client,
            .serial = 1,
            .epoch = config.epoch,
            .expected = &self.expected,
            .writes = &self.writes,
            .facts = &self.facts,
            .pins = &self.pins,
            .allocations = &self.allocations,
            .reply = self.reply,
        };
    }

    fn query(self: *const Fixture) !t.Resolve {
        const raw = try tx.wire.encode(a, .{ .commit = self.request() });
        defer a.free(raw);
        return .{ .scope = scope, .client = client, .serial = 1, .digest = tx.wire.digest(raw) };
    }
};

fn die(selected: Case) !void {
    // The test witness names the reached boundary. It carries no commit
    // result, and all transaction cleanup is still on the child's stack.
    try killAt(@tagName(selected));
}

fn killAt(label: []const u8) !void {
    try std.Io.File.stdout().writeStreamingAll(io, label);
    try std.posix.raise(.KILL);
    return error.SigkillDidNotTerminate;
}

fn verifyMarker(dir: std.Io.Dir, token: []const u8) !void {
    const file = try dir.openFile(io, marker, .{ .allow_directory = false, .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.nlink != 1 or stat.size != 32 or token.len != 32) return error.InvalidTestMarker;
    var bytes: [33]u8 = undefined;
    if (try file.readPositionalAll(io, &bytes, 0) != token.len or !std.mem.eql(u8, token, bytes[0..32])) return error.InvalidTestMarker;
}

fn child(raw_case: []const u8) !void {
    var selected = std.meta.stringToEnum(Case, raw_case) orelse return error.InvalidTestCut;
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));

    var writer = try tx.open(a, io, dir, leaf, config);
    defer writer.close();
    if (selected != .after_commit) writer.hook = .{ .context = &selected, .visit = Case.inject };
    const fixtures = Fixture.init();
    const result = try writer.commit(access, fixtures.request());
    defer result.deinit(a);
    if (selected != .after_commit) return error.MissedTestCut;
    try die(selected);
}

fn expectCut(store: *tx.Store, fixture: *const Fixture, committed: bool) !void {
    try expectCutAt(store, fixture, committed, 0, 0);
}

fn expectCutAt(store: *tx.Store, fixture: *const Fixture, committed: bool, base: u64, replies: u64) !void {
    const effect: u64 = @intFromBool(committed);
    const generation = base + effect;
    const description = try store.describe(access, .{ .scope = scope });
    try std.testing.expectEqual(generation, description.generation);
    try std.testing.expectEqual(replies + effect, description.live_replies);

    const page = try store.readAt(access, .{ .scope = scope, .generation = generation, .keys = &.{key}, .credit = 512 });
    defer page.deinit(a);
    try std.testing.expectEqual(1, page.entries.len);
    const value: r.Key = if (committed) .{ .generation = 1, .address = fixture.writes[0].address } else .{};
    try std.testing.expectEqual(value, page.entries[0].value);

    const fact = fixture.facts[0];
    var buffer: [1 + t.max_stream + 8]u8 = undefined;
    const fkey = r.factKey(&buffer, fact.stream, fact.sequence);
    const expected_fact = r.factBytes(fact, null);
    const expected_frontier: r.Frontier = if (committed)
        .{ .sequence = 1, .hash = r.factHash(scope, config.epoch, fkey, &expected_fact) }
    else
        .{};
    try std.testing.expectEqual(expected_frontier, try store.frontier(access, stream));
    const expected_pin: ?t.Pin = if (committed) fixture.pins[0] else null;
    try std.testing.expectEqual(expected_pin, try store.pin(access, pin_id));

    const root = try store.balance(access, resource, parent_id) orelse return error.MissingTestBalance;
    const reserved = if (committed) debit else 0;
    try std.testing.expectEqual(initial - reserved, root.free);
    try std.testing.expectEqual(reserved, root.direct);
    try std.testing.expectEqual(effect + 1, root.generation);
    const reservation = try store.balance(access, resource, reservation_id);
    const expected_reservation: ?g.Row = if (committed) .{
        .scope = scope,
        .resource = resource,
        .reservation_id = reservation_id,
        .parent_reservation_id = parent_id,
        .kind = .direct,
        .initial = debit,
        .free = debit,
    } else null;
    try std.testing.expectEqual(expected_reservation, reservation);
}

fn exercise(exe: []const u8, selected: Case) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = Fixture.init();
    try tx.create(a, io, tmp.dir, leaf, config, &.{.{ .resource = resource, .id = parent_id, .maximum = initial }});
    {
        var setup = try tx.open(a, io, tmp.dir, leaf, config);
        defer setup.close();
        try fixture.stage(&setup);
        try expectCut(&setup, &fixture, false);
    }

    try launch(exe, tmp.dir, @tagName(selected));

    var recovered = try tx.open(a, io, tmp.dir, leaf, config);
    defer recovered.close();
    try verifyRetry(&recovered, &fixture, selected.published(), 0, 0);
}

fn verifyRetry(recovered: *tx.Store, fixture: *const Fixture, committed: bool, base: u64, replies: u64) !void {
    try expectCutAt(recovered, fixture, committed, base, replies);
    const query = try fixture.query();
    const generation = base + 1;
    const resolved = try recovered.resolve(access, query);
    defer if (resolved) |result| result.deinit(a);
    try std.testing.expectEqual(committed, resolved != null);
    if (resolved) |result| {
        try std.testing.expect(result.replayed);
        try std.testing.expectEqual(generation, result.generation);
        try outcome.verify(result.bytes, fixture.request(), query.digest, generation);
    }

    const retry = try recovered.commit(access, fixture.request());
    defer retry.deinit(a);
    try std.testing.expectEqual(generation, retry.generation);
    try std.testing.expectEqual(committed, retry.replayed);
    if (resolved) |result| try std.testing.expectEqualSlices(u8, result.bytes, retry.bytes);
    const duplicate = try recovered.commit(access, fixture.request());
    defer duplicate.deinit(a);
    try std.testing.expect(duplicate.replayed);
    try std.testing.expectEqual(generation, duplicate.generation);
    try std.testing.expectEqualSlices(u8, retry.bytes, duplicate.bytes);
    try outcome.verify(duplicate.bytes, fixture.request(), query.digest, generation);
    try expectCutAt(recovered, fixture, true, base, replies);
}

test "transaction process recovers four SIGKILL publication cuts and a lost reply" {
    if (comptime !builtin.link_libc or (builtin.os.tag != .linux and builtin.os.tag != .macos)) return error.SkipZigTest;
    if (std.c.getenv(child_case_env)) |selected| {
        const label = std.mem.span(selected);
        if (std.mem.startsWith(u8, label, "repair.")) return repairChild(label);
        if (std.mem.startsWith(u8, label, "writer.")) return writerChild(label);
        if (std.mem.startsWith(u8, label, "rotation.")) return rotationChild(label);
        if (std.mem.startsWith(u8, label, "collect.")) return collectChild(label);
        if (std.mem.startsWith(u8, label, "capacity.")) return capacityChild(label);
        if (std.mem.startsWith(u8, label, "certified.")) return certifiedChild(label, .certified);
        if (std.mem.startsWith(u8, label, "handoff.")) return certifiedChild(label, .handoff);
        if (std.mem.startsWith(u8, label, "reconfigured.")) return reconfiguredChild(label);
        if (std.mem.startsWith(u8, label, "voter.")) return voterChild(label);
        if (std.mem.startsWith(u8, label, "quorum.")) return quorumChild(label);
        if (std.mem.startsWith(u8, label, "voter-repair.")) return voterRepairChild(label);
        if (std.mem.startsWith(u8, label, "keeper.")) return keeperChild(label);
        if (std.mem.startsWith(u8, label, "custody.")) return custodyChild(label);
        if (std.mem.startsWith(u8, label, "prepared.")) return preparedChild(label);
        return child(label);
    }

    const exe = try std.process.executablePathAlloc(io, a);
    defer a.free(exe);
    for (std.enums.values(Case)) |selected| try exercise(exe, selected);
    for ([_]Case{ .file_sync, .directory_sync, .after_commit }) |cut| {
        try exerciseCertified(exe, cut, .certified);
        try exerciseCertified(exe, cut, .handoff);
    }
    for (std.enums.values(CapacityCut)) |cut| try exerciseCapacity(exe, cut);
    for (std.enums.values(ReconfiguredCut)) |cut| try exerciseReconfigured(exe, cut);
    for (std.enums.values(VoterAction)) |action| {
        for (std.enums.values(Case)) |cut| try exerciseVoter(exe, action, cut);
    }
    for (std.enums.values(QuorumCut)) |cut| try exerciseQuorum(exe, cut);
    var repair_rows = std.mem.splitScalar(u8, voter_repair_outcomes, '\n');
    for (std.enums.values(Case)) |cut| {
        const row = repair_rows.next() orelse return error.MissingPrediction;
        try exerciseVoterRepair(exe, cut, try VoterRepairObservation.parse(row));
    }
    try std.testing.expect(repair_rows.next() == null);
    var keeper_rows = std.mem.splitScalar(u8, keeper_retirement_outcomes, '\n');
    for (std.enums.values(Case)) |cut| {
        const row = keeper_rows.next() orelse return error.MissingPrediction;
        try exerciseKeeper(exe, cut, try KeeperPrediction.parse(cut, row));
    }
    try std.testing.expect(keeper_rows.next() == null);
    for (std.enums.values(CustodyCut)) |cut| try exerciseCustody(exe, cut);
    for (std.enums.values(PreparedCut)) |cut| try exercisePrepared(exe, cut);
    for (std.enums.values(gc.Step)) |step| try exerciseCollection(exe, step);
    for (std.enums.values(slots.Step)) |step| {
        try exerciseWriter(exe, true, step);
        try exerciseWriter(exe, false, step);
        for (rotation_phases) |phase| try exerciseRotation(exe, phase, step);
    }
    for ([_]repair.Kind{ .blob, .page, .request }) |kind| {
        for (std.enums.values(repair.Step)) |step| try exerciseRepair(exe, kind, step);
    }
}

fn launch(exe: []const u8, parent: std.Io.Dir, label: []const u8) !void {
    return launchWithHandoff(exe, parent, label, null);
}

fn launchWithHandoff(exe: []const u8, parent: std.Io.Dir, label: []const u8, handoff: ?*tx.Handoff) !void {
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const token = std.fmt.bytesToHex(nonce, .lower);
    try parent.writeFile(io, .{ .sub_path = marker, .data = &token, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
    var environ = std.process.Environ.Map.init(a);
    defer environ.deinit();
    try environ.put(child_case_env, label);
    try environ.put(child_token_env, &token);
    if (handoff) |held| {
        // This synthetic ticket stands in for a trusted supervisor message.
        // The exact descriptor is passed by the spawn action only.
        const ticket = held.ticket();
        const encoded = std.fmt.bytesToHex(std.mem.asBytes(&ticket), .lower);
        try environ.put(child_ticket_env, &encoded);
    }
    var worker = try std.process.spawn(io, .{
        .argv = &.{exe},
        .cwd = .{ .dir = parent },
        .environ_map = &environ,
        .stdin = if (handoff) |held| .{ .file = held.file() } else .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer worker.kill(io);

    var streams: std.Io.File.MultiReader.Buffer(2) = undefined;
    var output: std.Io.File.MultiReader = undefined;
    output.init(a, io, streams.toStreams(), &.{ worker.stdout.?, worker.stderr.? });
    defer output.deinit();
    const stdout = output.reader(0);
    const stderr = output.reader(1);
    errdefer std.debug.print("subprocess case {s}: {s}\n", .{ label, stderr.buffered() });
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } };
    while (output.fill(64, timeout)) |_| {
        if (stdout.buffered().len > 128 or stderr.buffered().len > 16 * 1024) return error.StreamTooLong;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => return err,
    }
    try output.checkAnyError();
    try std.testing.expectEqual(std.process.Child.Term{ .signal = .KILL }, try worker.wait(io));
    try std.testing.expectEqualStrings(label, stdout.buffered());
}

const CheckpointProfile = enum { certified, handoff };
const certified_leaf = "certified-process-cut-store";
const saved_checkpoint = "certified-process-checkpoint-pin";
const certified_policy: t.Digest = @splat(35);
const certified_limits: tx.RetentionLimits = .{ .objects = 4096, .bytes = 8 << 20 };
const prefix_access: tx.Access = blk: {
    var separate = access;
    separate.client = @splat(36);
    break :blk separate;
};
const prefix_key = "certified/prefix";
const prefix_value = "certified prefix value kept in the cold archive";
const prefix_generation = 2;

const prefix_request: t.Commit = blk: {
    @setEvalBranchQuota(10_000);
    const digest = arena.blake3Multihash(prefix_value);
    break :blk .{
        .scope = scope,
        .client = prefix_access.client,
        .serial = 1,
        .epoch = config.epoch,
        .expected = &.{.{ .key = prefix_key, .generation = 0 }},
        .writes = &.{.{ .key = prefix_key, .address = digest }},
        .reply = digest,
    };
};

fn expectCertifiedPrefix(store: *tx.Store) !void {
    const request = prefix_request;
    const value = try store.boundPayload(prefix_access, prefix_key, 1, request.reply, prefix_value.len);
    defer a.free(value);
    try std.testing.expectEqualStrings(prefix_value, value);
    const raw = try tx.wire.encode(a, .{ .commit = request });
    defer a.free(raw);
    const digest = tx.wire.digest(raw);
    const receipt = (try store.resolve(prefix_access, .{
        .scope = scope,
        .client = prefix_access.client,
        .serial = 1,
        .digest = digest,
    })) orelse return error.MissingCheckpointReceipt;
    defer receipt.deinit(a);
    try std.testing.expect(receipt.replayed);
    try std.testing.expectEqual(@as(u64, 1), receipt.generation);
    try outcome.verify(receipt.bytes, request, digest, 1);
}

fn restoreCertified(parent: std.Io.Dir) !tx.Store {
    const bytes = try parent.readFileAlloc(io, saved_checkpoint, a, .limited(tx.checkpoint_image.size + 1));
    defer a.free(bytes);
    if (bytes.len != tx.checkpoint_image.size) return error.InvalidTestCheckpointPin;
    const keeper = try tx.restoreCheckpoint(a, io, parent, certified_leaf, config, certified_policy, bytes[0..tx.checkpoint_image.size].*, certified_limits);
    defer keeper.release();
    var usage: tx.WorkUsage = undefined;
    var store = try tx.openCertified(a, io, parent, certified_leaf, config, .{
        .keeper = keeper,
        .policy = certified_policy,
        .max_tail = 1,
        .limits = .{ .visits = 2048, .bytes = 2 << 20 },
    }, &usage);
    errdefer store.close();
    try expectBoundedOpen(usage);
    return store;
}

fn adoptHandoff(parent: std.Io.Dir, ticket: tx.HandoffTicket, file: std.Io.File) !tx.Store {
    const held = try tx.adoptCheckpoint(a, io, parent, certified_leaf, config, certified_policy, ticket, file, certified_limits);
    defer held.release();
    var usage: tx.WorkUsage = undefined;
    var store = try tx.openHandoff(a, io, parent, certified_leaf, config, .{
        .handoff = held,
        .policy = certified_policy,
        .max_tail = 1,
        .limits = .{ .visits = 2048, .bytes = 2 << 20 },
    }, &usage);
    errdefer store.close();
    try expectBoundedOpen(usage);
    return store;
}

fn expectBoundedOpen(usage: tx.WorkUsage) !void {
    try std.testing.expectEqualDeep(tx.WorkBudget{ .visits = 0, .bytes = 0 }, usage.full_replay);
    try std.testing.expect(usage.exhausted_in == null);
}

fn inheritedHandoff(parent: std.Io.Dir) !tx.Store {
    const encoded = std.mem.span(std.c.getenv(child_ticket_env) orelse return error.MissingHandoffTicket);
    var ticket: tx.HandoffTicket = undefined;
    if (encoded.len != 2 * @sizeOf(tx.HandoffTicket)) return error.InvalidHandoffTicket;
    _ = try std.fmt.hexToBytes(std.mem.asBytes(&ticket), encoded);
    return adoptHandoff(parent, ticket, std.Io.File.stdin());
}

const PublicationCut = struct {
    label: []const u8,
    cut: Case,

    fn inject(context: *anyopaque, step: slots.Step) !void {
        const self: *const PublicationCut = @ptrCast(@alignCast(context));
        if (std.mem.eql(u8, @tagName(self.cut), @tagName(step))) try killAt(self.label);
    }
};

fn certifiedChild(label: []const u8, profile: CheckpointProfile) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    const cut = std.meta.stringToEnum(Case, label[@tagName(profile).len + 1 ..]) orelse return error.InvalidTestCut;

    var writer = switch (profile) {
        .certified => try restoreCertified(dir),
        .handoff => try inheritedHandoff(dir),
    };
    defer writer.close();
    try expectCertifiedPrefix(&writer);
    const fixture = Fixture.init();
    try expectCutAt(&writer, &fixture, false, prefix_generation, 1);
    try fixture.stage(&writer);
    var selected: PublicationCut = .{ .label = label, .cut = cut };
    if (cut != .after_commit) writer.hook = .{ .context = &selected, .visit = PublicationCut.inject };
    const result = try writer.commit(access, fixture.request());
    defer result.deinit(a);
    if (cut != .after_commit) return error.MissedTestCut;
    try killAt(label);
}

fn exerciseCertified(exe: []const u8, cut: Case, profile: CheckpointProfile) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, certified_leaf, config, &.{.{ .resource = resource, .id = parent_id, .maximum = initial }});
    {
        var setup = try tx.open(a, io, tmp.dir, certified_leaf, config);
        defer setup.close();
        const request = prefix_request;
        try std.testing.expectEqual(request.reply, try setup.stage(prefix_access, prefix_value));
        const first = try setup.commit(prefix_access, request);
        defer first.deinit(a);
        const checkpoint = try setup.checkpoint(access, .{ .scope = scope, .generation = first.generation });
        try std.testing.expectEqual(prefix_generation, checkpoint.generation);
    }
    const handoff: ?*tx.Handoff = blk: {
        const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, certified_leaf, config, certified_policy, certified_limits);
        defer keeper.release();
        if (profile == .handoff) {
            const scratch_path = "checkpoint-handoff-scratch";
            try tmp.dir.createDir(io, scratch_path, .fromMode(0o700));
            const scratch = try tmp.dir.openDir(io, scratch_path, .{});
            defer scratch.close(io);
            break :blk try tx.lendCheckpoint(a, io, tmp.dir, certified_leaf, config, keeper, scratch);
        }
        const pin = keeper.checkpoint();
        try tmp.dir.writeFile(io, .{ .sub_path = saved_checkpoint, .data = &pin, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
        break :blk null;
    };
    defer if (handoff) |held| held.release();
    if (cut == .directory_sync or profile == .handoff) {
        const name = arena.hexName(prefix_request.reply);
        try tmp.dir.deleteFile(io, certified_leaf ++ "/arena/" ++ name[4..6].* ++ "/" ++ name);
        if (tx.open(a, io, tmp.dir, certified_leaf, config)) |unexpected| {
            var ordinary = unexpected;
            ordinary.close();
            return error.MissingPrefixAcceptedByOrdinaryOpen;
        } else |err| try std.testing.expectEqual(error.Corrupt, err);
    }
    const label = try std.fmt.allocPrint(a, "{s}.{s}", .{ @tagName(profile), @tagName(cut) });
    defer a.free(label);
    try launchWithHandoff(exe, tmp.dir, label, handoff);

    var recovered = if (handoff) |held|
        try adoptHandoff(tmp.dir, held.ticket(), held.file())
    else
        try restoreCertified(tmp.dir);
    defer recovered.close();
    try expectCertifiedPrefix(&recovered);
    const fixture = Fixture.init();
    try verifyRetry(&recovered, &fixture, cut.published(), prefix_generation, 1);
    try expectCertifiedPrefix(&recovered);
}

const reconfigured_control_leaf = "reconfigured-process-control";
const reconfigured_data_leaf = "reconfigured-process-data";
const reconfigured_data_config: tx.Config = .{
    .scope = .{ .store_id = @splat(21), .tenant_id = scope.tenant_id, .domain_id = scope.domain_id },
    .authority = config.authority,
    .epoch = config.epoch,
    .max_replies = config.max_replies,
};
const reconfigured_cluster: t.Id = @splat(22);

fn reconfiguredVoter(id: u8) majority.Voter {
    return .{ .id = @splat(id), .device = @splat(id + 10), .parent = @splat(id + 20), .tier_zero = true, .enrolled = true };
}

const old_voters = [_]majority.Voter{ reconfiguredVoter(1), reconfiguredVoter(2), reconfiguredVoter(3) };
const new_voters = [_]majority.Voter{ reconfiguredVoter(4), reconfiguredVoter(5), reconfiguredVoter(6) };
const old_roster: majority.Configuration = .{ .revision = 1, .current = &old_voters };
const joint_roster: majority.Configuration = .{ .revision = 2, .current = &old_voters, .joint = &new_voters };
const new_roster: majority.Configuration = .{ .revision = 3, .current = &new_voters };

fn initialBarrier(parent: std.Io.Dir) !projection.Entry {
    var data = try tx.open(a, io, parent, reconfigured_data_leaf, reconfigured_data_config);
    defer data.close();
    return firstBarrier(data.directory.slot);
}

fn firstBarrier(slot: slots.Slot) !projection.Entry {
    return .{
        .cluster = reconfigured_cluster,
        .configuration = try old_roster.digest(),
        .term = 1,
        .leader = old_voters[0].id,
        .index = 1,
        .slot = slot,
        .kind = .barrier,
    };
}

fn applicationIdentity(genesis: slots.Slot) tx.writer.Identity {
    return .{
        .scope = genesis.scope,
        .epoch = genesis.epoch,
        .genesis = genesis.descriptor,
        .authority = reconfigured_data_config.authority,
        .max_replies = reconfigured_data_config.max_replies,
    };
}

const Reconfigured = struct {
    items: [4]projection.CertifiedEntry = undefined,
    ballots: [3][4]majority.Vote = undefined,
    live: ?t.Hash = null,

    fn init(self: *Reconfigured, parent: std.Io.Dir) !void {
        var entry = try initialBarrier(parent);
        self.items[0] = .{ .entry = entry, .configuration = old_roster };

        const kinds = [_]projection.Kind{ .joint, .finish, .barrier };
        const configurations = [_]majority.Configuration{ old_roster, joint_roster, new_roster };
        const successors = [_]?majority.Configuration{ joint_roster, new_roster, null };
        const joint_voters = old_voters[0..2].* ++ new_voters[0..2].*;
        const electorates = [_][]const majority.Voter{ &joint_voters, &joint_voters, new_voters[0..2] };
        for (self.items[1..], &self.ballots, kinds, configurations, successors, electorates) |*item, *ballots, kind, roster, after, voters| {
            entry.previous = try entry.address();
            entry.index += 1;
            entry.kind = kind;
            entry.configuration = try roster.digest();
            entry.next = if (after) |next| try next.digest() else null;
            if (kind == .barrier) {
                entry.term += 1;
                entry.leader = new_voters[0].id;
            }
            const claim = try entry.claim();
            for (voters, ballots[0..voters.len]) |member, *vote| vote.* = .{ .voter = member.id, .claim = claim };
            item.* = .{ .entry = entry, .configuration = roster, .after = after, .proofs = ballots[0..voters.len] };
        }
        self.live = try entry.address();
    }

    fn certified(context: *anyopaque, claim: majority.Claim, proofs: []const majority.Vote) bool {
        const self: *const Reconfigured = @ptrCast(@alignCast(context));
        if (claim.index < 2 or claim.index > self.items.len) return false;
        const approved = self.items[claim.index - 1].proofs;
        if (!std.meta.eql(claim, approved[0].claim) or proofs.len != approved.len) return false;
        for (proofs, approved) |actual, expected| if (!std.meta.eql(actual, expected)) return false;
        return true;
    }

    fn current(context: *anyopaque, address: t.Hash) bool {
        const self: *const Reconfigured = @ptrCast(@alignCast(context));
        return std.meta.eql(self.live, @as(?t.Hash, address));
    }

    fn journal(self: *Reconfigured, control: *tx.Store) projection.Journal {
        const genesis = self.items[0].entry.slot;
        return .{
            .store = control,
            .access = access,
            .cluster = reconfigured_cluster,
            .identity = applicationIdentity(genesis),
            .initial = self.items[0].entry.configuration,
            .policy = .{ .context = self, .certified = certified, .current = current },
        };
    }
};

const ReconfiguredCut = enum {
    joint_durable,
    finish_durable,
    tip_unpublished,
    tip_durable,
    retirement_durable,

    fn controlConfig(self: ReconfiguredCut) tx.Config {
        var control_config = config;
        if (self == .retirement_durable) control_config.max_replies = 3;
        return control_config;
    }

    fn publication(self: ReconfiguredCut) usize {
        return switch (self) {
            .joint_durable => 2,
            .finish_durable => 3,
            .tip_unpublished, .tip_durable, .retirement_durable => 4,
        };
    }

    fn durableGeneration(self: ReconfiguredCut) usize {
        return self.publication() - @as(usize, @intFromBool(self == .tip_unpublished));
    }

    fn retiredThrough(self: ReconfiguredCut) usize {
        return if (self == .retirement_durable) 3 else 0;
    }
};

const ReconfiguredFault = struct {
    label: []const u8,
    cut: ReconfiguredCut,
    visits: usize = 0,

    fn inject(context: *anyopaque, step: slots.Step) !void {
        const self: *ReconfiguredFault = @ptrCast(@alignCast(context));
        const selected: slots.Step = if (self.cut == .tip_unpublished) .file_sync else .directory_sync;
        if (step != selected) return;
        self.visits += 1;
        if (self.visits == self.cut.publication()) try killAt(self.label);
    }
};

fn reconfiguredChild(label: []const u8) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    const cut = std.meta.stringToEnum(ReconfiguredCut, label["reconfigured.".len..]) orelse return error.InvalidTestCut;

    var fixture: Reconfigured = .{};
    try fixture.init(dir);
    var control = try tx.open(a, io, dir, reconfigured_control_leaf, cut.controlConfig());
    defer control.close();
    var journal = fixture.journal(&control);
    journal.recycle_replies = cut == .retirement_durable;
    var fault: ReconfiguredFault = .{ .label = label, .cut = cut };
    control.hook = .{ .context = &fault, .visit = ReconfiguredFault.inject };
    _ = try journal.applyReconfigured(null, &fixture.items);
    return error.MissedTestCut;
}

fn exerciseReconfigured(exe: []const u8, cut: ReconfiguredCut) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, reconfigured_data_leaf, reconfigured_data_config, &.{});
    const control_config = cut.controlConfig();
    try tx.create(a, io, tmp.dir, reconfigured_control_leaf, control_config, &.{});
    const label = try std.fmt.allocPrint(a, "reconfigured.{s}", .{@tagName(cut)});
    defer a.free(label);
    try launch(exe, tmp.dir, label);

    var fixture: Reconfigured = .{};
    try fixture.init(tmp.dir);
    const recycle = cut == .retirement_durable;
    const retirement_publications: usize = @intFromBool(recycle);
    const installed = cut.durableGeneration() - retirement_publications;
    const expected = fixture.items[installed - 1].entry;
    const tip = fixture.items[fixture.items.len - 1].entry;
    {
        var control = try tx.open(a, io, tmp.dir, reconfigured_control_leaf, control_config);
        defer control.close();
        var journal = fixture.journal(&control);
        journal.recycle_replies = recycle;
        const follower = journal.follower();
        const recovered_slot = control.directory.slot;
        try std.testing.expectEqual(cut.durableGeneration(), recovered_slot.generation);
        try std.testing.expectEqualDeep(@as(?projection.Entry, expected), try journal.current());
        try std.testing.expectEqualDeep(r.Client{ .last = installed, .floor = cut.retiredThrough() }, try control.clientWindow(access));

        const live = fixture.live;
        if (installed < fixture.items.len) {
            try std.testing.expectError(error.UnconfirmedPrefix, follower.current(follower.context, journal.identity));
        }
        fixture.live = null;
        try std.testing.expectError(error.UnconfirmedPrefix, journal.applyReconfigured(null, &fixture.items));
        try std.testing.expectEqualDeep(recovered_slot, control.directory.slot);
        fixture.live = live;
        try std.testing.expectEqual(fixture.items.len - installed, try journal.applyReconfigured(null, &fixture.items));
        try std.testing.expectEqualDeep(@as(?projection.Entry, tip), try journal.current());
    }

    var control = try tx.open(a, io, tmp.dir, reconfigured_control_leaf, control_config);
    defer control.close();
    var journal = fixture.journal(&control);
    journal.recycle_replies = recycle;
    const follower = journal.follower();
    const completed_slot = control.directory.slot;
    try std.testing.expectEqual(fixture.items.len + retirement_publications, completed_slot.generation);
    try std.testing.expectEqualDeep(r.Client{ .last = fixture.items.len, .floor = cut.retiredThrough() }, try control.clientWindow(access));
    try std.testing.expectEqualDeep(@as(?projection.Entry, tip), try journal.current());
    try std.testing.expectEqualDeep(tip.slot, try follower.current(follower.context, journal.identity));
    try std.testing.expectEqual(0, try journal.applyReconfigured(null, &fixture.items));
    try std.testing.expectError(error.UnconfirmedPrefix, journal.applyReconfigured(null, fixture.items[0..2]));
    try std.testing.expectEqualDeep(completed_slot, control.directory.slot);
}

const voter_leaf = "voter-process-control";
const local_voter = old_voters[2].id;

const VoterAction = enum {
    vote,
    append,

    fn apply(self: VoterAction, journal: replica_log.Replica, before: replica_log.Head, entry: projection.Entry) !replica_log.Head {
        return switch (self) {
            .vote => journal.vote(before, entry.leader, null),
            .append => journal.append(before, entry),
        };
    }
};

fn allowLocalVoter(context: *anyopaque, attempt: replica_log.Check) bool {
    const first: *const projection.Entry = @ptrCast(@alignCast(context));
    return std.meta.eql(first.cluster, attempt.cluster) and std.meta.eql(local_voter, attempt.voter) and
        std.meta.eql(first.configuration, attempt.configuration);
}

fn localVoter(control: *tx.Store, first: *projection.Entry) replica_log.Replica {
    var voter_access = access;
    voter_access.client = local_voter;
    return .{
        .store = control,
        .access = voter_access,
        .cluster = first.cluster,
        .identity = applicationIdentity(first.slot),
        .configuration = old_roster,
        .policy = .{ .context = first, .allow = allowLocalVoter },
    };
}

fn voterChild(label: []const u8) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    var names = std.mem.splitScalar(u8, label["voter.".len..], '.');
    const action = std.meta.stringToEnum(VoterAction, names.next() orelse return error.InvalidTestCut) orelse return error.InvalidTestCut;
    const cut = std.meta.stringToEnum(Case, names.rest()) orelse return error.InvalidTestCut;

    var first = try initialBarrier(dir);
    var control = try tx.open(a, io, dir, voter_leaf, config);
    defer control.close();
    const journal = localVoter(&control, &first);
    const before = try journal.current();
    var fault: PublicationCut = .{ .label = label, .cut = cut };
    if (cut != .after_commit) control.hook = .{ .context = &fault, .visit = PublicationCut.inject };
    _ = try action.apply(journal, before, first);
    if (cut != .after_commit) return error.MissedTestCut;
    try killAt(label);
}

fn exerciseVoter(exe: []const u8, action: VoterAction, cut: Case) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, reconfigured_data_leaf, reconfigured_data_config, &.{});
    try tx.create(a, io, tmp.dir, voter_leaf, config, &.{});
    var first = try initialBarrier(tmp.dir);
    var term: replica_log.Head = undefined;
    var before: replica_log.Head = undefined;
    {
        var control = try tx.open(a, io, tmp.dir, voter_leaf, config);
        defer control.close();
        const journal = localVoter(&control, &first);
        term = try journal.observe(try journal.current(), first.term);
        before = if (action == .append) try journal.vote(term, first.leader, null) else term;
    }
    const label = try std.fmt.allocPrint(a, "voter.{s}.{s}", .{ @tagName(action), @tagName(cut) });
    defer a.free(label);
    try launch(exe, tmp.dir, label);

    var elected: replica_log.Head = undefined;
    var accepted: replica_log.Head = undefined;
    var tip: replica_log.Head = undefined;
    var next_barrier = first;
    next_barrier.index += 1;
    next_barrier.term += 1;
    next_barrier.leader = old_voters[1].id;
    next_barrier.previous = try first.address();
    {
        var control = try tx.open(a, io, tmp.dir, voter_leaf, config);
        defer control.close();
        const journal = localVoter(&control, &first);
        const recovered_slot = control.directory.slot;
        const recovered = try journal.current();
        const revision = before.revision + @intFromBool(cut.published());
        try std.testing.expectEqual(revision, recovered.revision);
        try std.testing.expectEqual(revision, recovered_slot.generation);
        try std.testing.expectEqualDeep(r.Client{ .last = revision, .floor = 0 }, try control.clientWindow(journal.access));
        const recovered_entry: ?projection.Entry = if (action == .append and cut.published()) first else null;
        try std.testing.expectEqualDeep(recovered_entry, try journal.at(first.index));
        if (cut.published()) {
            try std.testing.expectEqual(first.term, recovered.term);
            try std.testing.expectEqual(@as(?t.Id, first.leader), recovered.leader);
            try std.testing.expectEqualDeep(recovered_entry, recovered.last);
        } else {
            try std.testing.expectEqualDeep(before, recovered);
        }

        const retried = try action.apply(journal, before, first);
        try std.testing.expectEqual(before.revision + 1, retried.revision);
        try std.testing.expectEqual(retried.revision, control.directory.slot.generation);
        if (cut.published()) {
            try std.testing.expectEqualDeep(recovered, retried);
            try std.testing.expectEqualDeep(recovered_slot, control.directory.slot);
        }
        elected = if (action == .vote) retried else before;
        accepted = if (action == .append) retried else try journal.append(elected, first);
        const observed = try journal.observe(accepted, next_barrier.term);
        const reelected = try journal.vote(observed, next_barrier.leader, first);
        tip = try journal.append(reelected, next_barrier);
    }

    var control = try tx.open(a, io, tmp.dir, voter_leaf, config);
    defer control.close();
    const journal = localVoter(&control, &first);
    const final_slot = control.directory.slot;
    try std.testing.expectEqualDeep(tip, try journal.current());
    try std.testing.expectEqualDeep(@as(?projection.Entry, first), try journal.at(first.index));
    try std.testing.expectEqualDeep(@as(?projection.Entry, next_barrier), try journal.at(next_barrier.index));
    try std.testing.expectEqualDeep(elected, try journal.vote(term, first.leader, null));
    try std.testing.expectEqualDeep(accepted, try journal.append(elected, first));
    try std.testing.expectEqualDeep(tip, try journal.current());
    try std.testing.expectEqualDeep(final_slot, control.directory.slot);
    try std.testing.expectEqualDeep(r.Client{ .last = tip.revision, .floor = 0 }, try control.clientWindow(journal.access));
}

const repair = @import("storage/repair.zig");
const evidence = "damaged before repair";
const repair_seed = "independent-test-copy";

const Host = struct {
    target: repair.Target,
    step: repair.Step,

    fn allow(ctx: *anyopaque, target: repair.Target) bool {
        const self: *Host = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.target, target);
    }

    fn inject(ctx: *anyopaque, step: repair.Step) !void {
        const self: *Host = @ptrCast(@alignCast(ctx));
        if (self.step != step) return;
        try std.Io.File.stdout().writeStreamingAll(io, "repair.");
        try std.Io.File.stdout().writeStreamingAll(io, @tagName(step));
        try std.posix.raise(.KILL);
        return error.SigkillDidNotTerminate;
    }
    fn policy(self: *Host) repair.Policy {
        return .{ .context = self, .allow = allow };
    }
};

fn repairChild(label: []const u8) !void {
    const dir = std.Io.Dir.cwd();
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    try verifyMarker(dir, std.mem.span(token));
    const step = std.meta.stringToEnum(repair.Step, label["repair.".len..]) orelse return error.InvalidTestCut;
    const seed = try dir.readFileAlloc(io, repair_seed, a, .limited(64 << 10));
    defer a.free(seed);
    if (seed.len < 103) return error.InvalidTestSeed;
    const bytes = seed[103..];
    var host: Host = .{ .step = step, .target = .{
        .slot = .{ .scope = scope, .epoch = config.epoch, .generation = 1, .descriptor = seed[0..34].*, .previous = seed[34..68].* },
        .address = seed[68..102].*,
        .length = bytes.len,
        .copy_revision = 2,
        .kind = switch (seed[102]) {
            @intFromEnum(repair.Kind.blob) => .blob,
            @intFromEnum(repair.Kind.page) => .page,
            @intFromEnum(repair.Kind.request) => .request,
            else => return error.InvalidTestSeed,
        },
    } };
    _ = try repair.restore(a, io, dir, leaf, config, host.target, bytes, host.policy(), .{ .hook = .{ .context = &host, .visit = Host.inject } });
    return error.MissedTestCut;
}

fn exerciseRepair(exe: []const u8, kind: repair.Kind, step: repair.Step) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = Fixture.init();
    try tx.create(a, io, tmp.dir, leaf, config, &.{.{ .resource = resource, .id = parent_id, .maximum = initial }});
    var host: Host = undefined;
    const bytes = blk: {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        try fixture.stage(&store);
        (try store.commit(access, fixture.request())).deinit(a);
        const hash = switch (kind) {
            .blob => fixture.pins[0].root,
            .page => store.head.roots[@intFromEnum(r.Table.keys)].?,
            .request => store.head.request.?,
            else => unreachable,
        };
        const raw = try store.directory.data.get(a, hash, null);
        host = .{ .step = step, .target = .{ .slot = store.directory.slot, .address = hash, .kind = kind, .length = raw.len, .copy_revision = 2 } };
        break :blk raw;
    };
    defer a.free(bytes);
    const target = host.target;
    const header = target.slot.descriptor ++ target.slot.previous.? ++ target.address ++ [_]u8{@intFromEnum(kind)};
    {
        const seed = try tmp.dir.createFile(io, repair_seed, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer seed.close(io);
        try seed.writePositionalAll(io, &header, 0);
        try seed.writePositionalAll(io, bytes, header.len);
    }
    const name = arena.hexName(target.address);
    const path = leaf.* ++ "/arena/".* ++ name[4..6].*;
    const shard = try tmp.dir.openDir(io, &path, .{ .iterate = true });
    defer shard.close(io);
    try shard.writeFile(io, .{ .sub_path = &name, .data = evidence });
    try std.testing.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));
    var buf: [48]u8 = undefined;
    try launch(exe, tmp.dir, try std.fmt.bufPrint(&buf, "repair.{s}", .{@tagName(step)}));
    var it = shard.iterate();
    var preserved: usize = 0;
    while (try it.next(io)) |entry| {
        if (!std.mem.startsWith(u8, entry.name, ".repair-q-")) continue;
        const old = try shard.readFileAlloc(io, entry.name, a, .limited(128));
        defer a.free(old);
        try std.testing.expectEqualStrings(evidence, old);
        preserved += 1;
    }
    try std.testing.expectEqual(1, preserved);
    const published = switch (step) {
        .preserved, .staged, .verified, .file_sync => false,
        .rename, .directory_sync, .checked => true,
    };
    if (published) {
        var checked = try tx.open(a, io, tmp.dir, leaf, config);
        defer checked.close();
        try expectCut(&checked, &fixture, true);
    } else {
        try std.testing.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));
    }
    const result = try repair.restore(a, io, tmp.dir, leaf, config, target, bytes, host.policy(), .{});
    try std.testing.expectEqual(if (published) repair.Result.intact else repair.Result.damaged, result);
    var recovered = try tx.open(a, io, tmp.dir, leaf, config);
    defer recovered.close();
    try std.testing.expectEqual(target.slot, recovered.directory.slot);
    const retry = try recovered.commit(access, fixture.request());
    defer retry.deinit(a);
    try std.testing.expect(retry.replayed);
    try expectCut(&recovered, &fixture, true);
}

const witness = @import("storage/writer_witness.zig");
const witness_leaf = "separate-witness";
const other: tx.Config = .{ .scope = .{ .store_id = @splat(21), .tenant_id = @splat(22), .domain_id = @splat(23) }, .epoch = 1, .authority = @splat(26), .max_replies = 16 };
const registrar: tx.Access = .{ .scope = other.scope, .epoch = other.epoch, .authority = other.authority, .client = @splat(27), .read = true, .write = true, .maintain = true };

const Permit = struct {
    displaced: ?t.Id = null,

    fn allow(ctx: *anyopaque, attempt: witness.Attempt) bool {
        const self: *Permit = @ptrCast(@alignCast(ctx));
        if (attempt.operation == .acquire and attempt.previous_life != null) return std.meta.eql(attempt.previous_life, self.displaced);
        return true;
    }
    fn bind(self: *Permit, ledger: *tx.Store, cut: tx.writer.Identity) !witness.Witness {
        return witness.Witness.init(ledger, registrar, cut, .{ .context = self, .allow = allow });
    }
};

const Boundary = struct {
    label: []const u8,

    fn interrupt(ctx: *anyopaque, step: slots.Step) !void {
        const self: *Boundary = @ptrCast(@alignCast(ctx));
        const suffix = std.mem.lastIndexOfScalar(u8, self.label, '.') orelse return error.InvalidTestCut;
        if (!std.mem.eql(u8, self.label[suffix + 1 ..], @tagName(step))) return;
        try std.Io.File.stdout().writeStreamingAll(io, self.label);
        try std.posix.raise(.KILL);
        return error.SigkillDidNotTerminate;
    }
};

fn writerChild(label: []const u8) !void {
    const dir = std.Io.Dir.cwd();
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    try verifyMarker(dir, std.mem.span(token));
    const local = try tx.inspectProtected(a, io, dir, leaf, config);
    var ledger = try tx.open(a, io, dir, witness_leaf, other);
    defer ledger.close();
    var policy: Permit = .{};
    var authority = try policy.bind(&ledger, local.identity);
    var online = config;
    online.writer = authority.authority();
    var home = try tx.open(a, io, dir, leaf, online);
    defer home.close();
    var boundary: Boundary = .{ .label = label };
    const target = if (std.mem.startsWith(u8, label, "writer.authority.")) &ledger else &home;
    target.hook = .{ .context = &boundary, .visit = Boundary.interrupt };
    const fixture = Fixture.init();
    (try home.commit(access, fixture.request())).deinit(a);
    return error.MissedTestCut;
}

fn exerciseWriter(exe: []const u8, at_authority: bool, step: slots.Step) !void {
    const e = std.testing;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = Fixture.init();
    try tx.createProtected(a, io, tmp.dir, leaf, config, &.{.{ .resource = resource, .id = parent_id, .maximum = initial }});
    const initial_cut = try tx.inspectProtected(a, io, tmp.dir, leaf, config);
    try tx.create(a, io, tmp.dir, witness_leaf, other, &.{});
    var policy: Permit = .{};
    {
        var ledger = try tx.open(a, io, tmp.dir, witness_leaf, other);
        defer ledger.close();
        var authority = try policy.bind(&ledger, initial_cut.identity);
        try authority.enroll();
        var online = config;
        online.writer = authority.authority();
        var home = try tx.open(a, io, tmp.dir, leaf, online);
        defer home.close();
        try fixture.stage(&home);
    }
    var buf: [64]u8 = undefined;
    try launch(exe, tmp.dir, try std.fmt.bufPrint(&buf, "writer.{s}.{s}", .{ if (at_authority) "authority" else "data", @tagName(step) }));
    const after = step == .rename or step == .directory_sync;
    const committed = !at_authority or after;
    const disk = try tx.inspectProtected(a, io, tmp.dir, leaf, config);
    try e.expectEqual(@as(u64, @intFromBool(!at_authority and after)), disk.slot.generation);
    var ledger = try tx.open(a, io, tmp.dir, witness_leaf, other);
    defer ledger.close();
    var authority = try policy.bind(&ledger, initial_cut.identity);
    var online = config;
    const gate = authority.authority();
    online.writer = gate;
    const certified = try gate.current(gate.context, initial_cut.identity);
    try e.expectEqual(@as(u64, @intFromBool(committed)), certified.generation);
    // Loss of the process did not durably release its writer assignment.
    // The test supervisor independently observed death of this exact child.
    try e.expectError(error.AccessDenied, tx.open(a, io, tmp.dir, leaf, online));
    const assignment = try authority.history(4);
    try e.expectEqual(.acquire, assignment.attempt.operation);
    policy.displaced = assignment.owner orelse return error.MissingOwner;
    var restarted = try tx.open(a, io, tmp.dir, leaf, online);
    defer restarted.close();
    try expectCut(&restarted, &fixture, committed);
    const retry = try restarted.commit(access, fixture.request());
    defer retry.deinit(a);
    try e.expectEqual(committed, retry.replayed);
    const repeat = try restarted.commit(access, fixture.request());
    defer repeat.deinit(a);
    try e.expect(repeat.replayed);
    try e.expectEqualSlices(u8, retry.bytes, repeat.bytes);
    try expectCut(&restarted, &fixture, true);
    try e.expectEqual(1, (try gate.current(gate.context, initial_cut.identity)).generation);
}

// Synthetic provider attestations. Each child owns a real private control
// directory. No process in this fixture provisions, exports or retires a key.
const rotation = @import("storage/rotation_journal.zig");
const rotation_phases = [_]rotation.Phase{ .staged, .verified, .promoted, .retired };
const proof: rotation.Evidence = .{ .source = @splat(1), .source_domain = @splat(2), .reader = @splat(3), .reader_domain = @splat(4), .receipt = @splat(5) };

const RotationHost = struct {
    label: []const u8,
    step: slots.Step,
    manifest: t.Digest,

    fn allow(ctx: *anyopaque, req: rotation.Check) bool {
        const self: *RotationHost = @ptrCast(@alignCast(ctx));
        return std.meta.eql(req.plan, self.manifest) and req.scope.eql(scope) and
            (req.evidence == null or std.meta.eql(req.evidence.?, proof));
    }
    fn verify(_: *anyopaque, req: rotation.Check, item: rotation.Item) !void {
        if (req.evidence == null or !std.meta.eql(item.before, item.after)) return error.InvalidEvidence;
    }
    fn hook(ctx: *anyopaque, at: slots.Step) !void {
        const self: *RotationHost = @ptrCast(@alignCast(ctx));
        if (self.step != at) return;
        try std.Io.File.stdout().writeStreamingAll(io, self.label);
        try std.posix.raise(.KILL);
        return error.SigkillDidNotTerminate;
    }
    fn bind(self: *RotationHost, store: *tx.Store) rotation.Journal {
        return .{ .store = store, .access = access, .authority = .{ .context = self, .allow = allow, .verify = verify } };
    }
};

fn rotationPlan(items: *[2]rotation.Item) rotation.Plan {
    const obj = @import("security/sealed_object.zig").Object{
        .scope = scope,
        .root = arena.blake3Multihash("root"),
        .generation = 1,
        .kind = .file,
        .class = .private,
        .representation = @splat(15),
        .key = .{ .id = @splat(16), .version = 1 },
        .part_size = 4096,
        .length = 1,
    };
    const h = arena.blake3Multihash("cipher");
    for (items, 0..) |*item, i| item.* = .{
        .id = @splat(@intCast(i + 1)),
        .backup = i == 1,
        .before = obj,
        .after = obj,
        .prior_ciphertext = h,
        .next_ciphertext = h,
    };
    return .{ .scope = scope, .id = @splat(10), .revision = 1, .policy = @splat(11), .from_wrapper = .{ .id = @splat(12), .version = 1 }, .to_wrapper = .{ .id = @splat(12), .version = 2 }, .compromised = false, .items = items };
}

fn advanceRotation(journal: rotation.Journal, plan: rotation.Plan, phase: rotation.Phase, before: rotation.Tip) !tx.Result {
    return journal.advance(@intFromEnum(phase), plan, .{ .prior = before, .phase = phase, .evidence = if (phase == .staged) null else proof });
}

fn rotationChild(label: []const u8) !void {
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(std.c.getenv(child_token_env) orelse return error.MissingTestMarker));
    var fields = std.mem.splitScalar(u8, label["rotation.".len..], '.');
    const phase = std.meta.stringToEnum(rotation.Phase, fields.next() orelse return error.InvalidTestCut) orelse return error.InvalidTestCut;
    const step = std.meta.stringToEnum(slots.Step, fields.next() orelse return error.InvalidTestCut) orelse return error.InvalidTestCut;
    var items: [2]rotation.Item = undefined;
    const plan = rotationPlan(&items);
    var host = RotationHost{ .label = label, .step = step, .manifest = try plan.digest() };
    var store = try tx.open(a, io, dir, leaf, config);
    defer store.close();
    const journal = host.bind(&store);
    store.hook = .{ .context = &host, .visit = RotationHost.hook };
    _ = try advanceRotation(journal, plan, phase, try journal.tip(plan.id));
    return error.CutNotReached;
}

// BEGIN VECTORS
const rotation_outcomes =
    \\rotation.staged.write 0 0
    \\rotation.staged.file_sync 0 0
    \\rotation.staged.rename 1 1
    \\rotation.staged.directory_sync 1 1
    \\rotation.verified.write 1 1
    \\rotation.verified.file_sync 1 1
    \\rotation.verified.rename 2 1
    \\rotation.verified.directory_sync 2 1
    \\rotation.promoted.write 2 1
    \\rotation.promoted.file_sync 2 1
    \\rotation.promoted.rename 3 2
    \\rotation.promoted.directory_sync 3 2
    \\rotation.retired.write 3 2
    \\rotation.retired.file_sync 3 2
    \\rotation.retired.rename 4 2
    \\rotation.retired.directory_sync 4 2
;
// END VECTORS

fn exerciseRotation(exe: []const u8, phase: rotation.Phase, step: slots.Step) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var buf: [96]u8 = undefined;
    const label = try std.fmt.bufPrint(&buf, "rotation.{s}.{s}", .{ @tagName(phase), @tagName(step) });
    var items: [2]rotation.Item = undefined;
    const plan = rotationPlan(&items);
    var host = RotationHost{ .label = label, .step = step, .manifest = try plan.digest() };
    var prior: rotation.Tip = .{};
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const journal = host.bind(&store);
        for (rotation_phases) |earlier| {
            if (earlier == phase) break;
            (try advanceRotation(journal, plan, earlier, prior)).deinit(a);
            prior = try journal.tip(plan.id);
        }
    }
    try launch(exe, tmp.dir, label);
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    const journal = host.bind(&store);
    const recovered = try journal.tip(plan.id);
    const committed = step == .rename or step == .directory_sync;
    try std.testing.expectEqual(prior.generation + @as(u64, @intFromBool(committed)), recovered.generation);
    var version: u64 = 0;
    if (recovered.address != null) {
        const selected = try journal.restore(plan.id, recovered, proof);
        version = selected.version;
        try std.testing.expectEqual(if (recovered.generation >= 3) plan.to_wrapper else plan.from_wrapper, selected);
    }
    var observation: [128]u8 = undefined;
    const observed = try std.fmt.bufPrint(&observation, "{s} {d} {d}", .{ label, recovered.generation, version });
    var predictions = std.mem.tokenizeScalar(u8, rotation_outcomes, '\n');
    while (predictions.next()) |predicted| {
        if (std.mem.eql(u8, predicted, observed)) break;
    } else return error.UnpredictedCut;
    const replay = try advanceRotation(journal, plan, phase, prior);
    defer replay.deinit(a);
    try std.testing.expectEqual(committed, replay.replayed);
    const now = try journal.tip(plan.id);
    try std.testing.expectEqual(prior.generation + 1, now.generation);
    try std.testing.expectEqual(if (now.generation >= 3) plan.to_wrapper else plan.from_wrapper, try journal.restore(plan.id, now, proof));
}

const gc = @import("storage/collection.zig");
const gc_record = @import("storage/collection_record.zig");
const gc_file = @import("storage/collection_file.zig");
const Survivors = @import("storage/collection_survivors.zig").Fixture;
const collect_config = blk: {
    var c = config;
    c.collection_enabled = true;
    break :blk c;
};
const candidate_bytes = "unreferenced transfer with verified survivors";
const collect_seed = "independent-collection-ticket";

fn removal(descriptor: t.Hash) gc.Request {
    return .{
        .slot = .{ .scope = scope, .epoch = config.epoch, .generation = 0, .descriptor = descriptor, .previous = null },
        .candidate = .{ .address = arena.blake3Multihash(candidate_bytes), .length = candidate_bytes.len },
        .leaving = @splat(1),
        .copy_revision = 2,
        .tombstone_floor = 1,
        .external_pins = @splat(9),
    };
}

const Collector = struct {
    q: gc.Request,
    step: gc.Step,

    fn allow(ctx: *anyopaque, q: gc.Request, _: *const gc.Proof) bool {
        const self: *Collector = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.q, q);
    }
    fn policy(self: *Collector) gc.Policy {
        return .{ .context = self, .allow = allow };
    }
    fn interrupt(ctx: *anyopaque, step: gc.Step) !void {
        const self: *Collector = @ptrCast(@alignCast(ctx));
        if (step != self.step) return;
        try std.Io.File.stdout().writeStreamingAll(io, "collect.");
        try std.Io.File.stdout().writeStreamingAll(io, @tagName(step));
        try std.posix.raise(.KILL);
        return error.SigkillDidNotTerminate;
    }
};

fn collectChild(label: []const u8) !void {
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(std.c.getenv(child_token_env) orelse return error.MissingTestMarker));
    const step = std.meta.stringToEnum(gc.Step, label["collect.".len..]) orelse return error.InvalidTestCut;
    const seed = try dir.readFileAlloc(io, collect_seed, a, .limited(123));
    defer a.free(seed);
    if (seed.len != 122) return error.InvalidTestSeed;
    const q = removal(seed[0..34].*);
    var host: Collector = .{ .q = q, .step = step };
    var fixture = try Survivors.init(q.candidate.address, q.candidate.length, scope);
    _ = try gc.apply(a, io, dir, leaf, collect_config, q, gc.Ticket.decode(seed[34..122]), &try fixture.proof(), host.policy(), .{ .hook = .{ .context = &host, .visit = Collector.interrupt } });
    return error.MissedTestCut;
}

// BEGIN COLLECTION VECTORS
const collection_outcomes =
    \\0 1 1 1 0
    \\1 2 1 1 0
    \\2 2 1 1 0
    \\3 2 1 1 0
    \\4 2 0 0 0
    \\5 2 0 0 0
    \\6 2 0 0 0
    \\7 3 0 0 1
    \\8 3 0 0 1
;
// END COLLECTION VECTORS

fn exerciseCollection(exe: []const u8, step: gc.Step) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, collect_config, &.{});
    const q = blk: {
        var store = try tx.open(a, io, tmp.dir, leaf, collect_config);
        defer store.close();
        const q = removal(store.directory.slot.descriptor);
        try std.testing.expectEqual(q.candidate.address, try store.stage(access, candidate_bytes));
        break :blk q;
    };
    var host: Collector = .{ .q = q, .step = step };
    var fixture = try Survivors.init(q.candidate.address, q.candidate.length, scope);
    const credentials = try fixture.proof();
    const ticket = try gc.offer(a, io, tmp.dir, leaf, collect_config, q, &credentials, host.policy(), .{});
    const seed = q.slot.descriptor ++ ticket.encode();
    try tmp.dir.writeFile(io, .{ .sub_path = collect_seed, .data = &seed, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
    var buf: [128]u8 = undefined;
    try launch(exe, tmp.dir, try std.fmt.bufPrint(&buf, "collect.{s}", .{@tagName(step)}));
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    const data = try dir.openDir(io, "arena", .{});
    defer data.close(io);
    const record = try gc_record.load(io, dir) orelse return error.MissingDecision;
    try std.testing.expectEqual(ticket.digest, record.digest);
    const present = try gc_file.inspect(io, data, q.candidate) != null;
    if (record.phase == .decided) try std.testing.expectError(error.CollectionPending, tx.open(a, io, tmp.dir, leaf, collect_config));
    const result = try gc.apply(a, io, tmp.dir, leaf, collect_config, q, ticket, &credentials, host.policy(), .{});
    try std.testing.expect(result.removed_bytes == 0 or result.removed_bytes == candidate_bytes.len);
    const row = try std.fmt.bufPrint(&buf, "{d} {d} {d} {d} {d}", .{ @intFromEnum(step), @intFromEnum(record.phase), @intFromBool(present), @intFromBool(result.removed_bytes != 0), @intFromBool(result.replayed) });
    var predictions = std.mem.tokenizeScalar(u8, collection_outcomes, '\n');
    while (predictions.next()) |expected| {
        if (std.mem.eql(u8, expected, row)) break;
    } else return error.UnpredictedCut;
    try std.testing.expectEqual(gc.Result{ .replayed = true, .removed_bytes = 0 }, try gc.apply(a, io, tmp.dir, leaf, collect_config, q, ticket, &credentials, host.policy(), .{}));
    try std.testing.expect(try gc_file.inspect(io, data, q.candidate) == null);
    var store = try tx.open(a, io, tmp.dir, leaf, collect_config);
    defer store.close();
    try std.testing.expectEqual(q.slot, store.directory.slot);
}

const capacity = tx.space;
const capacity_faults = @import("storage/grove_fault_io.zig");
const capacity_rlo = @import("storage/large_object.zig");
const capacity_unit = 4096;
const capacity_floors: capacity.Floors = .{
    .recovery = .{ .allocation_bytes = 2 * capacity_unit, .files = 2, .directories = 1 },
    .grant = .{ .allocation_bytes = 3 * capacity_unit, .files = 3, .directories = 2 },
    .intent = .{ .allocation_bytes = 4 * capacity_unit, .files = 4, .directories = 3 },
    .part = .{ .allocation_bytes = 5 * capacity_unit, .files = 5, .directories = 4 },
    .pin = .{ .allocation_bytes = 6 * capacity_unit, .files = 6, .directories = 5 },
};
const ample_capacity: capacity.Cost = .{ .allocation_bytes = 64 << 20, .files = 2048, .directories = 512 };
const prior_debt: capacity.Debt = .{ .grants = 1, .intents = 0, .unbound_parts = 0, .reader_pins = 0 };
const successor_debt: capacity.Debt = .{ .grants = 3, .intents = 0, .unbound_parts = 0, .reader_pins = 1 };

const CapacityCut = enum {
    admitted,
    partial_batch,
    write,
    file_sync,
    rename,
    directory_sync,
    after_commit,

    fn published(self: CapacityCut) bool {
        return switch (self) {
            .rename, .directory_sync, .after_commit => true,
            else => false,
        };
    }

    fn label(self: CapacityCut) []const u8 {
        return switch (self) {
            inline else => |cut| "capacity." ++ @tagName(cut),
        };
    }
};

// A fresh test grant for each open. The wrapper only observes proposals and
// forwards them to the production Allowance without changing admission.
const CapacityHost = struct {
    allowance: capacity.Allowance,
    underlying: capacity.Provider = undefined,
    reopen: ?capacity.Proposal = null,
    commit: ?capacity.Proposal = null,
    calls: usize = 0,
    cut: ?CapacityCut = null,

    fn init(remaining: capacity.Cost) CapacityHost {
        return .{ .allowance = .{
            .scope = scope,
            .epoch = config.epoch,
            .allocation_unit = capacity_unit,
            .floors = capacity_floors,
            .remaining = remaining,
        } };
    }

    fn guarded(self: *CapacityHost) !tx.Config {
        self.underlying = try self.allowance.provider();
        var guarded_config = config;
        guarded_config.space = .{ .context = self, .allocation_unit = capacity_unit, .admit = admit };
        return guarded_config;
    }

    fn admit(ctx: *anyopaque, p: capacity.Proposal) bool {
        const self: *CapacityHost = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        switch (p.kind) {
            .reopen => self.reopen = p,
            .commit => self.commit = p,
            else => {},
        }
        const accepted = self.underlying.admit(self.underlying.context, p);
        if (accepted and p.kind == .commit and self.cut == .admitted) {
            expectCapacityCharge(self) catch return false;
            killAt(CapacityCut.admitted.label()) catch return false;
        }
        return accepted;
    }

    fn publication(ctx: *anyopaque, step: slots.Step) !void {
        const self: *CapacityHost = @ptrCast(@alignCast(ctx));
        const cut = self.cut.?;
        if (std.mem.eql(u8, @tagName(step), @tagName(cut))) {
            try expectCapacityCharge(self);
            try killAt(cut.label());
        }
    }

    fn payload(ctx: *const anyopaque, point: capacity_faults.Point, ordinal: u64) capacity_faults.Action {
        const self: *const CapacityHost = @ptrCast(@alignCast(ctx));
        // The inline reply was the first entry. The second object's bytes
        // are now written to a private file, before its sync or slot write.
        if (point == .file_sync and ordinal == 2) {
            expectCapacityCharge(self) catch return .sync_failure;
            killAt(CapacityCut.partial_batch.label()) catch return .sync_failure;
        }
        return .proceed;
    }
};

fn capacityFixture() !Fixture {
    var fixture = Fixture.init();
    var root: [capacity_rlo.max_page_bytes]u8 = undefined;
    const bytes = try capacity_rlo.encode(&root, .{ .level = 0, .part_size = capacity_rlo.min_part_size, .length = 0 }, &.{}, .root);
    fixture.pins[0].kind = .rlo1;
    fixture.pins[0].root = arena.blake3Multihash(bytes);
    return fixture;
}

fn capacityChild(label: []const u8) !void {
    const cut = std.meta.stringToEnum(CapacityCut, label["capacity.".len..]) orelse return error.InvalidTestCut;
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));

    var host = CapacityHost.init(ample_capacity);
    host.cut = cut;
    var writer = try tx.open(a, io, dir, leaf, try host.guarded());
    defer writer.close();
    writer.hook = .{ .context = &host, .visit = CapacityHost.publication };
    if (cut == .partial_batch) {
        writer.directory.data.fault.context = &host;
        writer.directory.data.fault.callback = CapacityHost.payload;
    }
    const fixture = try capacityFixture();
    const result = try writer.commitWithReply(access, fixture.request(), Fixture.reply_bytes);
    defer result.deinit(a);
    if (cut != .after_commit) return error.MissedTestCut;
    try expectCapacityCharge(&host);
    try killAt(label);
}

fn expectCapacityCharge(host: *const CapacityHost) !void {
    const charge = host.commit orelse return error.MissingCapacityProposal;
    try std.testing.expectEqual(prior_debt, charge.before);
    try std.testing.expectEqual(successor_debt, charge.after);
    try std.testing.expect(charge.writes.allocation_bytes > 0 and charge.writes.files > 0 and charge.writes.directories > 0);
    try std.testing.expectEqual(ample_capacity, try host.allowance.remaining.add(charge.writes));
}

fn expectCapacityReopen(host: *const CapacityHost, committed: bool, descriptor: ?t.Hash) !void {
    const observed = host.reopen orelse return error.MissingCapacityProposal;
    const expected = if (committed) successor_debt else prior_debt;
    try std.testing.expectEqual(.reopen, observed.kind);
    try std.testing.expectEqual(@as(u64, @intFromBool(committed)), observed.generation);
    try std.testing.expectEqual(observed.descriptor, observed.target);
    if (descriptor) |address| try std.testing.expectEqual(address, observed.descriptor);
    try std.testing.expectEqual(capacity.Cost{}, observed.writes);
    try std.testing.expectEqual(expected, observed.before);
    try std.testing.expectEqual(expected, observed.after);
    try std.testing.expectEqual(@as(usize, 1), host.calls);
}

fn exerciseCapacity(exe: []const u8, cut: CapacityCut) !void {
    const e = std.testing;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try capacityFixture();
    {
        var setup_host = CapacityHost.init(ample_capacity);
        const guarded = try setup_host.guarded();
        try tx.create(a, io, tmp.dir, leaf, guarded, &.{.{ .resource = resource, .id = parent_id, .maximum = initial }});
        var setup = try tx.open(a, io, tmp.dir, leaf, guarded);
        defer setup.close();
        var manifest: [capacity_rlo.max_page_bytes]u8 = undefined;
        const root = try capacity_rlo.encode(&manifest, .{ .level = 0, .part_size = capacity_rlo.min_part_size, .length = 0 }, &.{}, .root);
        try e.expectEqual(fixture.pins[0].root, try setup.stage(access, root));
        try e.expectEqual(fixture.writes[0].address.?, try setup.stage(access, Fixture.value_bytes));
        try e.expectEqual(fixture.facts[0].payload, try setup.stage(access, Fixture.fact_bytes));
    }

    try launch(exe, tmp.dir, cut.label());
    const committed = cut.published();
    const exact_floor = try capacity_floors.reserve(if (committed) successor_debt else prior_debt);

    // Reopen prices the selected cut independently. A one-file shortage
    // refuses admission without attaching or consuming the new grant.
    var short = exact_floor;
    short.files -= 1;
    var denied = CapacityHost.init(short);
    try e.expectError(error.NoSpaceLeft, tx.open(a, io, tmp.dir, leaf, try denied.guarded()));
    try expectCapacityReopen(&denied, committed, null);
    try e.expect(!denied.allowance.attached);
    try e.expectEqual(short, denied.allowance.remaining);

    const query = try fixture.query();
    {
        var at_floor = CapacityHost.init(exact_floor);
        var recovered = try tx.open(a, io, tmp.dir, leaf, try at_floor.guarded());
        defer recovered.close();
        try expectCapacityReopen(&at_floor, committed, recovered.directory.slot.descriptor);
        try e.expect(at_floor.allowance.attached);
        try expectCut(&recovered, &fixture, committed);
        switch (cut) {
            .admitted => try e.expectError(error.NotFound, recovered.directory.data.get(a, fixture.reply, null)),
            .partial_batch => {
                const orphan = try recovered.directory.data.get(a, fixture.reply, null);
                defer a.free(orphan);
                try e.expectEqualStrings(Fixture.reply_bytes, orphan);
            },
            else => {},
        }

        const resolved = try recovered.resolve(access, query);
        defer if (resolved) |result| result.deinit(a);
        try e.expectEqual(committed, resolved != null);
        if (resolved) |saved| {
            const retry = try recovered.commitWithReply(access, fixture.request(), Fixture.reply_bytes);
            defer retry.deinit(a);
            try e.expect(retry.replayed);
            try e.expectEqual(saved.generation, retry.generation);
            try e.expectEqualSlices(u8, saved.bytes, retry.bytes);
            try outcome.verify(retry.bytes, fixture.request(), query.digest, 1);
            try e.expectEqual(@as(usize, 1), at_floor.calls);
            try e.expect(at_floor.commit == null);
        } else {
            try e.expectError(error.NoSpaceLeft, recovered.commitWithReply(access, fixture.request(), Fixture.reply_bytes));
            try e.expectEqual(@as(usize, 2), at_floor.calls);
            try expectCut(&recovered, &fixture, false);
        }
        try e.expectEqual(exact_floor, at_floor.allowance.remaining);
    }

    if (!committed) {
        var replenished = CapacityHost.init(ample_capacity);
        var writer = try tx.open(a, io, tmp.dir, leaf, try replenished.guarded());
        defer writer.close();
        const result = try writer.commitWithReply(access, fixture.request(), Fixture.reply_bytes);
        defer result.deinit(a);
        try e.expect(!result.replayed);
        try expectCapacityCharge(&replenished);
        const remaining = replenished.allowance.remaining;
        const duplicate = try writer.commitWithReply(access, fixture.request(), Fixture.reply_bytes);
        defer duplicate.deinit(a);
        try e.expect(duplicate.replayed);
        try e.expectEqualSlices(u8, result.bytes, duplicate.bytes);
        try outcome.verify(duplicate.bytes, fixture.request(), query.digest, 1);
        try e.expectEqual(@as(usize, 2), replenished.calls);
        try e.expectEqual(remaining, replenished.allowance.remaining);
        try expectCut(&writer, &fixture, true);
    }
}

// Kill the coordinator inside publication on B or C, before A (the
// original leader) can accept or acknowledge. Reopen B and C alone.
const QuorumCut = enum { minority, majority };
const QuorumStores = struct {
    const names = [_][]const u8{ "quorum-b", "quorum-c", "quorum-a" };
    const ids = [_]t.Id{ old_voters[1].id, old_voters[2].id, old_voters[0].id };
    stores: [3]tx.Store = undefined,
    opened: [names.len]bool = @splat(false),

    fn settings(i: usize) tx.Config {
        var cfg = config;
        cfg.scope.store_id = @splat(@intCast(80 + i));
        return cfg;
    }

    fn create(dir: std.Io.Dir) !void {
        try tx.create(a, io, dir, reconfigured_data_leaf, reconfigured_data_config, &.{});
        try createVoters(dir);
    }

    fn createVoters(dir: std.Io.Dir) !void {
        for (names, 0..) |name, i| try tx.create(a, io, dir, name, settings(i), &.{});
    }

    fn allow(context: *anyopaque, attempt: replica_log.Check) bool {
        const first: *const projection.Entry = @ptrCast(@alignCast(context));
        return std.meta.eql(first.cluster, attempt.cluster) and old_roster.contains(attempt.voter) and
            std.meta.eql(first.configuration, attempt.configuration);
    }

    fn open(self: *QuorumStores, dir: std.Io.Dir, first: *projection.Entry, count: usize) !LocalLog {
        var members: [3]replica_log.Replica = undefined;
        for (0..count) |i| members[i] = try self.openVoter(dir, first, i);
        return LocalLog.init(members[0..count]);
    }

    fn openVoter(self: *QuorumStores, dir: std.Io.Dir, first: *projection.Entry, i: usize) !replica_log.Replica {
        const cfg = settings(i);
        self.stores[i] = try tx.open(a, io, dir, names[i], cfg);
        self.opened[i] = true;
        var caller = access;
        caller.scope = cfg.scope;
        caller.client = ids[i];
        return .{
            .store = &self.stores[i],
            .access = caller,
            .cluster = first.cluster,
            .identity = applicationIdentity(first.slot),
            .configuration = old_roster,
            .policy = .{ .context = first, .allow = allow },
        };
    }

    fn close(self: *QuorumStores) void {
        for (&self.stores, self.opened) |*store, opened| if (opened) store.close();
    }
};

fn quorumChild(label: []const u8) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    const cut = std.meta.stringToEnum(QuorumCut, label["quorum.".len..]) orelse return error.InvalidTestCut;
    var first = try initialBarrier(dir);
    var nodes = QuorumStores{};
    defer nodes.close();
    var log = try nodes.open(dir, &first, 3);
    try log.campaign(&QuorumStores.ids, first.term, first.leader);
    var fault: PublicationCut = .{ .label = label, .cut = .directory_sync };
    const index: usize = if (cut == .minority) 0 else 1;
    nodes.stores[index].hook = .{ .context = &fault, .visit = PublicationCut.inject };
    try log.replicate(&QuorumStores.ids, first);
    return error.MissedTestCut;
}

fn exerciseQuorum(exe: []const u8, cut: QuorumCut) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try QuorumStores.create(tmp.dir);
    var first = try initialBarrier(tmp.dir);
    const label = try std.fmt.allocPrint(a, "quorum.{s}", .{@tagName(cut)});
    defer a.free(label);
    try launch(exe, tmp.dir, label);

    const survivors = QuorumStores.ids[0..2];
    var nodes = QuorumStores{};
    defer nodes.close();
    var log = try nodes.open(tmp.dir, &first, 2);
    const before = [2]slots.Slot{ nodes.stores[0].directory.slot, nodes.stores[1].directory.slot };
    try std.testing.expectEqual(3, before[0].generation);
    try std.testing.expectEqual(@as(u64, if (cut == .majority) 3 else 2), before[1].generation);
    var proofs: [2]majority.Vote = undefined;
    try std.testing.expectError(error.MissingLeader, log.pin(survivors, first, null));
    try std.testing.expectError(error.UnconfirmedPrefix, log.evidence(first, &proofs));
    if (cut == .minority) {
        try std.testing.expectError(error.StaleLog, log.campaign(survivors, 2, survivors[0]));
        for (before, 0..) |slot, i| try std.testing.expectEqualDeep(slot, nodes.stores[i].directory.slot);
        return;
    }
    try log.campaign(survivors, 2, survivors[0]);
    var next = first;
    next.term = 2;
    next.leader = survivors[0];
    next.index += 1;
    next.previous = try first.address();
    try std.testing.expectError(error.UnconfirmedPrefix, log.pin(survivors, next, first));
    try log.replicate(survivors, next);
    try log.pin(survivors, next, first);
    defer log.release();
    const durable_votes = try log.evidence(first, &proofs);
    try std.testing.expectEqual(2, durable_votes.len);
    for (survivors, durable_votes) |id, accepted_vote| {
        try std.testing.expectEqualDeep(id, accepted_vote.voter);
        try std.testing.expectEqualDeep(try first.claim(), accepted_vote.claim);
    }
    const p = log.policy();
    try std.testing.expect(!p.current(p.context, try first.address()));
    try std.testing.expect(p.current(p.context, try next.address()));
}

// BEGIN VOTER REPAIR VECTORS
const voter_repair_outcomes =
    \\0 3 1 1 1 0 1 4 0 7
    \\1 3 1 1 1 0 1 4 0 7
    \\2 4 2 0 2 1 0 4 0 7
    \\3 4 2 0 2 1 0 4 0 7
    \\4 4 2 0 2 1 0 4 0 7
;
// END VOTER REPAIR VECTORS

const VoterRepairObservation = struct {
    cut: u64,
    reopened_revision: u64,
    reopened_term: u64,
    reopened_leader: u64,
    reopened_index: u64,
    reopened_learned: u64,
    installed_on_retry: u64,
    revision_after_retry: u64,
    accepted_at_two: u64,
    final_revision: u64,

    fn parse(row: []const u8) !VoterRepairObservation {
        var columns = std.mem.splitScalar(u8, row, ' ');
        var result: VoterRepairObservation = undefined;
        inline for (@typeInfo(VoterRepairObservation).@"struct".fields) |field| {
            @field(result, field.name) = try std.fmt.parseUnsigned(u64, columns.next() orelse return error.MissingPrediction, 10);
        }
        try std.testing.expect(columns.next() == null);
        return result;
    }
};

const repair_sponsors = QuorumStores.ids[0..2];
const repair_rejoined = [_]t.Id{ QuorumStores.ids[2], QuorumStores.ids[0] };

fn repairFirstBarrier(dir: std.Io.Dir) !projection.Entry {
    const data = try tx.inspectProtected(a, io, dir, reconfigured_data_leaf, reconfigured_data_config);
    return firstBarrier(data.slot);
}

fn nextBarrier(previous: projection.Entry, leader: t.Id) !projection.Entry {
    var entry = previous;
    entry.term += 1;
    entry.leader = leader;
    entry.index += 1;
    entry.previous = try previous.address();
    return entry;
}

fn voterRepairChild(label: []const u8) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    const cut = std.meta.stringToEnum(Case, label["voter-repair.".len..]) orelse return error.InvalidTestCut;

    var first = try repairFirstBarrier(dir);
    const second = try nextBarrier(first, repair_sponsors[0]);
    var nodes = QuorumStores{};
    defer nodes.close();
    var sponsors = try nodes.open(dir, &first, repair_sponsors.len);
    const target = try nodes.openVoter(dir, &first, 2);
    var fault: PublicationCut = .{ .label = label, .cut = cut };
    if (cut != .after_commit) target.store.hook = .{ .context = &fault, .visit = PublicationCut.inject };
    try std.testing.expectEqual(1, try consensus.repair(&sponsors, .{ .target = target, .peers = repair_sponsors, .tip = second }));
    if (cut != .after_commit) return error.MissedTestCut;
    try killAt(label);
}

fn expectRepairRevision(target: replica_log.Replica, revision: u64) !void {
    const description = try target.store.describe(target.access, .{ .scope = target.access.scope });
    try std.testing.expectEqual(revision, description.generation);
    try std.testing.expectEqual(revision, description.live_replies);
    try std.testing.expectEqualDeep(r.Client{ .last = revision, .floor = 0 }, try target.store.clientWindow(target.access));
}

fn exerciseVoterRepair(exe: []const u8, cut: Case, predicted: VoterRepairObservation) !void {
    const e = std.testing;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try QuorumStores.createVoters(tmp.dir);
    try tx.createProtected(a, io, tmp.dir, reconfigured_data_leaf, reconfigured_data_config, &.{.{ .resource = resource, .id = parent_id, .maximum = initial }});
    try KeeperStores.create(tmp.dir);
    var first = try repairFirstBarrier(tmp.dir);
    const second = try nextBarrier(first, repair_sponsors[0]);
    const third = try nextBarrier(second, repair_rejoined[0]);
    var before: replica_log.Head = undefined;
    var original_slot: slots.Slot = undefined;
    {
        var nodes = QuorumStores{};
        defer nodes.close();
        var all = try nodes.open(tmp.dir, &first, QuorumStores.ids.len);
        try all.campaign(&QuorumStores.ids, first.term, first.leader);
        try all.replicate(&QuorumStores.ids, first);
        try all.campaign(repair_sponsors, second.term, second.leader);
        try all.replicate(repair_sponsors, second);
        var target = all.members[2];
        target.configuration = old_roster;
        before = try target.current();
        original_slot = target.store.directory.slot;
        try expectRepairRevision(target, before.revision);
        try e.expectError(error.AliasedVoter, consensus.repair(&all, .{ .target = target, .peers = repair_sponsors, .tip = second }));

        var stores = try KeeperStores.open(tmp.dir);
        defer stores.close();
        var keeper = stores.keeper();
        var journal = stores.journal(first, all.policy());
        try keeper.enroll(&journal);
    }
    const label = try std.fmt.allocPrint(a, "voter-repair.{s}", .{@tagName(cut)});
    defer a.free(label);
    try launch(exe, tmp.dir, label);

    var observed: VoterRepairObservation = undefined;
    var retried: replica_log.Head = undefined;
    var repaired_slot: slots.Slot = undefined;
    {
        var nodes = QuorumStores{};
        defer nodes.close();
        var sponsors = try nodes.open(tmp.dir, &first, repair_sponsors.len);
        const target = try nodes.openVoter(tmp.dir, &first, 2);
        const recovered = try target.current();
        const recovered_slot = target.store.directory.slot;
        try expectRepairRevision(target, recovered.revision);
        try e.expectEqualDeep(@as(?projection.Entry, first), try target.at(first.index));
        try e.expectEqualDeep(@as(?projection.Entry, if (cut.published()) second else null), try target.historyAt(second.index));
        if (!cut.published()) {
            try e.expectEqualDeep(before, recovered);
            try e.expectEqualDeep(original_slot, recovered_slot);
            try e.expectError(error.AlreadyVoted, target.vote(recovered, second.leader, first));
        }
        observed = .{
            .cut = @intFromEnum(cut),
            .reopened_revision = recovered.revision,
            .reopened_term = recovered.term,
            .reopened_leader = if (recovered.leader) |id| id[0] else 0,
            .reopened_index = (recovered.last orelse return error.MissingTestEntry).index,
            .reopened_learned = @intFromBool(recovered.learned),
            .installed_on_retry = 0,
            .revision_after_retry = 0,
            .accepted_at_two = @intFromBool(try target.at(second.index) != null),
            .final_revision = 0,
        };
        if (recovered.leader) |id| try e.expectEqualDeep(first.leader, id);
        const request: consensus.Repair = .{ .target = target, .peers = repair_sponsors, .tip = second };
        observed.installed_on_retry = try consensus.repair(&sponsors, request);
        retried = try target.current();
        repaired_slot = target.store.directory.slot;
        observed.revision_after_retry = retried.revision;
        if (cut.published()) {
            try e.expectEqualDeep(recovered, retried);
            try e.expectEqualDeep(recovered_slot, repaired_slot);
        }
        try e.expectEqual(second.term, retried.term);
        try e.expectEqualDeep(@as(?t.Id, null), retried.leader);
        try e.expect(retried.learned);
        try e.expectEqualDeep(@as(?projection.Entry, second), retried.last);
        try e.expectEqualDeep(retried.last, try target.historyAt(second.index));
        try e.expectEqualDeep(@as(?projection.Entry, null), try target.at(second.index));
        try e.expectError(error.ReelectionRequired, target.vote(retried, second.leader, second));
        try e.expectEqual(0, try consensus.repair(&sponsors, request));

        // A fresh certificate can also replay the exact durable learn receipt.
        var session = try sponsors.pinSession(repair_sponsors, second);
        defer session.release();
        var votes: [repair_sponsors.len]majority.Vote = undefined;
        const proofs = try session.evidence(second, &votes);
        try e.expectEqualDeep(retried, try target.learn(before, second, .{ .policy = session.policy(), .tip = second, .proofs = proofs }, null));
        try e.expectEqualDeep(repaired_slot, target.store.directory.slot);
        try expectRepairRevision(target, retried.revision);
    }

    // Reopen A and B without C. Even an election cannot serve a read until
    // the new term's barrier is actually accepted by both voters.
    var nodes = QuorumStores{};
    defer nodes.close();
    const target = try nodes.openVoter(tmp.dir, &first, 2);
    const partner = try nodes.openVoter(tmp.dir, &first, 0);
    var rejoined = try LocalLog.init(&.{ target, partner });
    try e.expectEqualDeep(retried, try target.current());
    try e.expectEqualDeep(repaired_slot, target.store.directory.slot);
    try e.expectError(error.ReelectionRequired, rejoined.campaign(&repair_rejoined, second.term, second.leader));
    try e.expectError(error.ReelectionRequired, rejoined.replicate(&repair_rejoined, second));

    var independent = try tx.open(a, io, tmp.dir, KeeperStores.keeper_leaf, KeeperStores.keeper_config);
    defer independent.close();
    var keeper: register_floor.Keeper = .{ .store = &independent, .access = KeeperStores.keeper_access };
    const Managed = consensus.Follower(LocalLog);
    var read: consensus.Recovery = .{
        .keeper = &keeper,
        .control = .{ .parent = tmp.dir, .leaf = KeeperStores.control_leaf, .config = config },
        .access = access,
        .data = .{ .parent = tmp.dir, .leaf = reconfigured_data_leaf, .config = reconfigured_data_config },
        .peers = &repair_rejoined,
        .tip = second,
    };
    try e.expectError(error.UnconfirmedPrefix, Managed.open(a, io, &rejoined, read));
    try e.expectEqualDeep(repaired_slot, target.store.directory.slot);
    try rejoined.campaign(&repair_rejoined, third.term, third.leader);
    read.tip = third;
    try e.expectError(error.UnconfirmedPrefix, Managed.open(a, io, &rejoined, read));
    try rejoined.replicate(&repair_rejoined, third);

    const final = try target.current();
    observed.final_revision = final.revision;
    try e.expectEqualDeep(predicted, observed);
    try e.expectEqual(third.term, final.term);
    try e.expectEqualDeep(@as(?t.Id, third.leader), final.leader);
    try e.expect(!final.learned);
    try expectRepairRevision(target, final.revision);
    try e.expectEqualDeep(@as(?projection.Entry, first), try target.at(first.index));
    try e.expectEqualDeep(@as(?projection.Entry, null), try target.at(second.index));
    try e.expectEqualDeep(@as(?projection.Entry, third), try target.at(third.index));

    const follower = try Managed.open(a, io, &rejoined, read);
    defer follower.close();
    try e.expectEqual(3, follower.installed);
    try e.expectEqualDeep(second, try follower.session.readPinned(second.index));
    try follower.session.setAncestor(second);
    var votes: [repair_rejoined.len]majority.Vote = undefined;
    try e.expectError(error.UnconfirmedPrefix, follower.session.evidence(second, &votes));
    const accepted = try follower.session.evidence(third, &votes);
    try e.expectEqual(repair_rejoined.len, accepted.len);
    for (repair_rejoined, accepted) |id, vote| {
        try e.expectEqualDeep(id, vote.voter);
        try e.expectEqualDeep(try third.claim(), vote.claim);
    }
    var reader = access;
    reader.scope = reconfigured_data_config.scope;
    const root = try follower.data.balance(reader, resource, parent_id) orelse return error.MissingTestBalance;
    try e.expectEqual(initial, root.free);
}

// BEGIN KEEPER RETIREMENT VECTORS
const keeper_retirement_outcomes =
    \\write 1 1 2 2 3
    \\file_sync 1 1 2 2 3
    \\rename 1 2 3 2 3
    \\directory_sync 1 2 3 2 3
    \\after_commit 1 2 3 2 3
;
// END KEEPER RETIREMENT VECTORS

const KeeperPrediction = struct {
    index: u64,
    reopened_control_generation: u64,
    reopened_keeper_revision: u64,
    retried_control_generation: u64,
    retried_keeper_revision: u64,

    fn parse(cut: Case, row: []const u8) !KeeperPrediction {
        var columns = std.mem.splitScalar(u8, row, ' ');
        try std.testing.expectEqualStrings(@tagName(cut), columns.next() orelse return error.MissingPrediction);
        var result: KeeperPrediction = undefined;
        inline for (@typeInfo(KeeperPrediction).@"struct".fields) |field| {
            @field(result, field.name) = try std.fmt.parseUnsigned(u64, columns.next() orelse return error.MissingPrediction, 10);
        }
        try std.testing.expect(columns.next() == null);
        return result;
    }
};

const KeeperStores = struct {
    const control_leaf = "keeper-process-projection";
    const keeper_leaf = "keeper-process-independent";
    const keeper_scope: t.Scope = .{ .store_id = @splat(85), .tenant_id = scope.tenant_id, .domain_id = scope.domain_id };
    const keeper_config: tx.Config = .{ .scope = keeper_scope, .epoch = config.epoch, .authority = @splat(86), .max_replies = config.max_replies };
    const keeper_access: tx.Access = .{ .scope = keeper_scope, .epoch = keeper_config.epoch, .client = @splat(87), .authority = keeper_config.authority, .read = true, .write = true, .maintain = true };
    const peers = [_]t.Id{ QuorumStores.ids[2], QuorumStores.ids[0] };

    control: tx.Store,
    independent: tx.Store,

    fn create(dir: std.Io.Dir) !void {
        try tx.create(a, io, dir, control_leaf, config, &.{});
        try tx.create(a, io, dir, keeper_leaf, keeper_config, &.{});
    }

    fn open(dir: std.Io.Dir) !KeeperStores {
        var control = try tx.open(a, io, dir, control_leaf, config);
        errdefer control.close();
        return .{ .control = control, .independent = try tx.open(a, io, dir, keeper_leaf, keeper_config) };
    }

    fn close(self: *KeeperStores) void {
        self.independent.close();
        self.control.close();
    }

    fn keeper(self: *KeeperStores) register_floor.Keeper {
        return .{ .store = &self.independent, .access = keeper_access };
    }

    fn journal(self: *KeeperStores, first: projection.Entry, policy: projection.Policy) projection.Journal {
        return .{
            .store = &self.control,
            .access = access,
            .cluster = first.cluster,
            .identity = applicationIdentity(first.slot),
            .initial = first.configuration,
            .policy = policy,
        };
    }

    fn expectRevision(self: *KeeperStores, revision: u64) !void {
        try std.testing.expectEqual(revision, self.independent.directory.slot.generation);
        try std.testing.expectEqualDeep(r.Client{ .last = revision, .floor = 0 }, try self.independent.clientWindow(keeper_access));
    }
};

fn keeperChild(label: []const u8) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    const cut = std.meta.stringToEnum(Case, label["keeper.".len..]) orelse return error.InvalidTestCut;

    var first = try initialBarrier(dir);
    var nodes = QuorumStores{};
    defer nodes.close();
    var log = try nodes.open(dir, &first, QuorumStores.names.len);
    var session = try log.pinSession(&KeeperStores.peers, first);
    defer session.release();
    var stores = try KeeperStores.open(dir);
    defer stores.close();
    var journal = stores.journal(first, session.policy());
    var keeper = stores.keeper();
    const minimum = try keeper.read();
    var fault: PublicationCut = .{ .label = label, .cut = cut };
    if (cut != .after_commit) stores.independent.hook = .{ .context = &fault, .visit = PublicationCut.inject };
    _ = try keeper.advance(&journal, minimum, first);
    if (cut != .after_commit) return error.MissedTestCut;
    try killAt(label);
}

fn exerciseKeeper(exe: []const u8, cut: Case, predicted: KeeperPrediction) !void {
    const e = std.testing;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try QuorumStores.create(tmp.dir);
    try KeeperStores.create(tmp.dir);
    var first = try initialBarrier(tmp.dir);
    var before: projection.Floor = undefined;
    var after: projection.Floor = undefined;
    var control_slot: slots.Slot = undefined;
    var old_keeper_slot: slots.Slot = undefined;
    {
        var nodes = QuorumStores{};
        defer nodes.close();
        var log = try nodes.open(tmp.dir, &first, QuorumStores.names.len);
        try log.campaign(&KeeperStores.peers, first.term, first.leader);
        try log.replicate(&KeeperStores.peers, first);
        var session = try log.pinSession(&KeeperStores.peers, first);
        defer session.release();
        var stores = try KeeperStores.open(tmp.dir);
        defer stores.close();
        var journal = stores.journal(first, session.policy());
        var keeper = stores.keeper();
        try keeper.enroll(&journal);
        var proofs: [KeeperStores.peers.len]majority.Vote = undefined;
        try e.expectEqual(1, try journal.applyPrefix(null, &.{first}, old_roster, try session.evidence(first, &proofs)));
        before = try keeper.advance(&journal, try keeper.read(), first);
        old_keeper_slot = stores.independent.directory.slot;
        try stores.expectRevision(try std.math.sub(u64, predicted.retried_keeper_revision, 1));

        // Retirement alone advances the control generation. The keeper
        // advance in the child must preserve this higher floor on restart.
        _ = try stores.control.retire(access, .{ .scope = access.scope, .client = access.client, .expected_floor = 0, .through = first.index });
        after = try journal.floor();
        control_slot = stores.control.directory.slot;
        try e.expectEqual(before.generation + 1, after.generation);
        try e.expectEqual(before.index, after.index);
        try e.expectEqualDeep(before.address, after.address);
    }

    const label = try std.fmt.allocPrint(a, "keeper.{s}", .{@tagName(cut)});
    defer a.free(label);
    try launch(exe, tmp.dir, label);

    var final_keeper_slot: slots.Slot = undefined;
    {
        var nodes = QuorumStores{};
        defer nodes.close();
        var log = try nodes.open(tmp.dir, &first, QuorumStores.names.len);
        var stores = try KeeperStores.open(tmp.dir);
        defer stores.close();
        var keeper = stores.keeper();
        const recovered = try keeper.read();
        const recovered_slot = stores.independent.directory.slot;
        try e.expectEqualDeep(if (cut.published()) after else before, recovered);
        try e.expectEqual(predicted.index, recovered.index);
        try e.expectEqual(predicted.reopened_control_generation, recovered.generation);
        try stores.expectRevision(predicted.reopened_keeper_revision);
        try e.expectEqual(old_keeper_slot.generation + @as(u64, @intFromBool(cut.published())), recovered_slot.generation);
        if (!cut.published()) try e.expectEqualDeep(old_keeper_slot, recovered_slot);
        try e.expectEqualDeep(control_slot, stores.control.directory.slot);

        var released = try log.pinSession(&KeeperStores.peers, first);
        var journal = stores.journal(first, released.policy());
        released.release();
        try e.expectError(error.UnconfirmedPrefix, keeper.advance(&journal, recovered, first));
        var fresh = try log.pinSession(&KeeperStores.peers, first);
        defer fresh.release();
        try e.expectError(error.UnconfirmedPrefix, keeper.advance(&journal, recovered, first));
        try e.expectEqualDeep(recovered_slot, stores.independent.directory.slot);
        try e.expectEqualDeep(recovered, try keeper.read());

        journal.policy = fresh.policy();
        var proofs: [KeeperStores.peers.len]majority.Vote = undefined;
        try e.expectEqual(0, try journal.applyPrefix(null, &.{first}, old_roster, try fresh.evidence(first, &proofs)));
        const retried = try keeper.advance(&journal, recovered, first);
        try e.expectEqualDeep(after, retried);
        try e.expectEqual(predicted.retried_control_generation, retried.generation);
        final_keeper_slot = stores.independent.directory.slot;
        if (cut.published()) try e.expectEqualDeep(recovered_slot, final_keeper_slot);
        try e.expectError(error.StaleFloor, keeper.advance(&journal, before, first));
        try e.expectEqualDeep(after, try keeper.advance(&journal, after, first));
        try e.expectEqualDeep(final_keeper_slot, stores.independent.directory.slot);
        try stores.expectRevision(predicted.retried_keeper_revision);
        try e.expectEqualDeep(control_slot, stores.control.directory.slot);
    }

    var reopened = try KeeperStores.open(tmp.dir);
    defer reopened.close();
    var keeper = reopened.keeper();
    try e.expectEqualDeep(after, try keeper.read());
    try reopened.expectRevision(predicted.retried_keeper_revision);
    try e.expectEqualDeep(final_keeper_slot, reopened.independent.directory.slot);
    try e.expectEqualDeep(control_slot, reopened.control.directory.slot);
}

// Interrupt the data pull or the separate control publication. The parent
// owns an independent source. Only the durable voter head can report an
// acceptance and no voter action can publish the application slot.
const proposal_app = @import("register_process_fixture.zig");
const custody_objects = @import("storage/restore_object.zig");
const CustodyCut = enum { partial, file_sync, directory_sync };
const CustodyPull = struct {
    channel: custody_objects.Stream,
    descriptor: t.Hash,
    cut: ?[]const u8 = null,
    probes: usize = 0,

    fn size(ctx: *anyopaque, hash: t.Hash) !u64 {
        const self: *CustodyPull = @ptrCast(@alignCast(ctx));
        if (self.cut) |label| {
            if (self.probes == 0) try std.testing.expectEqual(self.descriptor, hash);
            if (self.probes == 1) try killAt(label);
        } else if (std.meta.eql(self.descriptor, hash)) return error.RequestedVerifiedDescriptor;
        self.probes += 1;
        return self.channel.size(self.channel.context, hash);
    }
    fn read(ctx: *anyopaque, hash: t.Hash, total: u64, offset: u64, bytes: []u8) !usize {
        const self: *CustodyPull = @ptrCast(@alignCast(ctx));
        return self.channel.read(self.channel.context, hash, total, offset, bytes);
    }
    fn input(self: *CustodyPull) custody_objects.Stream {
        return .{ .context = self, .size = size, .read = read };
    }
};

fn custodyVoter(control: *tx.Store, fixture: *proposal_app.Fixture) replica_log.Replica {
    const Gate = struct {
        fn allow(_: *anyopaque, attempt: replica_log.Check) bool {
            return std.meta.eql(attempt.cluster, proposal_app.cluster) and std.meta.eql(attempt.voter, proposal_app.voters[1].id);
        }
    };
    var caller = access;
    caller.client = proposal_app.voters[1].id;
    return .{ .store = control, .access = caller, .identity = fixture.identity, .cluster = proposal_app.cluster, .configuration = proposal_app.roster, .policy = .{ .context = fixture, .allow = Gate.allow } };
}

fn custodyChild(label: []const u8) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    const cut = std.meta.stringToEnum(CustodyCut, label["custody.".len..]) orelse return error.InvalidTestCut;
    var fixture = try proposal_app.Fixture.open(dir, null);
    const origin_dir = try dir.openDir(io, "custody-source", .{ .follow_symlinks = false });
    defer origin_dir.close(io);
    var original = proposal_app.Origin{};
    _ = try original.create(origin_dir);
    defer original.close();
    try std.testing.expectEqualDeep(fixture.decision.slot, original.target);
    var control = try tx.open(a, io, dir, voter_leaf, config);
    defer control.close();
    const voter = custodyVoter(&control, &fixture);
    var loss = PublicationCut{ .label = label, .cut = if (cut == .file_sync) .file_sync else .directory_sync };
    if (cut != .partial) control.hook = .{ .context = &loss, .visit = PublicationCut.inject };
    var donor = CustodyPull{ .channel = original.copy.stream(), .descriptor = original.target.descriptor, .cut = label };
    const channel = if (cut == .partial) donor.input() else original.copy.stream();
    _ = try fixture.receive(dir, voter, try voter.current(), channel);
    return error.MissedTestCut;
}

fn exerciseCustody(exe: []const u8, cut: CustodyCut) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var backup = std.testing.tmpDir(.{});
    defer backup.cleanup();
    var original = proposal_app.Origin{};
    const reference = try original.create(backup.dir);
    defer original.close();
    var fixture = try proposal_app.Fixture.open(tmp.dir, reference);
    try tmp.dir.createDir(io, "custody-source", .fromMode(0o700));
    try tx.create(a, io, tmp.dir, voter_leaf, config, &.{});
    const before = blk: {
        var control = try tx.open(a, io, tmp.dir, voter_leaf, config);
        defer control.close();
        const voter = custodyVoter(&control, &fixture);
        const first = try voter.observe(try voter.current(), 1);
        const elected = try voter.vote(first, fixture.barrier.leader, null);
        break :blk try voter.append(elected, fixture.barrier);
    };
    const label = try std.fmt.allocPrint(a, "custody.{s}", .{@tagName(cut)});
    defer a.free(label);
    try launch(exe, tmp.dir, label);
    try fixture.checkInactive(tmp.dir);
    var control = try tx.open(a, io, tmp.dir, voter_leaf, config);
    defer control.close();
    const voter = custodyVoter(&control, &fixture);
    const accepted = cut == .directory_sync;
    const recovered = try voter.current();
    try std.testing.expectEqual(before.revision + @as(u64, @intFromBool(accepted)), recovered.revision);
    const expected: ?projection.Entry = if (accepted) fixture.decision else null;
    try std.testing.expectEqualDeep(expected, try voter.at(2));
    var donor = CustodyPull{ .channel = original.copy.stream(), .descriptor = original.target.descriptor };
    const final = try fixture.receive(tmp.dir, voter, before, donor.input());
    try std.testing.expectEqual(cut == .partial, donor.probes != 0);
    try std.testing.expectEqual(before.revision + 1, final.revision);
    try std.testing.expectEqualDeep(fixture.decision, final.last.?);
    try std.testing.expectEqualDeep(final, try voter.current());
    try std.testing.expectEqual(final.revision, control.directory.slot.generation);
}

// Interrupt a prepared decision at the staging boundary or after a durable
// voter publication barrier. The child exports the candidate entry, never an
// application receipt. Only the reopened follower can resolve the request.
const PreparedCut = enum { staged, minority, quorum };
const PreparedProcess = struct {
    const staging = "prepared-process-staging";
    const evidence = "prepared-process-entry";
    const applications = [_][]const u8{ "prepared-process-leader", "prepared-process-partner" };
    const peers = KeeperStores.peers;
    const nodes = [_]usize{ 2, 0 };
    const payload = Fixture.reply_bytes;
    const caller: tx.Access = blk: {
        var result = access;
        result.scope = reconfigured_data_config.scope;
        break :blk result;
    };

    fn recovery(dir: std.Io.Dir, keeper: *register_floor.Keeper, tip: projection.Entry) consensus.Recovery {
        return .{
            .keeper = keeper,
            .control = .{ .parent = dir, .leaf = KeeperStores.control_leaf, .config = config },
            .access = access,
            .data = .{ .parent = dir, .leaf = reconfigured_data_leaf, .config = reconfigured_data_config },
            .peers = &peers,
            .tip = tip,
        };
    }

    fn valid(_: *const anyopaque) bool {
        return true;
    }

    const Source = struct {
        identity: tx.writer.Identity,
        slot: slots.Slot,
        budget: custody_objects.Budget = proposal_app.transfer_budget,

        fn allow(ctx: *anyopaque, who: tx.writer.Identity, _: t.Hash) bool {
            const self: *const Source = @ptrCast(@alignCast(ctx));
            return std.meta.eql(self.identity, who);
        }

        fn exportObject(ctx: *anyopaque, who: tx.writer.Identity, target: slots.Slot, hash: t.Hash) bool {
            const self: *const Source = @ptrCast(@alignCast(ctx));
            return std.meta.eql(self.slot, target) and allow(ctx, who, hash);
        }

        fn open(self: *Source, dir: std.Io.Dir, leaf_name: []const u8) !tx.Donor {
            return tx.Donor.openStaged(a, io, dir, leaf_name, reconfigured_data_config, .{
                .identity = self.identity,
                .target = self.slot,
                .context = self,
                .allow = exportObject,
                .budget = &self.budget,
            });
        }

        fn input(self: *Source, donor: *tx.Donor, budget: *custody_objects.Budget) tx.CatchUp {
            return .{
                .remote = .{ .identity = self.identity, .target = self.slot, .source = donor.stream() },
                .context = self,
                .allow = allow,
                .budget = budget,
            };
        }

        fn recipients(self: *Source, dir: std.Io.Dir, donor: *tx.Donor, budgets: *[peers.len]custody_objects.Budget) [peers.len]LocalLog.Recipient {
            var result: [peers.len]LocalLog.Recipient = undefined;
            for (&result, peers, applications, budgets) |*recipient, voter, leaf_name, *budget| {
                recipient.* = .{ .voter = voter, .data = .{
                    .parent = dir,
                    .leaf = leaf_name,
                    .config = reconfigured_data_config,
                    .inputs = self.input(donor, budget),
                } };
            }
            return result;
        }
    };
};

fn preparedChild(label: []const u8) !void {
    const token = std.c.getenv(child_token_env) orelse return error.MissingTestMarker;
    const dir = std.Io.Dir.cwd();
    try verifyMarker(dir, std.mem.span(token));
    const cut = std.meta.stringToEnum(PreparedCut, label["prepared.".len..]) orelse return error.InvalidTestCut;
    var barrier = try repairFirstBarrier(dir);
    var voters = QuorumStores{};
    defer voters.close();
    var log = try voters.open(dir, &barrier, QuorumStores.names.len);
    var independent = try tx.open(a, io, dir, KeeperStores.keeper_leaf, KeeperStores.keeper_config);
    defer independent.close();
    var keeper = register_floor.Keeper{ .store = &independent, .access = KeeperStores.keeper_access };
    var read = PreparedProcess.recovery(dir, &keeper, barrier);
    var staging = read;
    staging.data.leaf = PreparedProcess.staging;
    const guard = tx.Store.PublicationCheck{ .context = &barrier, .valid = PreparedProcess.valid };
    const caller = PreparedProcess.caller;
    const q: t.Commit = .{ .scope = caller.scope, .epoch = caller.epoch, .client = caller.client, .serial = 1, .reply = arena.blake3Multihash(PreparedProcess.payload) };
    const prepared = try consensus.prepareDecision(a, io, &log, staging, caller, q, PreparedProcess.payload, guard);
    const decision = prepared.decision orelse return error.MissingProposal;
    try dir.writeFile(io, .{ .sub_path = PreparedProcess.evidence, .data = &try decision.encode(), .flags = .{ .exclusive = true } });
    if (cut == .staged) return killAt(label);

    var source = PreparedProcess.Source{ .identity = applicationIdentity(barrier.slot), .slot = decision.slot };
    var donor = try source.open(dir, PreparedProcess.staging);
    defer donor.close();
    var budgets: [PreparedProcess.peers.len]custody_objects.Budget = @splat(proposal_app.transfer_budget);
    const recipients = source.recipients(dir, &donor, &budgets);
    var fault: PublicationCut = .{ .label = label, .cut = .directory_sync };
    const stopped = PreparedProcess.nodes[if (cut == .minority) 0 else 1];
    voters.stores[stopped].hook = .{ .context = &fault, .visit = PublicationCut.inject };
    read.tip = decision;
    const receipt = try prepared.finish(a, io, &log, &recipients, read, caller, q, guard);
    defer receipt.deinit(a);
    return error.MissedTestCut;
}

fn exercisePrepared(exe: []const u8, cut: PreparedCut) !void {
    const e = std.testing;
    const Managed = consensus.Follower(LocalLog);
    const caller = PreparedProcess.caller;
    const q: t.Commit = .{ .scope = caller.scope, .epoch = caller.epoch, .client = caller.client, .serial = 1, .reply = arena.blake3Multihash(PreparedProcess.payload) };
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    const query: t.Resolve = .{ .scope = caller.scope, .client = caller.client, .serial = q.serial, .digest = tx.wire.digest(raw) };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const dir = tmp.dir;
    for ([_][]const u8{ reconfigured_data_leaf, PreparedProcess.staging } ++ PreparedProcess.applications) |leaf_name| {
        try tx.createProtected(a, io, dir, leaf_name, reconfigured_data_config, &.{});
    }
    try KeeperStores.create(dir);
    try QuorumStores.createVoters(dir);
    var barrier = try repairFirstBarrier(dir);
    {
        var voters = QuorumStores{};
        defer voters.close();
        var log = try voters.open(dir, &barrier, QuorumStores.names.len);
        try log.campaign(&PreparedProcess.peers, barrier.term, barrier.leader);
        try log.replicate(&PreparedProcess.peers, barrier);
        var stores = try KeeperStores.open(dir);
        defer stores.close();
        var keeper = stores.keeper();
        var journal = stores.journal(barrier, log.policy());
        try keeper.enroll(&journal);
    }
    const label = try std.fmt.allocPrint(a, "prepared.{s}", .{@tagName(cut)});
    defer a.free(label);
    try launch(exe, dir, label);
    var bytes: [projection.Entry.encoded_size + 1]u8 = undefined;
    const decision = try projection.Entry.decode(try dir.readFile(io, PreparedProcess.evidence, &bytes));
    try e.expectEqual(.decision, decision.kind);
    try e.expectEqualDeep(@as(?t.Hash, try barrier.address()), decision.previous);
    for ([_][]const u8{ reconfigured_data_leaf, PreparedProcess.staging } ++ PreparedProcess.applications) |leaf_name| {
        try e.expectEqualDeep(barrier.slot, (try tx.inspectProtected(a, io, dir, leaf_name, reconfigured_data_config)).slot);
    }

    var voters = QuorumStores{};
    defer voters.close();
    var log = try voters.open(dir, &barrier, QuorumStores.names.len);
    const durable_votes: usize = @intFromEnum(cut);
    for (PreparedProcess.nodes, 0..) |index, pos| {
        var voter = log.members[index];
        voter.configuration = old_roster;
        try e.expectEqualDeep(@as(?projection.Entry, if (pos < durable_votes) decision else null), try voter.at(decision.index));
    }
    var independent = try tx.open(a, io, dir, KeeperStores.keeper_leaf, KeeperStores.keeper_config);
    defer independent.close();
    var keeper = register_floor.Keeper{ .store = &independent, .access = KeeperStores.keeper_access };
    var read = PreparedProcess.recovery(dir, &keeper, decision);
    if (cut != .quorum) {
        try e.expectError(error.UnconfirmedPrefix, Managed.open(a, io, &log, read));
        var source = PreparedProcess.Source{ .identity = applicationIdentity(barrier.slot), .slot = decision.slot };
        var donor = try source.open(dir, PreparedProcess.staging);
        defer donor.close();
        var budgets: [PreparedProcess.peers.len]custody_objects.Budget = @splat(proposal_app.transfer_budget);
        const recipients = source.recipients(dir, &donor, &budgets);
        try log.replicatePrepared(&recipients, decision);
        if (cut == .minority) try e.expectEqualDeep(proposal_app.transfer_budget, budgets[0]);
    }

    // The restarted reader recovers from the accepted leader's application
    // copy. Even the quorum cut had no completed confirmation in the child.
    var source = PreparedProcess.Source{ .identity = applicationIdentity(barrier.slot), .slot = decision.slot };
    var donor = try source.open(dir, PreparedProcess.applications[0]);
    defer donor.close();
    var budget = proposal_app.transfer_budget;
    read.inputs = source.input(&donor, &budget);
    const follower = try Managed.open(a, io, &log, read);
    defer follower.close();
    try e.expect(budget.objects < proposal_app.transfer_budget.objects);
    try e.expectEqualDeep(decision.slot, follower.data.directory.slot);
    const receipt = (try follower.data.resolve(caller, query)) orelse return error.MissingHistoricalReceipt;
    defer receipt.deinit(a);
    try e.expect(receipt.replayed);
    try e.expectEqual(decision.slot.generation, receipt.generation);
    try outcome.verify(receipt.bytes, q, query.digest, receipt.generation);
}
