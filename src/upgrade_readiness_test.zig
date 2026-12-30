//! RU-18 readiness evidence from two enrolled members and a separate control domain.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const slots = @import("storage/transaction_slots.zig");
const replica = @import("storage/replica_check.zig");
const codec = @import("storage/replica_codec.zig");
const fixture = @import("storage/replica_codec_test.zig");
const witness_journal = @import("storage/writer_witness.zig");
const s = @import("service/upgrade_statement.zig");
const u = @import("service/upgrade_readiness.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const data_scope: t.Scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
const control_scope: t.Scope = .{ .store_id = fixture.store_id, .tenant_id = data_scope.tenant_id, .domain_id = @splat(3) };
const data_config: tx.Config = .{ .scope = data_scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const control_config: tx.Config = .{ .scope = control_scope, .epoch = 8, .authority = @splat(5), .max_replies = 32 };
const data_access: tx.Access = .{ .scope = data_scope, .epoch = data_config.epoch, .client = @splat(6), .authority = data_config.authority, .read = true, .write = true, .maintain = true };
const control_access: tx.Access = .{ .scope = control_scope, .epoch = control_config.epoch, .client = @splat(7), .authority = control_config.authority, .read = true, .write = true, .maintain = true };
const configuration: t.Digest = @splat(8);
const required = [_]codec.Name{
    codec.Name.init("atlas") catch unreachable,
    codec.Name.init("harbor") catch unreachable,
};
const boot_ids: [2]t.Id = .{ @splat(11), @splat(12) };
const builds: [2]t.Digest = .{ @splat(13), @splat(14) };
const data_leaf = "data";
const control_leaf = "control";

const MemberTable = struct {
    bytes: [codec.table_header_len + 3 * codec.row_len + codec.signature_len]u8 = undefined,
    active: replica.InForce = undefined,

    fn init(self: *MemberTable) !void {
        const previous = try replica.tableFromDisk(fixture.store_id, &fixture.example_table);
        const admin = try fixture.Id.init("administrator");
        var rows: [3]codec.Row = undefined;
        for (&rows, 0..) |*row, i| row.* = try previous.table.row(i);
        // The example harbor device is a keeper. Enroll it as a member for
        // the two-writer deployment whose readiness this fixture models.
        for (&rows) |*row| if (row.node.eql(required[1])) {
            row.role = .member;
        };
        const message = try codec.Table.encodeMessage(&self.bytes, .{
            .store_id = fixture.store_id,
            .version = previous.table.version() + 1,
            .signed_by = admin.key,
            .admin_key = admin.key,
        }, &rows);
        @memcpy(self.bytes[message.len..], &(try admin.sign(message)));
        self.active = (try replica.checkTable(fixture.store_id, &self.bytes, .{ .admin_key = admin.key, .floor = previous.table.version() }, previous)).accepted;
    }
};

const Host = struct {
    table: replica.InForce,
    plan: s.Plan,
    downgrade: [2]t.Hash,
    boots: [2]t.Id = boot_ids,
    revoked: [2]bool = @splat(false),

    fn current(context: *anyopaque) !replica.InForce {
        const self: *const Host = @ptrCast(@alignCast(context));
        return self.table;
    }

    fn allow(context: *anyopaque, proposed: s.Plan) bool {
        const self: *const Host = @ptrCast(@alignCast(context));
        return std.meta.eql(self.plan, proposed);
    }

    fn attest(context: *anyopaque, report: s.Statement) bool {
        const self: *const Host = @ptrCast(@alignCast(context));
        if (!std.meta.eql(self.plan, report.plan)) return false;
        for (required, 0..) |node, i| {
            if (node.eql(report.node)) {
                return !self.revoked[i] and std.meta.eql(self.boots[i], report.boot) and
                    std.meta.eql(builds[i], report.build) and std.meta.eql(self.downgrade[i], report.downgrade);
            }
        }
        return false;
    }

    fn journal(self: *Host, store: *tx.Store) u.Journal {
        return .{
            .store = store,
            .access = control_access,
            .plan = self.plan,
            .required = &required,
            .policy = .{ .context = self, .current = current, .allow = allow, .attest = attest },
        };
    }

    fn statement(self: *const Host, index: usize) s.Statement {
        const node = required[index];
        return .{
            .plan = self.plan,
            .node = node,
            .device = self.table.find(node).?.machine,
            .boot = self.boots[index],
            .build = builds[index],
            .read_min = 1,
            .read_max = 4,
            .write_min = 1,
            .write_max = 4,
            .downgrade = self.downgrade[index],
        };
    }
};

fn sign(statement: s.Statement, comptime node: []const u8) !s.Signed {
    const signer = try fixture.Id.init(node);
    const message = try statement.message();
    return .{ .statement = statement, .signature = try signer.sign(&message) };
}

fn plan(table: replica.InForce, revision: u64, old: u16, target: u16, cut: t.Hash) !s.Plan {
    return .{
        .scope = data_scope,
        .configuration = configuration,
        .membership = replica.TableStamp.fromTable(table),
        .revision = revision,
        .current = old,
        .target = target,
        .cut = cut,
        .requirements = try u.requirements(&required),
    };
}

fn commitData(store: *tx.Store, serial: u64, body: []const u8) !t.Hash {
    const hash = try store.stage(data_access, body);
    const result = try store.commit(data_access, .{
        .scope = data_scope,
        .client = data_access.client,
        .epoch = data_access.epoch,
        .serial = serial,
        .reply = hash,
    });
    defer result.deinit(a);
    return store.directory.slot.descriptor;
}

fn initStores(parent: std.Io.Dir, membership: *MemberTable) !void {
    try membership.init();
    try tx.create(a, io, parent, data_leaf, data_config, &.{});
    try tx.create(a, io, parent, control_leaf, control_config, &.{});
}

fn setupHost(membership: *const MemberTable, control: *tx.Store, cut: t.Hash) !Host {
    return .{
        .table = membership.active,
        .plan = try plan(membership.active, 1, 1, 2, cut),
        .downgrade = .{
            try control.stage(control_access, "approved downgrade evidence for atlas"),
            try control.stage(control_access, "approved downgrade evidence for harbor"),
        },
    };
}

const Quota = struct {
    attempts: usize = 0,

    fn allow(_: *anyopaque, _: t.Id, _: t.Request) bool {
        return true;
    }

    fn inspect(_: *anyopaque, _: t.Id) bool {
        return true;
    }

    fn deny(context: *anyopaque, _: t.Id, _: usize) bool {
        const self: *Quota = @ptrCast(@alignCast(context));
        self.attempts += 1;
        return false;
    }

    fn policy(self: *Quota) tx.Policy {
        return .{ .context = self, .allow = allow, .allow_stage = deny, .allow_inspect = inspect };
    }
};

const Cut = struct {
    lost: bool = false,

    fn interrupt(context: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *Cut = @ptrCast(@alignCast(context));
        self.lost = true;
        return error.InjectedUpgradeReplyLoss;
    }
};

fn expectFloor(j: u.Journal, revision: u64, format: u16, cut: t.Hash) !void {
    const observed = (try j.floor()) orelse return error.MissingDurableFloor;
    try e.expectEqual(revision, observed.revision);
    try e.expectEqual(format, observed.format);
    try e.expectEqual(cut, observed.cut);
}

test "transaction upgrade readiness reopens both reports and replays one lost cutover before advancing again" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var membership: MemberTable = undefined;
    try initStores(tmp.dir, &membership);
    var data = try tx.open(a, io, tmp.dir, data_leaf, data_config);
    defer data.close();
    const first_cut = try commitData(&data, 1, "durable data at format one");

    var host: Host = undefined;
    var recorded_at: u64 = undefined;
    var recorded_bytes: []u8 = undefined;
    {
        var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
        defer control.close();
        host = try setupHost(&membership, &control, first_cut);
        const j = host.journal(&control);
        try e.expectEqual(null, try j.floor());
        try j.checkWriter(1);
        try e.expectError(error.WrongFloor, j.checkWriter(2));

        try e.expectError(error.MissingReadiness, j.advance(1));
        const first = try j.record(1, try sign(host.statement(0), "atlas"));
        defer first.deinit(a);
        try e.expect(!first.replayed);
        try e.expectError(error.MissingReadiness, j.advance(2));
        try e.expectEqual(null, try j.floor());
        try e.expectEqual(first.generation, control.directory.slot.generation);
        recorded_at = first.generation;
        recorded_bytes = try a.dupe(u8, first.bytes);
    }
    defer a.free(recorded_bytes);

    var cutover_at: u64 = undefined;
    {
        var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
        defer control.close();
        const j = host.journal(&control);
        const atlas = try sign(host.statement(0), "atlas");
        const harbor = try sign(host.statement(1), "harbor");
        var quota: Quota = .{};
        var metered = j;
        metered.access.policy = quota.policy();
        try e.expectError(error.AccessDenied, control.stage(metered.access, "outside the readiness staging quota"));
        const replay = try metered.record(1, atlas);
        defer replay.deinit(a);
        try e.expect(replay.replayed);
        try e.expectEqual(recorded_at, replay.generation);
        try e.expectEqualSlices(u8, recorded_bytes, replay.bytes);
        try e.expectEqual(1, quota.attempts);
        // A differently signed, valid report cannot overwrite the saved serial.
        try e.expectError(error.OperationConflict, j.record(1, harbor));
        try e.expectEqual(recorded_at, control.directory.slot.generation);

        const second = try j.record(2, harbor);
        defer second.deinit(a);
        try e.expect(!second.replayed);
        try e.expectEqual(null, try j.floor());
        try j.checkWriter(1);
        cutover_at = second.generation + 1;
        var cut: Cut = .{};
        control.hook = .{ .context = &cut, .visit = Cut.interrupt };
        try e.expectError(error.OutcomeUnknown, j.advance(3));
        try e.expect(cut.lost);
        try e.expectError(error.OutcomeUnknown, j.floor());
    }

    var second_cut: t.Hash = undefined;
    {
        var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
        defer control.close();
        const first_plan = host.plan;
        const j = host.journal(&control);
        try expectFloor(j, 1, 2, first_cut);
        try e.expectError(error.WrongFloor, j.checkWriter(1));
        try j.checkWriter(2);
        try e.expectError(error.WrongFloor, j.checkWriter(3));

        var quota: Quota = .{};
        var metered = j;
        metered.access.policy = quota.policy();
        const replay = try metered.advance(3);
        defer replay.deinit(a);
        try e.expect(replay.replayed);
        try e.expectEqual(cutover_at, replay.generation);
        const repeated = try metered.advance(3);
        defer repeated.deinit(a);
        try e.expect(repeated.replayed);
        try e.expectEqualSlices(u8, replay.bytes, repeated.bytes);
        try e.expectEqual(0, quota.attempts);
        try e.expectEqual(cutover_at, control.directory.slot.generation);
        try e.expectError(error.StalePlan, j.advance(4));

        // This is a new committed data cut witnessed independently by the
        // host. Previously signed readiness reports cover the old cut only.
        second_cut = try commitData(&data, 2, "durable data at format two");
        host.plan = try plan(membership.active, 3, 2, 3, second_cut);
        try e.expectError(error.StalePlan, host.journal(&control).advance(4));
        host.plan = try plan(membership.active, 2, 2, 3, second_cut);
        host.downgrade = .{
            try control.stage(control_access, "atlas downgrade evidence for the second cut"),
            try control.stage(control_access, "harbor downgrade evidence for the second cut"),
        };
        const next = host.journal(&control);
        try e.expectEqual(first_plan.revision + 1, host.plan.revision);
        try e.expectError(error.MissingReadiness, next.advance(4));
        const atlas = try next.record(4, try sign(host.statement(0), "atlas"));
        defer atlas.deinit(a);
        try e.expectError(error.MissingReadiness, next.advance(5));
        const harbor = try next.record(5, try sign(host.statement(1), "harbor"));
        defer harbor.deinit(a);
        const advanced = try next.advance(6);
        defer advanced.deinit(a);
        try e.expect(!advanced.replayed);
        try e.expectEqual(cutover_at + 3, advanced.generation);
        try expectFloor(next, 2, 3, second_cut);
        try e.expectError(error.WrongFloor, next.checkWriter(2));
        try next.checkWriter(3);
    }

    var clean = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer clean.close();
    const final = host.journal(&clean);
    try expectFloor(final, 2, 3, second_cut);
    try e.expectError(error.WrongFloor, final.checkWriter(1));
    try e.expectError(error.WrongFloor, final.checkWriter(2));
    try final.checkWriter(3);
}

test "transaction upgrade readiness rechecks revocation and boot replacement before using durable reports" {
    const Removal = enum { revoked, replaced_boot };
    for (std.enums.values(Removal)) |removal| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        var membership: MemberTable = undefined;
        try initStores(tmp.dir, &membership);
        var data = try tx.open(a, io, tmp.dir, data_leaf, data_config);
        defer data.close();
        const first_cut = try commitData(&data, 1, "data for readiness revocation");
        var host: Host = undefined;
        var reports_at: u64 = undefined;
        {
            var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
            defer control.close();
            host = try setupHost(&membership, &control, first_cut);
            const j = host.journal(&control);
            const evidence = host.statement(0);
            try e.expectError(error.BadSignature, j.record(1, try sign(evidence, "harbor")));
            var wrong_device = evidence;
            wrong_device.device = host.statement(1).device;
            try e.expectError(error.WrongDevice, j.record(1, try sign(wrong_device, "atlas")));
            var unqualified = evidence;
            unqualified.build[0] ^= 0x80;
            try e.expectError(error.AccessDenied, j.record(1, try sign(unqualified, "atlas")));
            const atlas = try j.record(1, try sign(host.statement(0), "atlas"));
            defer atlas.deinit(a);
            const harbor = try j.record(2, try sign(host.statement(1), "harbor"));
            defer harbor.deinit(a);
            reports_at = harbor.generation;
        }
        switch (removal) {
            .revoked => host.revoked[1] = true,
            .replaced_boot => host.boots[1][0] ^= 0x80,
        }
        var reopened = try tx.open(a, io, tmp.dir, control_leaf, control_config);
        defer reopened.close();
        const stale = host.journal(&reopened);
        try e.expectError(error.AccessDenied, stale.advance(3));
        try e.expectEqual(reports_at, reopened.directory.slot.generation);
        try e.expectEqual(null, try stale.floor());
        try stale.checkWriter(1);
        try e.expectError(error.WrongFloor, stale.checkWriter(2));
        if (removal == .replaced_boot) {
            host.downgrade[1] = try reopened.stage(control_access, "harbor downgrade evidence on the replacement boot");
            const refreshed = try stale.record(3, try sign(host.statement(1), "harbor"));
            defer refreshed.deinit(a);
            try e.expect(!refreshed.replayed);
            try e.expectEqual(reports_at + 1, refreshed.generation);
            const advanced = try stale.advance(4);
            defer advanced.deinit(a);
            try e.expect(!advanced.replayed);
            try expectFloor(stale, 1, 2, first_cut);
            try stale.checkWriter(2);
            try e.expectError(error.WrongFloor, stale.checkWriter(1));
        }
    }
}

test "transaction upgrade readiness denies raw floor writes even from maintenance" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, control_leaf, control_config, &.{});
    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    const staged = try control.stage(control_access, "staged forged floor");
    const reserved = "\x00rural/upgrade/1/floor/" ++ data_scope.domain_id;
    const ordinary = "migration/report";
    const request: t.Commit = .{
        .scope = control_scope,
        .client = control_access.client,
        .epoch = control_access.epoch,
        .serial = 1,
        .reply = staged,
    };
    var forged = request;
    forged.expected = &.{
        .{ .key = reserved, .generation = 0 },
        .{ .key = ordinary, .generation = 0 },
    };
    forged.writes = &.{
        .{ .key = reserved, .address = staged },
        .{ .key = ordinary, .address = staged },
    };
    try e.expectError(error.AccessDenied, control.commit(control_access, forged));
    try e.expectEqual(0, control.directory.slot.generation);
    var valid = request;
    valid.expected = &.{.{ .key = ordinary, .generation = 0 }};
    valid.writes = &.{.{ .key = ordinary, .address = staged }};
    const accepted = try control.commit(control_access, valid);
    defer accepted.deinit(a);
    try e.expectEqual(1, accepted.generation);
}

const witness_scope: t.Scope = .{ .store_id = @splat(21), .tenant_id = @splat(22), .domain_id = @splat(23) };
const witness_config: tx.Config = .{ .scope = witness_scope, .epoch = 9, .authority = @splat(24), .max_replies = 32 };
const witness_access: tx.Access = .{ .scope = witness_scope, .epoch = witness_config.epoch, .client = @splat(25), .authority = witness_config.authority, .read = true, .write = true, .maintain = true };

fn allowWitness(_: *anyopaque, attempt: witness_journal.Attempt) bool {
    // Both installations close normally and durably release their old life.
    // No ambiguous owner replacement is authorized by this fixture.
    return attempt.operation != .acquire or attempt.previous_life == null;
}

// BEGIN VECTORS
const predictions =
    \\ready 1 2 1
    \\advance 2 3 1
    \\stale 2 3 1
    \\suffix 2 3 2
    \\replay 2 3 2
;
// END VECTORS

fn predict(rows: *std.mem.SplitIterator(u8, .scalar), label: []const u8, c: *u.Controller) !void {
    const data = try c.owner.current(c.owner.context, c.identity);
    const fmt = if (try c.journal.floor()) |f| f.format else c.journal.plan.current;
    var buf: [128]u8 = undefined;
    const observed = try std.fmt.bufPrint(&buf, "{s} {d} {d} {d}", .{ label, fmt, c.journal.store.directory.slot.generation, data.generation });
    try e.expectEqualStrings(rows.next() orelse return error.MissingPrediction, observed);
}

fn approveBuild(ctx: *anyopaque, build: t.Digest, _: u.removal.Versions, _: u.removal.Versions) bool {
    const enabled: *const bool = @ptrCast(@alignCast(ctx));
    return enabled.* and std.meta.eql(build, builds[0]);
}

test "transaction upgrade readiness fences a live protected writer and resumes only the new format (Bend2)" {
    var rows = std.mem.splitScalar(u8, predictions, '\n');
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var membership: MemberTable = undefined;
    try membership.init();
    try tx.createProtected(a, io, tmp.dir, data_leaf, data_config, &.{});
    try tx.create(a, io, tmp.dir, control_leaf, control_config, &.{});
    try tx.create(a, io, tmp.dir, "witness", witness_config, &.{});
    const identity = (try tx.inspectProtected(a, io, tmp.dir, data_leaf, data_config)).identity;
    var journal_store = try tx.open(a, io, tmp.dir, "witness", witness_config);
    defer journal_store.close();
    var witness_context: u8 = 0;
    var witness = try witness_journal.Witness.init(&journal_store, witness_access, identity, .{ .context = &witness_context, .allow = allowWitness });
    try witness.enroll();
    const owner = witness.authority();
    const first_cut = cut: {
        var bootstrap = data_config;
        bootstrap.writer = owner;
        var first = try tx.open(a, io, tmp.dir, data_leaf, bootstrap);
        defer first.close();
        break :cut try commitData(&first, 1, "protected format-one prefix");
    };

    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    var host = try setupHost(&membership, &control, first_cut);
    var controller: u.Controller = .{ .journal = host.journal(&control), .identity = identity, .owner = owner };
    const before = try tx.inspectProtected(a, io, tmp.dir, data_leaf, data_config);
    try controller.negotiate(1);
    try e.expectError(error.WrongFloor, controller.negotiate(2));
    var old: u.Writer = .{ .controller = &controller, .format = 1 };
    var old_config = data_config;
    old_config.writer = old.authority();
    const cutover_bytes = cutover: {
        var live_old = try tx.open(a, io, tmp.dir, data_leaf, old_config);
        defer live_old.close();
        try e.expectEqual(first_cut, live_old.directory.slot.descriptor);
        const unused = try live_old.stage(data_access, "unpublished old-format value");
        const atlas = try controller.journal.record(1, try sign(host.statement(0), "atlas"));
        defer atlas.deinit(a);
        const harbor = try controller.journal.record(2, try sign(host.statement(1), "harbor"));
        defer harbor.deinit(a);

        try predict(&rows, "ready", &controller);
        const issued = try controller.advance(3);
        defer issued.deinit(a);
        try predict(&rows, "advance", &controller);
        try e.expect(!issued.replayed);
        try expectFloor(controller.journal, 1, 2, first_cut);
        try e.expectError(error.WriterFenced, live_old.commit(data_access, .{
            .scope = data_scope,
            .client = data_access.client,
            .epoch = data_access.epoch,
            .serial = 2,
            .reply = unused,
        }));
        try e.expectEqual(first_cut, live_old.directory.slot.descriptor);
        try predict(&rows, "stale", &controller);
        break :cutover try a.dupe(u8, issued.bytes);
    };
    defer a.free(cutover_bytes);
    try e.expectError(error.WrongFloor, tx.open(a, io, tmp.dir, data_leaf, old_config));

    var new: u.Writer = .{ .controller = &controller, .format = 2 };
    var new_config = data_config;
    new_config.writer = new.authority();
    const suffix = committed: {
        var current = try tx.open(a, io, tmp.dir, data_leaf, new_config);
        defer current.close();
        const next = try commitData(&current, 2, "protected format-two suffix");
        try e.expectEqual(2, current.directory.slot.generation);
        try e.expectEqual(first_cut, current.directory.slot.previous.?);
        break :committed next;
    };
    const certified = try owner.current(owner.context, identity);
    try e.expectEqual(suffix, certified.descriptor);
    try predict(&rows, "suffix", &controller);

    const replay = try controller.advance(3);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqualSlices(u8, cutover_bytes, replay.bytes);
    try e.expectEqual(3, control.directory.slot.generation);
    try predict(&rows, "replay", &controller);
    try e.expectEqual(null, rows.next());

    try e.expectError(error.WrongFloor, controller.negotiate(1));
    try controller.negotiate(2);
    const after = try tx.inspectProtected(a, io, tmp.dir, data_leaf, data_config);
    var approved = true;
    var program = u.Candidate{ .build = builds[0], .readable = .{ .min = 1, .max = 1 }, .writable = .{ .min = 1, .max = 2 }, .context = &approved, .approved = approveBuild };
    try e.expectError(error.IncompatibleFloor, controller.rollback(after, program));
    program.readable.max = 2;
    program.readable.min = 2;
    try e.expectError(error.IncompatibleFloor, controller.rollback(after, program));
    program.readable.min = 1;
    try e.expectError(error.WrongDataCut, controller.rollback(before, program));
    var compatible = try controller.rollback(after, program);
    var rollback_config = data_config;
    rollback_config.writer = compatible.authority();
    {
        var rollback = try tx.open(a, io, tmp.dir, data_leaf, rollback_config);
        defer rollback.close();
        try e.expectEqualDeep(certified, rollback.directory.slot);
        for ([_][]const u8{ "protected format-one prefix", "protected format-two suffix" }, 1..) |body, serial| {
            const exact = try rollback.commit(data_access, .{ .scope = data_scope, .client = data_access.client, .epoch = data_access.epoch, .serial = serial, .reply = @import("storage/arena.zig").blake3Multihash(body) });
            defer exact.deinit(a);
            try e.expect(exact.replayed);
            try e.expectEqual(serial, exact.generation);
        }
        approved = false;
        try e.expectError(error.WriterFenced, rollback.stage(data_access, "revoked build"));
    }

    // Even fresh, valid reports cannot authorize a plan whose named data cut
    // is no longer the independent witness's current durable cut.
    host.plan = try plan(membership.active, 2, 2, 3, first_cut);
    controller.journal = host.journal(&control);
    const atlas = try controller.journal.record(4, try sign(host.statement(0), "atlas"));
    defer atlas.deinit(a);
    const harbor = try controller.journal.record(5, try sign(host.statement(1), "harbor"));
    defer harbor.deinit(a);
    try e.expectError(error.WrongDataCut, controller.advance(6));
    try expectFloor(controller.journal, 1, 2, first_cut);
    try e.expectEqual(5, control.directory.slot.generation);
    try e.expectEqualDeep(certified, try owner.current(owner.context, identity));
}

test "transaction upgrade readiness fences a live journal with missing committed downgrade evidence" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var membership: MemberTable = undefined;
    try initStores(tmp.dir, &membership);
    var data = try tx.open(a, io, tmp.dir, data_leaf, data_config);
    defer data.close();
    const first_cut = try commitData(&data, 1, "data whose downgrade proof will be removed");
    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    var host = try setupHost(&membership, &control, first_cut);
    const j = host.journal(&control);

    const atlas = try j.record(1, try sign(host.statement(0), "atlas"));
    defer atlas.deinit(a);
    const harbor = try j.record(2, try sign(host.statement(1), "harbor"));
    defer harbor.deinit(a);
    try e.expectEqual(null, try j.floor());
    const address = @import("storage/arena.zig").hexName(host.downgrade[1]);
    try control.directory.data.dir.deleteFile(io, address[4..6].* ++ "/" ++ address);
    try e.expectError(error.Corrupt, j.advance(3));
    try e.expectError(error.OutcomeUnknown, j.floor());
}
