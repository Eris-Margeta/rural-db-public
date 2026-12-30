//! Local RU-18 drill. Restart real transaction stores while the fixture
//! changes their simulated binary capabilities and failure-domain inventory.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const slots = @import("storage/transaction_slots.zig");
const placement = @import("storage/custody_placement.zig");
const replica = @import("storage/replica_check.zig");
const codec = @import("storage/replica_codec.zig");
const membership_fixture = @import("storage/replica_codec_test.zig");
const upgrade = @import("service/upgrade_readiness.zig");
const removal = upgrade.removal;
const e = std.testing;
const a = e.allocator;
const io = e.io;
const Io = std.Io;
const t = tx.types;

const old_format = 1;
const new_format = 2;
const scope: t.Scope = .{ .store_id = membership_fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
const control_scope: t.Scope = .{ .store_id = scope.store_id, .tenant_id = scope.tenant_id, .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const control_config: tx.Config = .{ .scope = control_scope, .epoch = 8, .authority = @splat(5), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(6), .authority = config.authority, .read = true, .write = true, .maintain = true };
const control_access: tx.Access = .{ .scope = control_scope, .epoch = control_config.epoch, .client = @splat(7), .authority = control_config.authority, .read = true, .write = true, .maintain = true };
const stream = "release/effects";
const payloads = [_][]const u8{ "accepted before the rollout", "a second acknowledged effect" };
const ack_names = [_][]const u8{ "ack-first", "ack-second" };

const Node = enum(u8) {
    atlas = 1,
    harbor,
    policy,
    temporary,

    fn id(self: Node) t.Id {
        return @splat(@intFromEnum(self));
    }

    fn name(self: Node) []const u8 {
        return @tagName(self);
    }
};

const nodes = std.enums.values(Node);
const data_nodes = [_]Node{ .atlas, .harbor, .temporary };
const voters = [_]t.Id{ Node.atlas.id(), Node.harbor.id(), Node.policy.id() };
const selected = [_]t.Id{ Node.atlas.id(), Node.harbor.id(), Node.temporary.id() };
const old: removal.Versions = .{ .min = old_format, .max = old_format };
const upgraded: removal.Versions = .{ .min = old_format, .max = new_format };
const losses = [_]placement.Loss{.{ .id = @splat(81), .targets = &.{.{ .domain = .node, .id = Node.harbor.id() }} }};

fn fact(index: usize) t.Fact {
    return .{ .stream = stream, .sequence = index + 1, .kind = 9, .schema = 1, .payload = arena.blake3Multihash(payloads[index]) };
}

fn request(row: *const t.Fact) t.Commit {
    return .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = row.sequence, .facts = row[0..1], .reply = row.payload };
}

fn syncDir(dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}

fn writeDurable(dir: Io.Dir, leaf: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, leaf, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn writeEffect(store: *tx.Store, index: usize) !tx.Result {
    const row = fact(index);
    return store.commitWithReply(access, request(&row), payloads[index]);
}

fn prepare(parent: Io.Dir) !void {
    try tx.create(a, io, parent, Node.atlas.name(), config, &.{});
    var store = try tx.open(a, io, parent, Node.atlas.name(), config);
    defer store.close();
    for (ack_names, 0..) |name, index| {
        const reply = try writeEffect(&store, index);
        defer reply.deinit(a);
        try e.expect(!reply.replayed);
        try e.expectEqual(index + 1, reply.generation);
        // The application records exactly the returned result outside the
        // store whose bytes and visible decisions it will later audit.
        const ack = try std.mem.concat(a, u8, &.{ &store.directory.slot.descriptor, reply.bytes });
        defer a.free(ack);
        try writeDurable(parent, name, ack);
        try syncDir(parent);
    }
}

fn readAck(parent: Io.Dir, index: usize) ![]u8 {
    const bytes = try parent.readFileAlloc(io, ack_names[index], a, .limited(1024));
    errdefer a.free(bytes);
    if (bytes.len <= @sizeOf(t.Hash)) return error.InvalidTestAcknowledgment;
    return bytes;
}

fn finalCut(parent: Io.Dir) !t.Hash {
    const ack = try readAck(parent, payloads.len - 1);
    defer a.free(ack);
    return ack[0..@sizeOf(t.Hash)].*;
}

fn verifyData(parent: Io.Dir, leaf: []const u8) !void {
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    const head = try store.describe(access, .{ .scope = scope });
    if (head.generation != payloads.len or !std.meta.eql(store.directory.slot.descriptor, try finalCut(parent))) return error.StaleDataCut;
    try e.expectEqual(payloads.len, (try store.frontier(access, stream)).sequence);
    try e.expectEqual(payloads.len, head.live_replies);
    for (payloads, 0..) |body, index| {
        const row = fact(index);
        const actual = try store.factPayload(access, stream, row.sequence, body.len);
        defer a.free(actual);
        try e.expectEqualStrings(body, actual);
        const raw = try tx.wire.encode(a, .{ .commit = request(&row) });
        defer a.free(raw);
        const reply = (try store.resolve(access, .{ .scope = scope, .client = access.client, .serial = row.sequence, .digest = tx.wire.digest(raw) })) orelse return error.MissingTestAcknowledgment;
        defer reply.deinit(a);
        const ack = try readAck(parent, index);
        defer a.free(ack);
        try e.expect(reply.replayed);
        try e.expectEqual(row.sequence, reply.generation);
        try e.expectEqualSlices(u8, ack[@sizeOf(t.Hash)..], reply.bytes);
    }
}

// Copy a stopped, private fixture store to independent files. Publish a
// replica only after all of its file and directory barriers have succeeded.
fn copyDirectory(source: Io.Dir, target: Io.Dir) !void {
    var walk = source.iterate();
    while (try walk.next(io)) |entry| switch (entry.kind) {
        .directory => {
            const from = try source.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false });
            defer from.close(io);
            try target.createDir(io, entry.name, .fromMode(0o700));
            const to = try target.openDir(io, entry.name, .{ .follow_symlinks = false });
            defer to.close(io);
            try copyDirectory(from, to);
        },
        .file => {
            const bytes = try source.readFileAlloc(io, entry.name, a, .limited(1 << 20));
            defer a.free(bytes);
            try writeDurable(target, entry.name, bytes);
        },
        else => return error.UnexpectedFixtureFile,
    };
    try syncDir(target);
}

fn replicate(parent: Io.Dir, node: Node) !void {
    const source = try parent.openDir(io, Node.atlas.name(), .{ .iterate = true, .follow_symlinks = false });
    defer source.close(io);
    const staging = "copy-in-progress";
    try parent.createDir(io, staging, .fromMode(0o700));
    errdefer parent.deleteTree(io, staging) catch {};
    const target = try parent.openDir(io, staging, .{ .follow_symlinks = false });
    defer target.close(io);
    try copyDirectory(source, target);
    const source_slot = try source.statFile(io, slots.names[0], .{ .follow_symlinks = false });
    const copied_slot = try target.statFile(io, slots.names[0], .{ .follow_symlinks = false });
    try e.expect(source_slot.inode != copied_slot.inode);
    try verifyData(parent, staging);
    try parent.rename(staging, parent, node.name(), io);
    try syncDir(parent);
}

const FloorWitness = struct {
    table: replica.InForce,
    plan: upgrade.evidence.Plan,
    const required = [_]codec.Name{codec.Name.init("atlas") catch unreachable};

    fn init(parent: Io.Dir) !FloorWitness {
        const table = try replica.tableFromDisk(scope.store_id, &membership_fixture.example_table);
        return .{ .table = table, .plan = .{
            .scope = scope,
            .configuration = @splat(18),
            .membership = replica.TableStamp.fromTable(table),
            .revision = 1,
            .current = old_format,
            .target = new_format,
            .cut = try finalCut(parent),
            .requirements = try upgrade.requirements(&required),
        } };
    }

    fn current(ctx: *anyopaque) !replica.InForce {
        const self: *const FloorWitness = @ptrCast(@alignCast(ctx));
        return self.table;
    }

    fn allow(ctx: *anyopaque, proposed: upgrade.evidence.Plan) bool {
        const self: *const FloorWitness = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.plan, proposed);
    }

    fn refuseReport(_: *anyopaque, _: upgrade.evidence.Statement) bool {
        return false;
    }

    fn check(self: *FloorWitness, parent: Io.Dir) !void {
        var store = try tx.open(a, io, parent, Node.policy.name(), control_config);
        defer store.close();
        const journal: upgrade.Journal = .{
            .store = &store,
            .access = control_access,
            .plan = self.plan,
            .required = &required,
            .policy = .{ .context = self, .current = current, .allow = allow, .attest = refuseReport },
        };
        try journal.checkWriter(old_format);
        try e.expectError(error.WrongFloor, journal.checkWriter(new_format));
        try e.expectEqual(null, try journal.floor());
    }
};

const Fleet = struct {
    dir: Io.Dir,
    offline: Io.Dir,
    floor: FloorWitness,
    profiles: [nodes.len]removal.Versions = @splat(old),
    inventory_version: u64 = 1,

    fn profile(self: *Fleet, node: Node) *removal.Versions {
        return &self.profiles[@intFromEnum(node) - 1];
    }

    fn available(self: *const Fleet, node: Node) !bool {
        const info = self.dir.statFile(io, node.name(), .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        if (info.kind != .directory) return error.UnexpectedFixtureFile;
        return true;
    }

    fn members(self: *const Fleet) ![nodes.len]removal.Member {
        var result: [nodes.len]removal.Member = undefined;
        for (&result, nodes, self.profiles) |*member, node, caps| {
            const n = @intFromEnum(node);
            member.* = .{
                .id = node.id(),
                .device = @splat(n + 10),
                .physical = .{ .parent = @splat(n + 20), .controller = @splat(n + 30), .site = @splat(n + 40) },
                .tier = .zero,
                .enrolled = true,
                .available = try self.available(node),
                .readable = caps,
                .writable = caps,
            };
        }
        return result;
    }

    fn inspectCopy(self: *const Fleet, node: Node) !bool {
        if (!try self.available(node)) return false;
        verifyData(self.dir, node.name()) catch |err| switch (err) {
            error.StaleDataCut => return false,
            else => return err,
        };
        return true;
    }

    fn assess(self: *const Fleet, removed: Node) !removal.Assessment {
        const roster = try self.members();
        var observed: [data_nodes.len]bool = undefined;
        for (&observed, data_nodes) |*verified, node| verified.* = try self.inspectCopy(node);
        var holders: [payloads.len][data_nodes.len]placement.Holder = undefined;
        var objects: [payloads.len]removal.Object = undefined;
        for (&holders, &objects, 0..) |*inventory, *object, index| {
            const row = fact(index);
            const reference: placement.Ref = .{ .scope = scope, .root = row.payload, .generation = row.sequence, .length = payloads[index].len, .class = .public, .encoding = .plain };
            const policy: placement.Policy = .{
                .id = @splat(61),
                .version = 1,
                .scope = scope,
                .owner = access.client,
                .class = .public,
                .encoding = .plain,
                .min_copies = 2,
                .min_trusted = 2,
                .min_sites = 2,
                .min_key_paths = 0,
                .max_verification_age = 1,
                .loss_set = try placement.lossDigest(&losses),
            };
            for (inventory, data_nodes, observed) |*holder, node, verified| {
                const member = roster[@intFromEnum(node) - 1];
                holder.* = .{
                    .id = member.id,
                    .physical = member.physical,
                    .enrolled = member.enrolled,
                    .classes = placement.Class.public.bit(),
                    .tier = member.tier,
                    .durable = true,
                    .use = .{ .data = .{ .capacity = 1 << 20 } },
                    .verified = if (verified) .{
                        .holder = member.id,
                        .reference = reference,
                        .inventory_version = self.inventory_version,
                        .policy_id = policy.id,
                        .policy_version = policy.version,
                        .observed_at = self.inventory_version,
                        .kind = .full_copy,
                    } else null,
                };
            }
            object.* = .{
                .inventory = .{ .version = self.inventory_version, .holders = inventory },
                .policy = policy,
                .request = .{
                    .reference = reference,
                    .owner = policy.owner,
                    .inventory_version = self.inventory_version,
                    .policy_id = policy.id,
                    .policy_version = policy.version,
                    .policy_floor = policy.version,
                    .now = self.inventory_version,
                    .losses = &losses,
                },
                .selected = &selected,
            };
        }
        return removal.check(.{ .inventory_version = self.inventory_version, .members = &roster, .current = &voters, .remove = removed.id(), .format = old_format, .objects = &objects });
    }

    fn move(self: *Fleet, node: Node, draining: bool) !void {
        const from = if (draining) self.dir else self.offline;
        const to = if (draining) self.offline else self.dir;
        try from.rename(node.name(), to, node.name(), io);
        try syncDir(from);
        try syncDir(to);
        self.inventory_version += 1;
    }

    fn restart(self: *Fleet, node: Node) !void {
        const allowed = try self.assess(node);
        try e.expectEqual(payloads.len, allowed.objects_checked);
        try e.expectEqualDeep(removal.Majority{ .configured = 3, .required = 2, .surviving = 2 }, allowed.current);
        try self.move(node, true);
        try e.expect(!try self.available(node));
        var survivors: usize = 0;
        for (data_nodes) |candidate| {
            if (try self.inspectCopy(candidate)) survivors += 1;
        }
        try e.expectEqual(if (node == .policy) @as(usize, 3) else 2, survivors);
        self.profile(node).* = upgraded;
        try self.move(node, false);
        try self.floor.check(self.dir);
        if (node != .policy) try verifyData(self.dir, node.name());
    }
};

test "transaction upgrade roll preserves acknowledged payloads through each checked removal" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try prepare(tmp.dir);
    try replicate(tmp.dir, .harbor);
    try tx.create(a, io, tmp.dir, Node.policy.name(), control_config, &.{});
    const offline = try tmp.dir.createDirPathOpen(io, "offline", .{});
    defer offline.close(io);
    var fleet: Fleet = .{ .dir = tmp.dir, .offline = offline, .floor = try FloorWitness.init(tmp.dir) };
    try fleet.floor.check(tmp.dir);

    // A real but stale staged copy must earn no custody for the current cut.
    try tx.create(a, io, tmp.dir, Node.temporary.name(), config, &.{});
    {
        var stale = try tx.open(a, io, tmp.dir, Node.temporary.name(), config);
        defer stale.close();
        (try writeEffect(&stale, 0)).deinit(a);
    }
    try e.expectError(error.StaleDataCut, verifyData(tmp.dir, Node.temporary.name()));
    try e.expectError(error.CustodyShortfall, fleet.assess(.atlas));
    try tmp.dir.rename(Node.temporary.name(), offline, "stale-temporary", io);
    try replicate(tmp.dir, .temporary);

    try fleet.move(.policy, true);
    try e.expectError(error.CurrentQuorumShortfall, fleet.assess(.atlas));
    try fleet.move(.policy, false);
    try fleet.move(.temporary, true);
    try e.expectError(error.CustodyShortfall, fleet.assess(.atlas));
    try fleet.move(.temporary, false);

    try fleet.restart(.atlas);
    try e.expectEqualDeep(upgraded, fleet.profile(.atlas).*);
    try e.expectEqualDeep(old, fleet.profile(.harbor).*);
    fleet.profile(.policy).* = .{ .min = new_format, .max = new_format };
    try e.expectError(error.CurrentQuorumShortfall, fleet.assess(.harbor));
    fleet.profile(.policy).* = old;
    try fleet.restart(.harbor);
    try fleet.restart(.policy);
    // With both permanent replicas back, temporary custody can be retired.
    const retirement = try fleet.assess(.temporary);
    try e.expectEqual(payloads.len, retirement.objects_checked);
    try e.expectEqual(3, retirement.current.surviving);
    try fleet.move(.temporary, true);
    try verifyData(tmp.dir, Node.atlas.name());
    try verifyData(tmp.dir, Node.harbor.name());
    try fleet.floor.check(tmp.dir);
}
