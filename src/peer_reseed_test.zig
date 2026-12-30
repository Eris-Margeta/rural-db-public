const std = @import("std");
const e = std.testing;
const io = e.io;
const a = e.allocator;
const reseed = @import("service/peer_reseed.zig");
const rejoin = @import("service/peer_rejoin.zig");
const peer = @import("service/peer_session.zig");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const codec = @import("storage/replica_codec.zig");
const check = @import("storage/replica_check.zig");
const fixture = @import("storage/replica_codec_test.zig");
const arena = @import("storage/arena.zig");

const scope: t.Scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
const config: tx.Config = .{ .scope = scope, .epoch = 8, .authority = @splat(3), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .client = @splat(4), .epoch = config.epoch, .authority = config.authority, .read = true, .write = true, .maintain = true };
const clean = "verified content at the seed cut";
const erased = "content retained by the stale backup";
const orphan = "staged value outside the committed cut";
const formats: peer.Versions = .{ .min = 2, .max = 2 };

fn position(seq: u64) codec.Position {
    return .{ .seq = seq, .hash = .{ 0x12, 0x20 } ++ @as([32]u8, @splat(@intCast(seq))) };
}

fn blobPath(hash: t.Hash) [71]u8 {
    const name = arena.hexName(hash);
    return name[4..6].* ++ "/".* ++ name;
}

fn write(parent: std.Io.Dir, name: []const u8, value: []const u8) !reseed.Image {
    try tx.create(a, io, parent, name, config, &.{});
    var store = try tx.open(a, io, parent, name, config);
    defer store.close();
    const blob = try store.stage(access, value);
    _ = try store.stage(access, orphan);
    const result = try store.commit(access, .{
        .scope = scope,
        .client = access.client,
        .epoch = config.epoch,
        .serial = 1,
        .expected = &.{.{ .key = "current", .generation = 0 }},
        .writes = &.{.{ .key = "current", .address = blob }},
        .reply = blob,
    });
    defer result.deinit(a);
    return .{
        .slot = store.directory.slot,
        .genesis = store.directory.genesis,
        .max_replies = config.max_replies,
        .authority = config.authority,
    };
}

const Control = struct {
    live: rejoin.Current,
    local_policy: ?rejoin.Policy,
    donor_calls: usize = 0,
    denied: ?t.Hash = null,
    hide: ?t.Hash = null,
    corrupt: ?t.Hash = null,
    interrupt: ?reseed.Step = null,
    change: ?reseed.Step = null,

    fn init(image: reseed.Image) !Control {
        const admin = try fixture.Id.init("administrator");
        const pin: check.Pin = .{ .admin_key = admin.key, .floor = 7 };
        const table = (try check.checkTable(scope.store_id, &fixture.example_table, pin, null)).accepted;
        const atlas = table.find(fixture.name("atlas")).?;
        const harbor = table.find(fixture.name("harbor")).?;
        const membership: peer.DurablePolicy = .{
            .pin = pin,
            .table = table,
            .formats = .{ .reader = 2, .writer = 2 },
            .trust = .{ .store_id = scope.store_id, .pin = pin, .current = check.TableStamp.fromTable(table) },
        };
        const rules: rejoin.Rules = .{
            .revision = 6,
            .digest = @splat(7),
            .epoch = config.epoch,
            .retention = 7,
            .erasure = 12,
            .revocation = 14,
            .read_format = 2,
            .write_format = 2,
            .key = .unsealed,
        };
        return .{
            .live = .{
                .binding = .{ .scope = scope, .channel = .{
                    .incarnation = 1,
                    .binding = @splat(3),
                    .store = scope.store_id,
                    .outer_payload = 4096,
                    .scope = scope,
                    .local = .{ .device = .{ .node = atlas.node, .key = atlas.key, .machine = atlas.machine }, .life = @splat(4) },
                    .remote = .{ .device = .{ .node = harbor.node, .key = harbor.key, .machine = harbor.machine }, .life = @splat(5) },
                } },
                .membership = membership,
                .rules = rules,
                .head = position(10),
                .seed = .{ .cut = position(10), .image = try image.address() },
            },
            .local_policy = .{ .membership = try membership.stamp(scope.store_id), .administrator = pin.admin_key, .rules = rules },
            .denied = arena.blake3Multihash(erased),
        };
    }

    fn destination(self: *Control, parent: std.Io.Dir, leaf: []const u8, image: reseed.Image) reseed.Store {
        return .{
            .allocator = a,
            .io = io,
            .parent = parent,
            .leaf = leaf,
            .image = image,
            .binding = self.live.binding,
            .target = .{ .scope = scope, .node = self.live.binding.channel.remote.device, .policy = self.local_policy.?, .seed = self.live.seed.? },
            .authority = .{ .context = self, .current = current, .observed = observed, .confirmSeed = unused, .confirmFrontier = frontier },
            .objects = .{ .context = self, .allow = allow },
            .max_object_bytes = 16 * 1024,
        };
    }

    fn current(context: *anyopaque, binding: rejoin.Binding, prior: ?codec.Position) !rejoin.Current {
        const self: *Control = @ptrCast(@alignCast(context));
        if (!std.meta.eql(binding, self.live.binding)) return error.WrongBinding;
        // The fixture certifies ancestry independently of the transfer.
        if (rejoin.regressed(prior, self.live.head)) return error.Fork;
        return self.live;
    }

    fn observed(context: *anyopaque, _: rejoin.Binding) !rejoin.Observed {
        const self: *Control = @ptrCast(@alignCast(context));
        // Durable policy is independently observed. The old disk's data
        // remains below the erasure floor even after policy synchronization.
        return .{
            .policy = self.local_policy,
            .readable = formats,
            .writable = formats,
            .data = .{ .epoch = config.epoch, .erasure = 11, .revocation = 14, .key = null, .frontier = position(8) },
        };
    }

    fn unused(_: *anyopaque, _: rejoin.SeedTarget, _: rejoin.SeedReceipt) !bool {
        return error.ReceiptCannotAttestItself;
    }

    fn frontier(context: *anyopaque, progress: rejoin.FrontierTarget) !bool {
        const self: *Control = @ptrCast(@alignCast(context));
        return std.meta.eql(progress.head, self.live.head) and progress.observed.frontier.eql(self.live.seed.?.cut);
    }

    fn allow(context: *anyopaque, want: reseed.Want) !bool {
        const self: *Control = @ptrCast(@alignCast(context));
        return std.meta.eql(want.binding, self.live.binding) and
            std.meta.eql(want.target.policy.rules, self.live.rules) and
            std.meta.eql(want.target.seed, self.live.seed.?) and
            !std.meta.eql(self.denied, @as(?t.Hash, want.object));
    }

    fn visit(context: *anyopaque, step: reseed.Step) !void {
        const self: *Control = @ptrCast(@alignCast(context));
        if (self.change == step) self.live.rules.erasure += 1;
        if (self.interrupt == step) return error.Interrupted;
    }

    fn peerAuthority(self: *Control) peer.Authority {
        return .{ .context = self, .currentPolicy = policy, .confirmPeerDurablePolicy = confirmPolicy };
    }

    fn policy(context: *anyopaque, store: codec.StoreId) !peer.DurablePolicy {
        const self: *Control = @ptrCast(@alignCast(context));
        if (!std.meta.eql(store, scope.store_id)) return error.WrongStore;
        return self.live.membership;
    }

    fn confirmPolicy(context: *anyopaque, sync: peer.SyncTarget) !bool {
        const self: *Control = @ptrCast(@alignCast(context));
        const installed = self.local_policy orelse return false;
        return std.meta.eql(sync.channel, self.live.binding.channel) and std.meta.eql(sync.policy, installed.membership);
    }

    fn hello(self: *Control, local: bool) !peer.Hello {
        const channel = self.live.binding.channel;
        const here = if (local) channel.local else channel.remote;
        const there = if (local) channel.remote else channel.local;
        return .{
            .local = here.device.node,
            .expected_remote = there.device.node,
            .store = channel.store,
            .life = here.life,
            .expected_remote_life = there.life,
            .policy = try self.live.membership.stamp(channel.store),
            .protocols = .{ .min = 1, .max = 1 },
            .readable = formats,
            .writable = formats,
            .objects = peer.blob,
            .limits = .{ .outer_payload = channel.outer_payload },
        };
    }
};

const Link = struct {
    control: *Control,
    owner: reseed.Owner,

    fn source(self: *Link) reseed.Source {
        return .{ .channel = self.owner.binding.channel, .context = self, .receive = receive };
    }

    fn receive(context: *anyopaque, want: reseed.Want, buffer: []u8) !usize {
        const self: *Link = @ptrCast(@alignCast(context));
        self.control.donor_calls += 1;
        if (std.meta.eql(self.control.hide, @as(?t.Hash, want.object))) return error.MissingDependency;
        const n = try self.owner.serve(want, buffer);
        if (std.meta.eql(self.control.corrupt, @as(?t.Hash, want.object))) buffer[0] ^= 1;
        return n;
    }
};

fn donorArena(parent: std.Io.Dir, name: []const u8) !std.Io.Dir {
    const dir = try parent.openDir(io, name, .{ .follow_symlinks = false });
    defer dir.close(io);
    return dir.openDir(io, "arena", .{ .follow_symlinks = false });
}

fn openLink(control: *Control, store: *const reseed.Store, data: std.Io.Dir) Link {
    return .{ .control = control, .owner = .{ .io = io, .data = data, .binding = store.binding, .target = store.target, .objects = store.objects } };
}

test "peer reseed requires durable policy and verifies the installed closure on every admission and restart" {
    var donor = e.tmpDir(.{});
    defer donor.cleanup();
    var returning = e.tmpDir(.{});
    defer returning.cleanup();
    const image = try write(donor.dir, "donor", clean);
    _ = try write(returning.dir, "old", erased);
    const data = try donorArena(donor.dir, "donor");
    defer data.close(io);
    var control = try Control.init(image);
    var store = control.destination(returning.dir, "seed", image);
    var link = openLink(&control, &store, data);
    var gate = rejoin.Gate.init(store.binding);
    var guard: rejoin.SessionGuard = .{ .gate = &gate, .host = store.host() };
    var app: peer.Session = .{};
    const handle = try app.bind(store.binding.channel, guard.authority(control.peerAuthority()));
    _ = try app.negotiate(handle, try control.hello(true), try control.hello(false));
    const configured = control.local_policy;
    const query: t.ReadAt = .{ .scope = scope, .generation = image.slot.generation, .keys = &.{"current"}, .credit = 512 };
    control.local_policy = null;
    try e.expectError(error.PolicyRequired, store.install(&gate, link.source(), null));
    try e.expectError(error.PolicyRequired, store.readAt(&gate, access, query));
    try e.expectEqual(0, control.donor_calls);
    control.local_policy = configured;
    try e.expectError(error.VerifiedReseedRequired, app.synchronize(handle));
    try e.expectError(error.VerifiedReseedRequired, store.readAt(&gate, access, query));
    try e.expectError(error.PolicyRequired, app.startRequest(handle, @intFromEnum(peer.Kind.fetch), 1));

    const receipt = try store.install(&gate, link.source(), null);
    try e.expect(control.donor_calls > 1);
    const old = try donorArena(returning.dir, "old");
    defer old.close(io);
    try old.access(io, &blobPath(arena.blake3Multihash(erased)), .{});
    const installed = try donorArena(returning.dir, "seed");
    defer installed.close(io);
    const address = arena.blake3Multihash(clean);
    const content = try installed.readFileAlloc(io, &blobPath(address), a, .limited(clean.len + 1));
    defer a.free(content);
    try e.expectEqualStrings(clean, content);
    try e.expectError(error.FileNotFound, installed.access(io, &blobPath(arena.blake3Multihash(erased)), .{}));
    try e.expectError(error.FileNotFound, installed.access(io, &blobPath(arena.blake3Multihash(orphan)), .{}));

    // A receiver of the same immutable cut stays fenced if authority has
    // advanced since that cut was selected.
    var advanced = try Control.init(image);
    advanced.live.head = position(11);
    var behind = advanced.destination(returning.dir, "seed", image);
    var suffix_gate = rejoin.Gate.init(behind.binding);
    try e.expectError(error.SuffixRequired, behind.readAt(&suffix_gate, access, query));

    // A new authenticated carrier can verify the exact installation again.
    control.live.binding.channel.incarnation += 1;
    control.live.binding.channel.binding[0] ^= 1;
    control.live.binding.channel.local.life[0] ^= 1;
    control.live.binding.channel.remote.life[0] ^= 1;
    store = control.destination(returning.dir, "seed", image);
    gate = rejoin.Gate.init(store.binding);
    guard = .{ .gate = &gate, .host = store.host() };
    const pulled = control.donor_calls;
    try e.expectEqualDeep(receipt, try store.verify());
    const next = try app.bind(store.binding.channel, guard.authority(control.peerAuthority()));
    _ = try app.negotiate(next, try control.hello(true), try control.hello(false));
    try app.synchronize(next);
    try app.ready(next);
    const page = try store.readAt(&gate, access, query);
    defer page.deinit(a);
    try e.expectEqualDeep(address, page.entries[0].value.address.?);
    const LastCheck = struct {
        fn allow(ctx: *anyopaque, _: t.Id, _: t.Request) bool {
            const calls: *usize = @ptrCast(@alignCast(ctx));
            calls.* += 1;
            return calls.* == 1;
        }
    };
    var restricted = access;
    var checks: usize = 0;
    restricted.policy = .{ .context = &checks, .allow = LastCheck.allow };
    try e.expectError(error.AccessDenied, store.readAt(&gate, restricted, query));
    try e.expectEqual(2, checks);
    const request = try app.startRequest(next, @intFromEnum(peer.Kind.fetch), 1);
    try app.checkRequest(request);
    try e.expectEqual(pulled, control.donor_calls);

    try installed.deleteFile(io, &blobPath(address));
    try e.expectError(error.VerifiedReseedRequired, app.checkRequest(request));
    try e.expectEqual(peer.Phase.draining, app.phase);
    var reboot = rejoin.Gate.init(store.binding);
    try e.expectError(error.VerifiedReseedRequired, reboot.requireReady(store.host()));
    try e.expectError(error.VerifiedReseedRequired, store.readAt(&reboot, access, query));
}

test "peer reseed refuses incomplete, corrupt, forbidden and changed-policy transfers" {
    var donor = e.tmpDir(.{});
    defer donor.cleanup();
    var returning = e.tmpDir(.{});
    defer returning.cleanup();
    const image = try write(donor.dir, "donor", clean);
    const data = try donorArena(donor.dir, "donor");
    defer data.close(io);
    var control = try Control.init(image);
    var store = control.destination(returning.dir, "seed", image);
    var link = openLink(&control, &store, data);
    var gate = rejoin.Gate.init(store.binding);
    const wanted = arena.blake3Multihash(clean);
    control.hide = wanted;
    try e.expectError(error.MissingDependency, store.install(&gate, link.source(), null));
    control.hide = null;
    control.corrupt = wanted;
    try e.expectError(error.AddressMismatch, store.install(&gate, link.source(), null));
    control.corrupt = null;
    control.denied = wanted;
    try e.expectError(error.ErasedOrRevokedObject, store.install(&gate, link.source(), null));
    control.denied = null;
    store.max_objects = 1;
    try e.expectError(error.OverBudget, store.install(&gate, link.source(), null));
    store.max_objects = 1024;
    control.change = .verified;
    try e.expectError(error.PolicyChanged, store.install(&gate, link.source(), .{ .context = &control, .visit = Control.visit }));
    try e.expectError(error.FileNotFound, returning.dir.statFile(io, "seed", .{}));
    try e.expectError(error.PeerIsolated, gate.requireReady(store.host()));
}

test "peer reseed reopens only a complete durable publication at each interruption" {
    var donor = e.tmpDir(.{});
    defer donor.cleanup();
    var returning = e.tmpDir(.{});
    defer returning.cleanup();
    const image = try write(donor.dir, "donor", clean);
    const data = try donorArena(donor.dir, "donor");
    defer data.close(io);
    for (std.enums.values(reseed.Step)) |step| {
        var control = try Control.init(image);
        var store = control.destination(returning.dir, @tagName(step), image);
        var link = openLink(&control, &store, data);
        var gate = rejoin.Gate.init(store.binding);
        control.interrupt = step;
        const renamed = step == .rename or step == .directory_sync;
        try e.expectError(if (renamed) error.OutcomeUnknown else error.Interrupted, store.install(&gate, link.source(), .{ .context = &control, .visit = Control.visit }));
        var restarted = rejoin.Gate.init(store.binding);
        if (renamed) {
            _ = try store.verify();
            try e.expectEqual(position(10), try restarted.requireReady(store.host()));
            // The same disk and receipt may not authorize newly forbidden data.
            control.denied = arena.blake3Multihash(clean);
            try e.expectError(error.VerifiedReseedRequired, restarted.requireReady(store.host()));
            try e.expectError(error.ErasedOrRevokedObject, store.verify());
            control.denied = null;
            control.live.rules.revocation += 1;
            try e.expectError(error.PeerIsolated, restarted.requireReady(store.host()));
        } else {
            try e.expectError(error.FileNotFound, returning.dir.statFile(io, store.leaf, .{}));
            try e.expectError(error.VerifiedReseedRequired, restarted.requireReady(store.host()));
        }
    }
}

test "peer reseed source clears output if authorization expires during a read" {
    var donor = e.tmpDir(.{});
    defer donor.cleanup();
    const image = try write(donor.dir, "donor", clean);
    const data = try donorArena(donor.dir, "donor");
    defer data.close(io);
    var control = try Control.init(image);
    const store = control.destination(donor.dir, "seed", image);
    const Check = struct {
        fn allow(ctx: *anyopaque, _: reseed.Want) !bool {
            const calls: *usize = @ptrCast(@alignCast(ctx));
            calls.* += 1;
            return calls.* == 1;
        }
    };
    var checks: usize = 0;
    var owner = openLink(&control, &store, data).owner;
    owner.objects = .{ .context = &checks, .allow = Check.allow };
    const want = reseed.Want{ .binding = store.binding, .target = store.target, .object = arena.blake3Multihash(clean) };
    var bytes: [clean.len]u8 = @splat(1);
    try e.expectError(error.ErasedOrRevokedObject, owner.serve(want, &bytes));
    try e.expectEqual(2, checks);
    try e.expect(std.mem.allEqual(u8, &bytes, 0));
}
