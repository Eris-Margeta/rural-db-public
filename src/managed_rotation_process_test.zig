//! RU-12 disposable provider recovery. The journal process never receives raw
//! keys. A fresh server process must use the surviving independent provider
//! directory, receipt pin and policy to verify every live and backup leaf.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const slots = @import("storage/transaction_slots.zig");
const rlo = @import("storage/large_object.zig");
const arena = @import("storage/arena.zig");
const catalog = @import("storage/rotation_journal.zig");
const so = @import("security/sealed_object.zig");
const verifier = @import("security/rotation_verify.zig");
const plan_codec = @import("security/rotation_plan.zig");
const provider = @import("managed_custody_fixture.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const Dir = std.Io.Dir;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(6), .authority = config.authority, .read = true, .write = true, .maintain = true };
const catalog_id: t.Id = @splat(5);
const policy: t.Digest = @splat(7);
const reader: t.Id = @splat(8);
const from: so.KeyRef = .{ .id = @splat(9), .version = 1 };
const to: so.KeyRef = .{ .id = @splat(10), .version = 2 };
const names = [2][2][]const u8{ .{ "live-old", "live-new" }, .{ "backup-old", "backup-new" } };
const part_names = [_][]const u8{ "first", "last" };

fn childDir(parent: Dir, leaf: []const u8, create: bool) !Dir {
    if (create) try parent.createDir(io, leaf, .fromMode(0o700));
    return parent.openDir(io, leaf, .{ .follow_symlinks = false });
}

fn syncDir(dir: Dir) !void {
    const fd = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer fd.close(io);
    try slots.barrier(io, fd);
}

fn save(dir: Dir, leaf: []const u8, bytes: []const u8) !void {
    const f = try dir.createFile(io, leaf, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer f.close(io);
    try f.writePositionalAll(io, bytes, 0);
    try slots.barrier(io, f);
    try syncDir(dir);
}

const Contents = struct {
    dir: Dir,

    fn read(self: *Contents, name: []const u8, out: []u8) !usize {
        const f = try self.dir.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false });
        defer f.close(io);
        const info = try f.stat(io);
        if (info.kind != .file or info.nlink != 1 or info.size > out.len) return error.InvalidFixture;
        if (try f.readPositionalAll(io, out, 0) != info.size) return error.InvalidFixture;
        return @intCast(info.size);
    }
    fn getPage(ctx: *anyopaque, root: t.Hash, out: []u8) !usize {
        const self: *Contents = @ptrCast(@alignCast(ctx));
        const count = try self.read("page", out);
        if (!std.meta.eql(arena.blake3Multihash(out[0..count]), root)) return error.AddressMismatch;
        return count;
    }
    fn getPart(ctx: *anyopaque, index: u64, out: []u8) !usize {
        const self: *Contents = @ptrCast(@alignCast(ctx));
        if (index >= part_names.len) return error.InvalidFixture;
        return self.read(part_names[@intCast(index)], out);
    }
    fn manifests(self: *Contents) rlo.Source {
        return .{ .context = self, .readFn = getPage };
    }
    fn parts(self: *Contents) verifier.Source {
        return .{ .context = self, .read = getPart };
    }
};

const CatalogHost = struct {
    parent: Dir,
    inventory: t.Digest,
    pinned: catalog.Tip = .{},
    active: bool = true,
    allowed: bool = true,
    revoked_prior: bool = false,
    reads: [2]u32 = .{ 0, 0 },

    fn evidence(self: *const CatalogHost) catalog.Evidence {
        var stamp: t.Digest = undefined;
        std.crypto.hash.Blake3.hash(&("recovery fixture 1".* ++ self.inventory ++ policy ++ reader), &stamp, .{});
        return .{ .source = @splat(11), .source_domain = @splat(12), .reader = reader, .reader_domain = @splat(13), .receipt = stamp };
    }
    fn allow(ctx: *anyopaque, q: catalog.Check) bool {
        const self: *CatalogHost = @ptrCast(@alignCast(ctx));
        if (!self.active or !q.scope.eql(scope) or !std.meta.eql(q.catalog, catalog_id) or !std.meta.eql(q.principal, access.client) or
            !std.meta.eql(q.plan, self.inventory) or !std.meta.eql(q.policy, policy) or q.revision != 1) return false;
        if (q.operation == .restore and (!std.meta.eql(q.expected, self.pinned) or (!q.successor and self.revoked_prior))) return false;
        if (q.evidence) |proof| return std.meta.eql(proof, self.evidence());
        return q.operation == .advance and q.phase == .staged;
    }
    fn permitted(ctx: *anyopaque, q: so.Request) bool {
        const self: *CatalogHost = @ptrCast(@alignCast(ctx));
        return self.active and self.allowed and q.object.scope.eql(scope) and std.meta.eql(q.principal, reader) and
            (!self.revoked_prior or q.object.key.version != 1);
    }
    fn readerAccess(self: *CatalogHost) so.Access {
        return .{ .principal = reader, .role = .trusted_endpoint, .context = self, .allow = permitted };
    }
    fn verify(ctx: *anyopaque, q: catalog.Check, item: catalog.Item) !void {
        const self: *CatalogHost = @ptrCast(@alignCast(ctx));
        if (!allow(ctx, q) or !self.allowed) return error.AccessDenied;
        const index: usize = @intFromBool(item.backup);
        const name = names[index][@intFromBool(q.successor)];
        const obj = if (q.successor) item.after else item.before;
        const wrapper = if (q.successor) to else from;
        const expected = if (q.successor) item.next_ciphertext else item.prior_ciphertext;
        const custody = try childDir(self.parent, "survivor", false);
        defer custody.close(io);
        const entry = try childDir(custody, name, false);
        defer entry.close(io);
        var owner: provider.Owner = .{};
        try owner.recover(io, entry, obj, wrapper, reader);
        defer owner.close();
        const key = owner.key();
        if (key.provider.seal != null) return error.RecoveryCanSeal;
        var body = Contents{ .dir = try childDir(self.parent, name, false) };
        defer body.dir.close(io);
        try verifier.verifyManaged(a, self.readerAccess(), key, body.manifests(), obj, body.parts(), expected);
        self.reads[index] += 1;
    }
    fn journal(self: *CatalogHost, store: *tx.Store) catalog.Journal {
        return .{ .store = store, .access = access, .authority = .{ .context = self, .allow = allow, .verify = verify } };
    }
    fn step(self: *CatalogHost, phase: catalog.Phase, tip: catalog.Tip) catalog.Step {
        return .{ .prior = tip, .phase = phase, .evidence = if (phase == .staged) null else self.evidence() };
    }
};

fn provision(parent: Dir, first: Dir, survivor: Dir, i: usize, host: *CatalogHost) !catalog.Item {
    const full: [rlo.min_part_size]u8 = @splat(@intCast(i + 1));
    const tail: []const u8 = if (i == 0) "live suffix" else "backup suffix";
    var buf: [rlo.max_page_bytes]u8 = undefined;
    const raw = try rlo.encode(&buf, .{ .part_size = full.len, .level = 0, .length = full.len + tail.len }, &.{ arena.blake3Multihash(&full), arena.blake3Multihash(tail) }, .root);
    var objs: [2]so.Object = undefined;
    var ciphertexts: [2]t.Hash = undefined;
    for (names[i], 0..) |name, j| {
        const code: u8 = @intCast(i * 2 + j);
        const obj = so.Object{ .scope = scope, .root = arena.blake3Multihash(raw), .generation = i + 1, .kind = .model, .class = .private, .representation = @splat(20 + code), .key = .{ .id = @splat(40 + code), .version = j + 1 }, .part_size = full.len, .length = full.len + tail.len };
        objs[j] = obj;
        var contents = Contents{ .dir = try childDir(parent, name, true) };
        defer contents.dir.close(io);
        try save(contents.dir, "page", raw);
        const left = try childDir(first, name, true);
        defer left.close(io);
        const right = try childDir(survivor, name, true);
        defer right.close(io);
        var owner: provider.Owner = .{};
        try owner.provision(io, .{ left, right }, obj, if (j == 0) from else to, reader);
        defer owner.close();
        for ([_][]const u8{ &full, tail }, 0..) |bytes, k| {
            const sealed = try so.sealManagedPart(a, host.readerAccess(), owner.key(), contents.manifests(), obj, k, bytes);
            defer a.free(sealed);
            try save(contents.dir, part_names[k], sealed);
        }
        ciphertexts[j] = try verifier.addressManaged(a, host.readerAccess(), owner.key(), contents.manifests(), obj, contents.parts());
    }
    return .{ .id = @splat(@intCast(i + 1)), .backup = i != 0, .before = objs[0], .after = objs[1], .prior_ciphertext = ciphertexts[0], .next_ciphertext = ciphertexts[1] };
}

fn setup(parent: Dir) !t.Digest {
    try tx.create(a, io, parent, "catalog", config, &.{});
    const survivor = try childDir(parent, "survivor", true);
    defer survivor.close(io);
    var host = CatalogHost{ .parent = parent, .inventory = @splat(0) };
    var items: [2]catalog.Item = undefined;
    {
        const first = try childDir(parent, "lost", true);
        defer first.close(io);
        for (&items, 0..) |*item, i| item.* = try provision(parent, first, survivor, i, &host);
    }
    const plan = catalog.Plan{ .scope = scope, .id = catalog_id, .revision = 1, .policy = policy, .from_wrapper = from, .to_wrapper = to, .compromised = true, .items = &items };
    const bytes = try plan.encode(a);
    defer a.free(bytes);
    try save(parent, "inventory", bytes);
    try syncDir(survivor);
    // All owners are closed. No process can consult the first custodian.
    try parent.deleteTree(io, "lost");
    try syncDir(parent);
    return plan.digest();
}

fn manifest(parent: Dir, expected: t.Digest, items: *[2]catalog.Item) !catalog.Plan {
    const bytes = try parent.readFileAlloc(io, "inventory", a, .limited(plan_codec.max_size));
    defer a.free(bytes);
    const plan = try plan_codec.decode(bytes, items);
    if (!std.meta.eql(try plan.digest(), expected) or plan.items.len != 2) return error.WrongInventory;
    return plan;
}

const phases = [_]catalog.Phase{ .staged, .verified, .promoted, .retired };
const trial_var = "RURAL_TEST_MANAGED_ROTATION_STEP";
const token_var = "RURAL_TEST_MANAGED_ROTATION_NONCE";
const pin_var = "RURAL_TEST_MANAGED_ROTATION_PLAN";
const tip_var = "RURAL_TEST_MANAGED_ROTATION_TIP";
const Crash = struct {
    step: slots.Step,
    fn visit(ctx: *anyopaque, step: slots.Step) !void {
        const self: *Crash = @ptrCast(@alignCast(ctx));
        if (self.step != step) return;
        try std.Io.File.stdout().writeStreamingAll(io, @tagName(step));
        try std.posix.raise(.KILL);
        return error.MissedCrash;
    }
};

fn child(tag: []const u8) !void {
    const parent = Dir.cwd();
    const env = e.environ;
    const token = env.getPosix(token_var) orelse return error.MissingNonce;
    const actual = try parent.readFileAlloc(io, "observer-nonce", a, .limited(33));
    defer a.free(actual);
    if (token.len != 32 or !std.mem.eql(u8, token, actual)) return error.InvalidNonce;
    var pin: t.Digest = undefined;
    const hex = env.getPosix(pin_var) orelse return error.MissingInventory;
    if (hex.len != 64) return error.InvalidInventory;
    _ = try std.fmt.hexToBytes(&pin, hex);
    var items: [2]catalog.Item = undefined;
    const plan = try manifest(parent, pin, &items);
    var host = CatalogHost{ .parent = parent, .inventory = pin };
    var store = try tx.open(a, io, parent, "catalog", config);
    defer store.close();
    const j = host.journal(&store);
    const prior = try j.tip(catalog_id);
    if (std.mem.eql(u8, tag, "restore")) {
        const address = env.getPosix(tip_var) orelse return error.MissingTip;
        if (address.len != 68) return error.InvalidTip;
        var digest: t.Hash = undefined;
        _ = try std.fmt.hexToBytes(&digest, address);
        host.pinned = .{ .generation = phases.len, .address = digest };
        host.revoked_prior = true;
        try e.expectEqualDeep(host.pinned, prior);
        try e.expectEqualDeep(to, try j.restore(catalog_id, host.pinned, host.evidence()));
        try e.expectEqual([_]u32{ 1, 1 }, host.reads);
        host.active = false;
        try e.expectError(error.AccessDenied, j.restore(catalog_id, host.pinned, host.evidence()));
        try e.expectEqual([_]u32{ 1, 1 }, host.reads);
        try std.Io.File.stdout().writeStreamingAll(io, tag);
        return;
    }
    if (prior.generation >= phases.len) return error.WrongPhase;
    var crash = Crash{ .step = std.meta.stringToEnum(slots.Step, tag) orelse return error.InvalidStep };
    store.hook = .{ .context = &crash, .visit = Crash.visit };
    const result = try j.advance(prior.generation + 1, plan, host.step(phases[@intCast(prior.generation)], prior));
    result.deinit(a);
    return error.MissedCrash;
}

const Operation = union(enum) { kill: slots.Step, restore: t.Hash };

fn launch(exe: []const u8, parent: Dir, token: []const u8, pin: t.Digest, op: Operation) !void {
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    const tag: []const u8 = switch (op) {
        .kill => |step| @tagName(step),
        .restore => |address| blk: {
            try env.put(tip_var, &std.fmt.bytesToHex(address, .lower));
            break :blk "restore";
        },
    };
    try env.put(trial_var, tag);
    try env.put(token_var, token);
    try env.put(pin_var, &std.fmt.bytesToHex(pin, .lower));
    const result = try std.process.run(a, io, .{
        .argv = &.{exe},
        .cwd = .{ .dir = parent },
        .environ_map = &env,
        .stdout_limit = .limited(128),
        .stderr_limit = .limited(16 << 10),
        .timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } },
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    errdefer std.debug.print("managed rotation {s} failed: {s}\n", .{ tag, result.stderr });
    const expected: std.process.Child.Term = if (op == .kill) .{ .signal = .KILL } else .{ .exited = 0 };
    try e.expectEqual(expected, result.term);
    try e.expectEqualStrings(tag, result.stdout);
}

fn trial(exe: []const u8, step: slots.Step) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const pin = try setup(tmp.dir);
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const token = std.fmt.bytesToHex(nonce, .lower);
    try save(tmp.dir, "observer-nonce", &token);
    var host = CatalogHost{ .parent = tmp.dir, .inventory = pin };
    var items: [2]catalog.Item = undefined;
    const plan = try manifest(tmp.dir, pin, &items);
    const custody = try childDir(tmp.dir, "survivor", false);
    defer custody.close(io);
    const backup = try childDir(custody, names[1][1], false);
    defer backup.close(io);
    const committed = step == .rename or step == .directory_sync;
    for (phases, 1..) |phase, serial| {
        errdefer std.debug.print("failure at phase {s}, cut {s}\n", .{ @tagName(phase), @tagName(step) });
        const prior = host.pinned;
        const proposal = host.step(phase, prior);
        if (phase == .promoted) {
            // A missing successor key at the last possible moment blocks
            // promotion. Recovery of the old representation still succeeds.
            var store = try tx.open(a, io, tmp.dir, "catalog", config);
            defer store.close();
            const j = host.journal(&store);
            try backup.rename(provider.capsule_filename, backup, "missing", io);
            const refused = j.advance(serial, plan, proposal);
            defer if (refused) |r| r.deinit(a) else |_| {};
            try e.expectError(error.FileNotFound, refused);
            try e.expectEqualDeep(prior, try j.tip(catalog_id));
            try e.expectEqualDeep(from, try j.restore(catalog_id, prior, host.evidence()));
            try backup.rename("missing", backup, provider.capsule_filename, io);
        }
        try launch(exe, tmp.dir, &token, pin, .{ .kill = step });
        var store = try tx.open(a, io, tmp.dir, "catalog", config);
        defer store.close();
        const j = host.journal(&store);
        const found = try j.tip(catalog_id);
        if (committed) try e.expectEqual(serial, found.generation) else try e.expectEqualDeep(prior, found);
        const answer = try j.advance(serial, plan, proposal);
        defer answer.deinit(a);
        try e.expectEqual(committed, answer.replayed);
        host.pinned = try j.tip(catalog_id);
        try e.expectEqual(serial, host.pinned.generation);
        const confirmed = try j.advance(serial, plan, proposal);
        defer confirmed.deinit(a);
        try e.expect(confirmed.replayed);
        try e.expectEqualSlices(u8, answer.bytes, confirmed.bytes);
        host.reads = .{ 0, 0 };
        host.revoked_prior = serial >= 3;
        try e.expectEqualDeep(if (serial < 3) from else to, try j.restore(catalog_id, host.pinned, host.evidence()));
        try e.expectEqual([_]u32{ 1, 1 }, host.reads);
        try e.expectError(error.StaleCatalog, j.restore(catalog_id, prior, host.evidence()));
    }
    // A cold reader after promotion cannot take a stale wrapper, a
    // different principal, a revoked grant or a missing custody record.
    try launch(exe, tmp.dir, &token, pin, .{ .restore = host.pinned.address.? });
    var store = try tx.open(a, io, tmp.dir, "catalog", config);
    defer store.close();
    const j = host.journal(&store);
    var wrong: provider.Owner = .{};
    try e.expectError(error.AuthenticationFailed, wrong.recover(io, backup, items[1].after, from, reader));
    var other: provider.Owner = .{};
    try e.expectError(error.AuthenticationFailed, other.recover(io, backup, items[1].after, to, @splat(21)));
    const tip = host.pinned;
    host.allowed = false;
    try e.expectError(error.AccessDenied, j.restore(catalog_id, tip, host.evidence()));
    host.allowed = true;
    host.active = false;
    try e.expectError(error.AccessDenied, j.restore(catalog_id, tip, host.evidence()));
    host.active = true;
    var forged = host.evidence();
    forged.receipt[0] ^= 1;
    try e.expectError(error.AccessDenied, j.restore(catalog_id, tip, forged));
    try e.expectEqualDeep(to, try j.restore(catalog_id, tip, host.evidence()));
    try backup.deleteFile(io, provider.provider_key_filename);
    try e.expectError(error.FileNotFound, j.restore(catalog_id, tip, host.evidence()));
    try e.expectEqualDeep(tip, try j.tip(catalog_id));
}

test "RU-12 managed rotation survives loss of a custodian and all sixteen interrupted transitions" {
    if (e.environ.getPosix(trial_var)) |tag| return child(tag);
    const exe = try std.process.executablePathAlloc(io, a);
    defer a.free(exe);
    for (std.enums.values(slots.Step)) |step| try trial(exe, step);
}
