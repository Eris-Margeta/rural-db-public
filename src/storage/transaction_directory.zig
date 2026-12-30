//! Bootstrap and owner-lock admission for an isolated transaction directory.
const std = @import("std");
const arena = @import("arena.zig");
const bal = @import("transaction_balances.zig");
const g = @import("grant_envelope.zig");
const publication = @import("publish_directory.zig");
const r = @import("transaction_records.zig");
const slots = @import("transaction_slots.zig");
const t = @import("transaction_types.zig");
const Tree = @import("transaction_tree.zig").Tree;

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const format_name = "FORMAT";
const lock_name = "LOCK";
const arena_name = "arena";
const staging_prefix = ".rural-tx-stage-";
const magic = "RURALTX1";
const collect_magic = "RUTXGC01";
const space_magic = "RUTXSP01";
const collection = @import("collection_record.zig");
const legacy_online_magic = "RUTXFW01";
const online_magic = "RUTXFW02";
const format_body = 138;
const format_size = format_body + Sha256.digest_length;

pub const Config = struct {
    scope: t.Scope,
    epoch: u64,
    authority: t.Digest,
    max_replies: u64,
    minimum_generation: u64 = 0,
    /// Optional host enrollment. Match the exact genesis before opening
    /// the arena or starting any repair, even on a later generation.
    expected_genesis: ?t.Hash = null,
    /// Number of publicly readable generations, including the head. Zero
    /// means unlimited. Null creates unlimited history and adopts the
    /// authenticated genesis setting on reopen. A supplied value must match.
    public_window: ?u64 = null,
    /// Fresh single-home profile. Older owners must reject its directory
    /// rather than bypass pending decisions or fail to invalidate an offer.
    collection_enabled: bool = false,
    /// Mandatory for a domain containing signed peer imports, including
    /// during recovery. Missing independent history denies admission.
    import_history: ?@import("replica_evidence.zig").History = null,
    /// Persistent mode selection. The owner supplies a separate live
    /// authority on every boot. It is never serialized into this directory.
    writer: ?@import("writer_fence.zig").Authority = null,
    /// Opt-in single-home admission profile. Only the profile marker is
    /// persisted. The host supplies the live provider on each open and
    /// provisions capacity for the bootstrap files separately before create.
    space: ?@import("transaction_space.zig").Provider = null,
};

pub const Seed = struct {
    resource: g.ResourceKey,
    id: t.Id,
    maximum: u64,
};

pub const Directory = struct {
    dir: Io.Dir,
    lock: Io.File,
    data: arena.Arena,
    slot: slots.Slot,
    genesis: t.Hash,
    /// Archive walkers derive the profile from the signed genesis itself.
    cooperative: ?bool = null,

    pub fn close(self: *Directory, io: Io) void {
        self.data.close();
        self.lock.close(io);
        self.dir.close(io);
        self.* = undefined;
    }
};

fn validateLeaf(leaf: []const u8) !void {
    return publication.validateDestination(leaf, staging_prefix);
}

fn validateConfig(config: Config) !void {
    if (config.epoch == 0 or config.max_replies == 0) return error.InvalidConfig;
    if (config.collection_enabled and config.writer != null) return error.InvalidConfig;
    if (config.space) |provider| try provider.validate();
}

fn requireAbsent(io: Io, dir: Io.Dir, name: []const u8) !void {
    if (dir.statFile(io, name, .{ .follow_symlinks = false })) |_| {
        return error.PathAlreadyExists;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
}

fn requiredRegular(io: Io, dir: Io.Dir, name: []const u8) !Io.File.Stat {
    const stat = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.Corrupt,
        else => return err,
    };
    if (stat.kind != .file or stat.nlink != 1) return error.Corrupt;
    return stat;
}

fn openRegular(io: Io, dir: Io.Dir, name: []const u8, size: u64, lock: bool) !struct { file: Io.File, stat: Io.File.Stat } {
    // Refuse special files before open, including pipes.
    const expected = try requiredRegular(io, dir, name);
    if (expected.size != size) return error.Corrupt;
    const file = dir.openFile(io, name, .{
        .mode = if (lock) .read_write else .read_only,
        .lock = if (lock) .exclusive else .none,
        .lock_nonblocking = lock,
        .allow_directory = false,
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.Corrupt,
        else => return err,
    };
    errdefer file.close(io);
    const actual = try file.stat(io);
    if (actual.kind != .file or actual.nlink != 1 or actual.inode != expected.inode or actual.size != size)
        return error.Corrupt;
    return .{ .file = file, .stat = actual };
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try slots.barrier(io, file);
}

fn openArena(a: Allocator, io: Io, dir: Io.Dir, scope: t.Scope) !arena.Arena {
    const data = dir.openDir(io, arena_name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.NotDir => return error.Corrupt,
        else => return err,
    };
    // This profile uses loose objects. Adopt the pre-existing directory handle
    // so opening a damaged domain cannot create an empty arena.
    return .{
        .allocator = a,
        .io = io,
        .dir = data,
        .options = .{ .transaction = .{}, .redaction = false, .store_id = scope.store_id },
    };
}

fn writeFormat(io: Io, dir: Io.Dir, config: Config, genesis: t.Hash, gated: bool) !void {
    var bytes: [format_size]u8 = undefined;
    bytes[0..8].* = if (gated) online_magic.* else if (config.space != null) space_magic.* else if (config.collection_enabled) collect_magic.* else magic.*;
    bytes[8..56].* = config.scope.store_id ++ config.scope.tenant_id ++ config.scope.domain_id;
    r.number(bytes[56..64], config.epoch);
    bytes[64..96].* = config.authority;
    r.number(bytes[96..104], config.max_replies);
    bytes[104..format_body].* = genesis;
    Sha256.hash(bytes[0..format_body], bytes[format_body..], .{});
    const file = try dir.createFile(io, format_name, .{
        .exclusive = true,
        .truncate = false,
        .permissions = .fromMode(0o600),
    });
    defer file.close(io);
    try file.writePositionalAll(io, &bytes, 0);
    try slots.barrier(io, file);
}

const Profile = struct { genesis: t.Hash, cooperative: bool };

fn readFormat(io: Io, dir: Io.Dir, config: Config, inactive: bool) !Profile {
    const opened = try openRegular(io, dir, format_name, format_size, false);
    const file = opened.file;
    defer file.close(io);
    var bytes: [format_size]u8 = undefined;
    if (try file.readPositionalAll(io, &bytes, 0) != bytes.len) return error.Corrupt;
    // Recheck the named file for trailing data or replacement during the read.
    const after = try requiredRegular(io, dir, format_name);
    if (after.inode != opened.stat.inode or after.size != bytes.len or
        after.mtime.nanoseconds != opened.stat.mtime.nanoseconds or after.ctime.nanoseconds != opened.stat.ctime.nanoseconds)
        return error.Corrupt;
    var checksum: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes[0..format_body], &checksum, .{});
    if (!std.mem.eql(u8, bytes[format_body..format_size], &checksum)) return error.Corrupt;
    const cooperative = std.mem.eql(u8, bytes[0..8], online_magic);
    const collectible = std.mem.eql(u8, bytes[0..8], collect_magic);
    const protected_space = std.mem.eql(u8, bytes[0..8], space_magic);
    if (config.collection_enabled != collectible or (config.space != null) != protected_space)
        return error.ConfigurationMismatch;
    if (cooperative or std.mem.eql(u8, bytes[0..8], legacy_online_magic)) {
        if (config.writer == null and !inactive) return error.WriterRequired;
    } else if (std.mem.eql(u8, bytes[0..8], magic) or collectible or protected_space) {
        if (config.writer != null or inactive) return error.ConfigurationMismatch;
    } else return error.UnsupportedFormat;
    const genesis = try r.valid(bytes[104..format_body].*);
    const scope = config.scope.store_id ++ config.scope.tenant_id ++ config.scope.domain_id;
    if (!std.mem.eql(u8, bytes[64..96], &config.authority)) return error.AccessDenied;
    if (r.read(bytes[56..64]) != config.epoch) return error.StaleEpoch;
    if (!std.mem.eql(u8, bytes[8..56], &scope) or r.read(bytes[96..104]) != config.max_replies)
        return error.ConfigurationMismatch;
    return .{ .genesis = genesis, .cooperative = cooperative };
}

fn grantLessThan(_: void, left: g.Row, right: g.Row) bool {
    return std.mem.lessThan(u8, &r.grantKey(left.resource, left.reservation_id), &r.grantKey(right.resource, right.reservation_id));
}

fn seedRows(a: Allocator, scope: g.Scope, seeds: []const Seed) ![]g.Row {
    if (seeds.len > bal.max_rows) return error.TooManyRows;
    const rows = try a.alloc(g.Row, seeds.len);
    errdefer a.free(rows);
    for (seeds, rows) |seed, *row| {
        const issued = try g.issueRoot(a, scope, &.{}, seed.resource, seed.id, seed.maximum);
        defer a.free(issued);
        row.* = issued[0];
    }
    std.mem.sort(g.Row, rows, {}, grantLessThan);
    return rows;
}

/// Make a fresh domain discoverable in one no-replace directory installation.
pub fn create(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, seeds: []const Seed) !void {
    try createProfile(a, io, parent, leaf, config, seeds, config.writer != null);
}

/// Bootstrap without a dummy authority. Inspect the resulting identity,
/// enroll it independently, then supply the real authority to open.
pub fn createProtected(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, seeds: []const Seed) !void {
    try createProfile(a, io, parent, leaf, config, seeds, true);
}

fn createProfile(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, seeds: []const Seed, gated: bool) !void {
    try validateLeaf(leaf);
    if (config.space != null and (gated or config.collection_enabled)) return error.InvalidConfig;
    try validateConfig(config);
    if (config.minimum_generation != 0 or config.expected_genesis != null or (gated and config.collection_enabled)) return error.InvalidConfig;
    try requireAbsent(io, parent, leaf);
    const rows = try seedRows(a, config.scope, seeds);
    defer a.free(rows);
    if (try bal.finishDebt(rows) > config.max_replies) return error.InvalidConfig;

    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const staging = staging_prefix.* ++ std.fmt.bytesToHex(nonce, .lower);
    try parent.createDir(io, &staging, .fromMode(0o700));
    var published = false;
    errdefer if (!published) {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        parent.deleteTree(io, &staging) catch {};
    };
    const dir = try parent.openDir(io, &staging, .{ .follow_symlinks = false });
    defer dir.close(io);
    const lock = try dir.createFile(io, lock_name, .{
        .exclusive = true,
        .truncate = false,
        .lock = .exclusive,
        .lock_nonblocking = true,
        .permissions = .fromMode(0o600),
    });
    defer lock.close(io);
    try slots.barrier(io, lock);
    try dir.createDir(io, arena_name, .fromMode(0o700));
    var data = try openArena(a, io, dir, config.scope);
    defer data.close();

    var allocations: Tree = .{ .arena = &data };
    try bal.persist(a, &allocations, &.{}, rows);
    var descriptor: r.Descriptor = .{ .scope = config.scope, .epoch = config.epoch };
    descriptor.digest = (r.Origin{
        .profile = if (gated) .cooperative else if (config.space != null) .guarded else .local,
        .public_window = config.public_window orelse 0,
    }).encode();
    descriptor.roots[@intFromEnum(r.Table.allocations)] = allocations.root;
    const genesis = try data.put(&descriptor.encode());
    try writeFormat(io, dir, config, genesis, gated);
    if (config.collection_enabled) try collection.save(io, dir, .{ .phase = .voided, .digest = genesis[2..].* }, null);
    try slots.initialize(io, dir, .{
        .scope = config.scope,
        .epoch = config.epoch,
        .generation = 0,
        .descriptor = genesis,
        .previous = null,
    });

    try syncDirectory(io, parent);
    try publication.install(io, parent, &staging, parent, leaf);
    published = true;
    syncDirectory(io, parent) catch return error.PublicationUnknown;
}

/// Acquire the domain lock and read its selected cut. The caller verifies the
/// descriptor and its dependencies and confirms the cut before serving.
pub fn open(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config) !Directory {
    return openProfile(a, io, parent, leaf, config, .ordinary);
}

/// Pin a protected replica for verification of proposed bytes only.
/// An inactive directory never supplies a Store or a writer life.
pub fn forPreparation(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config) !Directory {
    if (config.writer != null) return error.ConfigurationMismatch;
    return openProfile(a, io, parent, leaf, config, .inactive);
}

/// Internal collector entry. The maintenance path must check the exact
/// decision itself and can never issue a live store handle.
pub fn forCollection(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config) !Directory {
    if (!config.collection_enabled) return error.CollectionDisabled;
    return openProfile(a, io, parent, leaf, config, .collect);
}

pub const LocalCut = struct {
    identity: @import("writer_fence.zig").Identity,
    slot: slots.Slot,
    live_replies: u64,
    finish_debt: u64,
    intent_debt: u64,
};

/// Local evidence only. No assignment, repair, selection of an earlier
/// generation, authoritative read, replay result or active handle.
pub fn inspectProtected(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config) !LocalCut {
    var dir = try openProfile(a, io, parent, leaf, config, .inactive);
    defer dir.close(io);
    const cut = try @import("transaction_recovery.zig").recover(a, &dir, config);
    defer a.free(cut.rows);
    try slots.confirm(io, dir.dir, dir.slot);
    return .{ .identity = @import("writer_recovery.zig").identity(&dir, config), .slot = dir.slot, .live_replies = cut.head.live_replies, .finish_debt = cut.finish_debt, .intent_debt = cut.intent_debt };
}

fn openProfile(a: Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, mode: enum { ordinary, inactive, collect }) !Directory {
    try validateLeaf(leaf);
    if (config.space != null and (config.writer != null or config.collection_enabled or mode != .ordinary))
        return error.ConfigurationMismatch;
    try validateConfig(config);
    const dir = parent.openDir(io, leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.SymLinkLoop, error.NotDir => return error.Corrupt,
        else => return err,
    };
    errdefer dir.close(io);
    try publication.checkOpenedDestination(io, dir, leaf, staging_prefix);
    const lock = (try openRegular(io, dir, lock_name, 0, true)).file;
    errdefer lock.close(io);
    const profile = try readFormat(io, dir, config, mode == .inactive);
    const genesis = profile.genesis;
    if (config.expected_genesis) |expected| if (!std.meta.eql(expected, genesis)) return error.WrongIdentity;
    for (slots.names) |name| _ = try requiredRegular(io, dir, name);
    const slot = try slots.load(io, dir, config.scope, config.epoch);
    switch (slot.generation) {
        0 => if (!std.mem.eql(u8, &slot.descriptor, &genesis)) return error.Corrupt,
        1 => if (!std.mem.eql(u8, &slot.previous.?, &genesis)) return error.Corrupt,
        else => {},
    }
    if (slot.generation < config.minimum_generation) return error.StaleGeneration;
    if (config.collection_enabled) {
        _ = try collection.load(io, dir) orelse return error.Corrupt;
        if (mode != .collect) try collection.admit(io, dir);
    }
    var data = try openArena(a, io, dir, config.scope);
    errdefer data.close();
    data.options.transaction.?.guarded = config.space != null;
    // Cover a bootstrap rename that became visible before its creator
    // finished the parent directory barrier.
    try syncDirectory(io, parent);
    return .{ .dir = dir, .lock = lock, .data = data, .slot = slot, .genesis = genesis, .cooperative = profile.cooperative };
}

const testing = std.testing;
const test_config: Config = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .epoch = 5,
    .authority = @splat(6),
    .max_replies = 17,
};
const money: g.ResourceKey = .{ .account_id = @splat(7), .unit_id = @splat(8) };
const device: g.ResourceKey = .{ .account_id = @splat(7), .unit_id = @splat(9), .location = .{ .device = @splat(10) } };

test "transaction directory publishes seeded genesis and holds one owner lock" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const seeds: []const Seed = &.{
        .{ .resource = device, .id = @splat(11), .maximum = 3 },
        .{ .resource = money, .id = @splat(11), .maximum = 13 },
    };
    try create(a, io, tmp.dir, "domain", test_config, seeds);
    {
        var opened = try open(a, io, tmp.dir, "domain", test_config);
        defer opened.close(io);
        try testing.expectError(error.WouldBlock, open(a, io, tmp.dir, "domain", test_config));
        try testing.expectEqual(opened.genesis, opened.slot.descriptor);
        try testing.expectEqual(0, opened.slot.generation);
        const bytes = try opened.data.get(a, opened.genesis, null);
        defer a.free(bytes);
        const descriptor = try r.Descriptor.decode(bytes);
        try testing.expectEqual(test_config.scope, descriptor.scope);
        try testing.expectEqual(test_config.epoch, descriptor.epoch);
        const tree: Tree = .{
            .arena = &opened.data,
            .root = descriptor.roots[@intFromEnum(r.Table.allocations)],
        };
        const rows = try bal.load(a, test_config.scope, tree);
        defer a.free(rows);
        try testing.expectEqual(2, rows.len);
        try testing.expectEqual(13, rows[0].free);
        try testing.expectEqual(3, rows[1].free);
    }
    var reopened = try open(a, io, tmp.dir, "domain", test_config);
    defer reopened.close(io);
    try slots.confirm(io, reopened.dir, reopened.slot);
}

test "transaction directory rejects unsafe names, existing targets and inconsistent configuration" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "", ".", "..", "a/b", "a\\b", "a\x00b", staging_prefix, ".RuRaL-tX-StAgE-0123456789abcdef0123456789abcdef", ".rural-tx-\u{017f}tage-X" }) |leaf| {
        try testing.expectError(error.InvalidPath, create(a, io, tmp.dir, leaf, test_config, &.{}));
        try testing.expectError(error.InvalidPath, open(a, io, tmp.dir, leaf, test_config));
    }
    try testing.expectError(error.NameTooLong, create(a, io, tmp.dir, "a" ** 256, test_config, &.{}));
    try tmp.dir.createDir(io, "legacy", .default_dir);
    try testing.expectError(error.PathAlreadyExists, create(a, io, tmp.dir, "legacy", test_config, &.{}));
    try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "legacy", test_config));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "legacy/LOCK", .{}));

    try create(a, io, tmp.dir, "domain", test_config, &.{});
    try testing.expectError(error.PathAlreadyExists, create(a, io, tmp.dir, "domain", test_config, &.{}));
    var wrong = test_config;
    wrong.authority[0] ^= 1;
    try testing.expectError(error.AccessDenied, open(a, io, tmp.dir, "domain", wrong));
    wrong = test_config;
    wrong.scope.domain_id[0] ^= 1;
    try testing.expectError(error.ConfigurationMismatch, open(a, io, tmp.dir, "domain", wrong));
    wrong = test_config;
    wrong.epoch += 1;
    try testing.expectError(error.StaleEpoch, open(a, io, tmp.dir, "domain", wrong));
    wrong = test_config;
    wrong.max_replies += 1;
    try testing.expectError(error.ConfigurationMismatch, open(a, io, tmp.dir, "domain", wrong));
    wrong = test_config;
    wrong.minimum_generation = 1;
    try testing.expectError(error.StaleGeneration, open(a, io, tmp.dir, "domain", wrong));
    wrong = test_config;
    wrong.expected_genesis = @splat(1);
    try testing.expectError(error.WrongIdentity, open(a, io, tmp.dir, "domain", wrong));
    try testing.expectError(error.InvalidConfig, create(a, io, tmp.dir, "other", wrong, &.{}));
}

test "transaction directory refuses links and never recreates missing children" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try create(a, io, tmp.dir, "domain", test_config, &.{});
    const dir = try tmp.dir.openDir(io, "domain", .{});
    defer dir.close(io);
    try tmp.dir.symLink(io, "domain", "alias", .{ .is_directory = true });
    try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "alias", test_config));
    try testing.expectError(error.PathAlreadyExists, create(a, io, tmp.dir, "alias", test_config, &.{}));

    for ([_][]const u8{ lock_name, format_name, slots.names[0], slots.names[1] }) |name| {
        try dir.hardLink(name, dir, "hardlink", io, .{});
        try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "domain", test_config));
        try dir.deleteFile(io, "hardlink");

        try dir.rename(name, dir, "original", io);
        try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "domain", test_config));
        try testing.expectError(error.FileNotFound, dir.statFile(io, name, .{}));
        try dir.symLink(io, "original", name, .{});
        try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "domain", test_config));
        try dir.deleteFile(io, name);
        try dir.rename("original", dir, name, io);
    }
    try dir.rename(arena_name, dir, "original", io);
    try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "domain", test_config));
    try testing.expectError(error.FileNotFound, dir.statFile(io, arena_name, .{}));
    try dir.symLink(io, "original", arena_name, .{ .is_directory = true });
    try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "domain", test_config));
}

test "transaction directory rejects a damaged FORMAT and cleans failed bootstrap staging" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const duplicate: Seed = .{ .resource = money, .id = @splat(11), .maximum = 13 };
    try testing.expectError(error.InvalidState, create(a, io, tmp.dir, "not-installed", test_config, &.{ duplicate, duplicate }));
    var entries = tmp.dir.iterate();
    try testing.expect((try entries.next(io)) == null);
    try create(a, io, tmp.dir, "domain", test_config, &.{});
    const dir = try tmp.dir.openDir(io, "domain", .{});
    defer dir.close(io);
    const file = try dir.openFile(io, format_name, .{ .mode = .read_write });
    defer file.close(io);
    var last: [1]u8 = undefined;
    try testing.expectEqual(1, try file.readPositionalAll(io, &last, format_size - 1));
    last[0] ^= 1;
    try file.writePositionalAll(io, &last, format_size - 1);
    try testing.expectError(error.Corrupt, open(a, io, tmp.dir, "domain", test_config));
}

test "transaction directory reads exact FORMAT once and rejects length changes during the read" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try create(a, io, tmp.dir, "domain", test_config, &.{});
    const dir = try tmp.dir.openDir(io, "domain", .{});
    defer dir.close(io);
    const marker = try dir.openFile(io, format_name, .{ .mode = .read_write });
    defer marker.close(io);
    var last: [1]u8 = undefined;
    try testing.expectEqual(last.len, try marker.readPositionalAll(io, &last, format_size - last.len));

    const Probe = struct {
        threadlocal var writable: Io.File = undefined;
        threadlocal var action: enum { unchanged, shorten, grow } = .unchanged;
        threadlocal var reads: usize = 0;

        fn read(ctx: ?*anyopaque, file: Io.File, data: []const []u8, offset: u64) Io.File.ReadPositionalError!usize {
            reads += 1;
            if (action == .shorten and offset == 0)
                writable.setLength(io, format_size - 1) catch return error.InputOutput;
            const count = try io.vtable.fileReadPositional(ctx, file, data, offset);
            if (action == .grow and offset == 0)
                writable.setLength(io, format_size + 1) catch return error.InputOutput;
            return count;
        }
    };
    var vtable = io.vtable.*;
    vtable.fileReadPositional = Probe.read;
    const hooked_io: Io = .{ .userdata = io.userdata, .vtable = &vtable };
    Probe.writable = marker;
    Probe.action = .unchanged;
    Probe.reads = 0;
    _ = try readFormat(hooked_io, dir, test_config, false);
    try testing.expectEqual(1, Probe.reads);

    Probe.action = .shorten;
    try testing.expectError(error.Corrupt, readFormat(hooked_io, dir, test_config, false));
    try marker.writePositionalAll(io, &last, format_size - last.len);
    Probe.action = .grow;
    try testing.expectError(error.Corrupt, readFormat(hooked_io, dir, test_config, false));
    try testing.expectEqual(format_size + 1, (try marker.stat(io)).size);
}

test "transaction register format cannot be downgraded by replacing a valid FORMAT marker" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try createProtected(a, io, tmp.dir, "moved", test_config, &.{});
    try create(a, io, tmp.dir, "ordinary", test_config, &.{});
    const origin = try inspectProtected(a, io, tmp.dir, "moved", test_config);
    var local = try open(a, io, tmp.dir, "ordinary", test_config);
    try testing.expect(!std.meta.eql(local.genesis, origin.identity.genesis));
    local.close(io);
    for ([_][]const u8{ "moved", "ordinary" }, 0..) |leaf, i| {
        const dir = try tmp.dir.openDir(io, leaf, .{});
        defer dir.close(io);
        const file = try dir.openFile(io, format_name, .{ .mode = .read_write });
        defer file.close(io);
        var buf: [format_size]u8 = undefined;
        try testing.expectEqual(format_size, try file.readPositionalAll(io, &buf, 0));
        buf[0..8].* = legacy_online_magic.*;
        Sha256.hash(buf[0..format_body], buf[format_body..], .{});
        try file.writePositionalAll(io, &buf, 0);
        if (i == 0) {
            try testing.expectError(error.Corrupt, inspectProtected(a, io, tmp.dir, leaf, test_config));
        } else {
            // The previous experimental writer profile still opens at its
            // original genesis. It has no cooperative register capability.
            _ = try inspectProtected(a, io, tmp.dir, leaf, test_config);
            var prior = try openProfile(a, io, tmp.dir, leaf, test_config, .inactive);
            defer prior.close(io);
            try testing.expectEqual(false, prior.cooperative.?);
        }
    }
}

test "transaction directory capacity marker requires matching live configuration" {
    const capacity = @import("transaction_space.zig");
    const Allow = struct {
        fn admit(_: *anyopaque, _: capacity.Proposal) bool {
            return true;
        }
    };
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var first_context: u8 = 0;
    const guard: capacity.Provider = .{ .context = &first_context, .admit = Allow.admit };
    var guarded = test_config;
    guarded.space = guard;

    try create(a, io, tmp.dir, "ordinary", test_config, &.{});
    try testing.expectError(error.ConfigurationMismatch, open(a, io, tmp.dir, "ordinary", guarded));
    try create(a, io, tmp.dir, "guarded", guarded, &.{});
    {
        const dir = try tmp.dir.openDir(io, "guarded", .{ .follow_symlinks = false });
        defer dir.close(io);
        const file = (try openRegular(io, dir, format_name, format_size, false)).file;
        defer file.close(io);
        var bytes: [8]u8 = undefined;
        try testing.expectEqual(bytes.len, try file.readPositionalAll(io, &bytes, 0));
        try testing.expectEqualSlices(u8, "RUTXSP01", &bytes);
    }
    try testing.expectError(error.ConfigurationMismatch, open(a, io, tmp.dir, "guarded", test_config));
    try testing.expectError(error.ConfigurationMismatch, inspectProtected(a, io, tmp.dir, "guarded", test_config));
    try testing.expectError(error.ConfigurationMismatch, inspectProtected(a, io, tmp.dir, "guarded", guarded));

    // The marker persists the profile only. A fresh provider context from
    // the host can reopen it without changing the domain's identity.
    var renewed_context: u8 = 0;
    guarded.space.?.context = &renewed_context;
    var opened = try open(a, io, tmp.dir, "guarded", guarded);
    defer opened.close(io);
    try testing.expectEqual(0, opened.slot.generation);
    try testing.expectEqual(false, opened.cooperative.?);
    try testing.expectError(error.SpaceAdmissionRequired, opened.data.put("unguarded"));
}

test "transaction directory capacity profile excludes collection and writer bootstrap" {
    const capacity = @import("transaction_space.zig");
    const fence = @import("writer_fence.zig");
    const Deny = struct {
        fn admit(_: *anyopaque, _: capacity.Proposal) bool {
            return false;
        }
        fn current(_: *anyopaque, _: fence.Identity) !slots.Slot {
            return error.NotUsed;
        }
        fn acquire(_: *anyopaque, _: fence.Identity, _: slots.Slot, _: t.Id) !void {
            return error.NotUsed;
        }
        fn check(_: *anyopaque, _: fence.Identity, _: slots.Slot, _: t.Id) !bool {
            return error.NotUsed;
        }
        fn decide(_: *anyopaque, _: fence.Identity, _: slots.Slot, _: t.Id, _: slots.Slot) !void {
            return error.NotUsed;
        }
        fn release(_: *anyopaque, _: fence.Identity, _: t.Id) void {}
    };
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var context: u8 = 0;
    var guarded = test_config;
    guarded.space = .{ .context = &context, .admit = Deny.admit };

    try testing.expectError(error.InvalidConfig, createProtected(a, io, tmp.dir, "bootstrap", guarded, &.{}));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "bootstrap", .{}));
    try create(a, io, tmp.dir, "guarded", guarded, &.{});

    var incompatible = guarded;
    incompatible.collection_enabled = true;
    try testing.expectError(error.InvalidConfig, create(a, io, tmp.dir, "collect", incompatible, &.{}));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "collect", .{}));
    try testing.expectError(error.ConfigurationMismatch, forCollection(a, io, tmp.dir, "guarded", incompatible));
    try testing.expectError(error.ConfigurationMismatch, open(a, io, tmp.dir, "guarded", incompatible));

    incompatible = guarded;
    incompatible.writer = .{
        .context = &context,
        .current = Deny.current,
        .acquire = Deny.acquire,
        .check = Deny.check,
        .decide = Deny.decide,
        .release = Deny.release,
    };
    try testing.expectError(error.InvalidConfig, create(a, io, tmp.dir, "writer", incompatible, &.{}));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "writer", .{}));
    try testing.expectError(error.ConfigurationMismatch, open(a, io, tmp.dir, "guarded", incompatible));
}

test "transaction directory capacity profile rejects invalid provider allocation units on create and open" {
    const capacity = @import("transaction_space.zig");
    const Allow = struct {
        fn admit(_: *anyopaque, _: capacity.Proposal) bool {
            return true;
        }
    };
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var context: u8 = 0;
    var guarded = test_config;
    guarded.space = .{ .context = &context, .admit = Allow.admit };
    try create(a, io, tmp.dir, "guarded", guarded, &.{});

    guarded.space.?.allocation_unit = 513;
    try testing.expectError(error.InvalidConfig, create(a, io, tmp.dir, "invalid", guarded, &.{}));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "invalid", .{}));
    try testing.expectError(error.InvalidConfig, open(a, io, tmp.dir, "guarded", guarded));
}

test "transaction space verified genesis rejects both directions of marker substitution" {
    const tx = @import("transaction_commit.zig");
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const Allow = struct {
        fn admit(_: *anyopaque, _: tx.space.Proposal) bool {
            return true;
        }
    };
    var guard = test_config;
    var ctx: u8 = 0;
    guard.space = .{ .context = &ctx, .admit = Allow.admit };
    for ([_]bool{ true, false }) |initially_guarded| {
        const leaf = if (initially_guarded) "downgrade" else "upgrade";
        try create(a, io, tmp.dir, leaf, if (initially_guarded) guard else test_config, &.{});
        const dir = try tmp.dir.openDir(io, leaf, .{});
        defer dir.close(io);
        const file = try dir.openFile(io, format_name, .{ .mode = .read_write });
        defer file.close(io);
        var buf: [format_size]u8 = undefined;
        try testing.expectEqual(format_size, try file.readPositionalAll(io, &buf, 0));
        buf[0..8].* = if (initially_guarded) magic.* else space_magic.*;
        Sha256.hash(buf[0..format_body], buf[format_body..], .{});
        try file.writePositionalAll(io, &buf, 0);
        try testing.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, if (initially_guarded) test_config else guard));
    }
}
