//! An offline, read-only RURALTX1 seed installer for one returning device.
//! The serialized supervisor provisions the destination on that device and
//! keeps its reseed requirement outside the returning disk. Ordinary peer
//! requests remain gated. A seed-only carrier may return only the named
//! object; the installer determines the closure from local verification.
const std = @import("std");
const rejoin = @import("peer_rejoin.zig");
const peer = @import("peer_session.zig");
const arena = @import("../storage/arena.zig");
const codec = @import("../storage/replica_codec.zig");
const check = @import("../storage/replica_check.zig");
const t = @import("../storage/transaction_types.zig");
const records = @import("../storage/transaction_records.zig");
const dirs = @import("../storage/transaction_directory.zig");
const slots = @import("../storage/transaction_slots.zig");
const loose = @import("../storage/transaction_loose.zig");
const recovery = @import("../storage/transaction_recovery.zig");
const tx_state = @import("../storage/transaction_state.zig");
const pages = @import("../storage/transaction_read.zig");
const wire = @import("../storage/transaction_wire.zig");
const Access = @import("../storage/transaction_commit.zig").Access;
const layout = @import("../storage/restore_layout.zig");
const publication = @import("../storage/publish_directory.zig");

const Io = std.Io;
const A = std.mem.Allocator;
const Hash = t.Hash;
const stage_prefix = ".rural-reseed-";
const record = "CLOSURE";

/// The RU-07 log cut and the RURALTX1 transaction cut have distinct
/// coordinates. The independent rejoin authority binds them by selecting
/// this image's address for the exact RU-07 cut and current policy.
pub const Image = struct {
    slot: slots.Slot,
    genesis: Hash,
    authority: t.Digest,
    max_replies: u64,

    pub fn address(self: Image) !Hash {
        const s = self.slot;
        _ = try records.valid(s.descriptor);
        _ = try records.valid(self.genesis);
        if (s.epoch == 0 or self.max_replies == 0) return error.InvalidImage;
        if (s.previous) |previous| {
            _ = try records.valid(previous);
            if (s.generation == 0 or std.meta.eql(previous, s.descriptor)) return error.InvalidImage;
        } else if (s.generation != 0 or !std.meta.eql(s.descriptor, self.genesis)) return error.InvalidImage;
        return arena.blake3Multihash(&("rural/peer-seed-image/1\x00".* ++
            scopeBytes(s.scope) ++ le(u64, s.epoch) ++ le(u64, s.generation) ++ s.descriptor ++
            [1]u8{@intFromBool(s.previous != null)} ++ (s.previous orelse @as(Hash, @splat(0))) ++
            self.genesis ++ self.authority ++ le(u64, self.max_replies)));
    }
};

pub const Want = struct {
    binding: rejoin.Binding,
    target: rejoin.SeedTarget,
    object: Hash,
};

/// Adapter for an authenticated seed-only source. The channel claim must
/// come from the supervisor's carrier, not from response bytes. The buffer
/// is sized by both the object cap and the remaining transfer budget.
/// Successful receive must include the complete object and no excess bytes.
pub const Source = struct {
    channel: peer.AuthenticatedChannel,
    context: *anyopaque,
    receive: *const fn (*anyopaque, Want, []u8) anyerror!usize,
};

/// Each visited address must be authorized for the exact immutable target
/// under current erasure and revocation policy, including history, metadata,
/// and all of the content it names. Failure prevents the private copy.
pub const ObjectPolicy = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, Want) anyerror!bool,
};

/// Seed-only source endpoint. The supervisor gives it the exact enrolled
/// channel, independently approved target and a donor arena for that scope.
/// Its policy must permit export of the exact address for this seed, not
/// merely membership in a tenant or access to the donor's filesystem.
pub const Owner = struct {
    io: Io,
    data: Io.Dir,
    binding: rejoin.Binding,
    target: rejoin.SeedTarget,
    objects: ObjectPolicy,

    pub fn serve(self: Owner, want: Want, out: []u8) !usize {
        if (!std.meta.eql(want.binding, self.binding) or !std.meta.eql(want.target, self.target))
            return error.WrongBinding;
        if (!try self.objects.allow(self.objects.context, want)) return error.ErasedOrRevokedObject;
        const file = try loose.open(self.io, self.data, want.object, (arena.Options{}).max_blob_bytes, .{});
        defer file.close(self.io);
        const size = (try file.stat(self.io)).size;
        if (size > out.len) return error.OverBudget;
        const bytes = out[0..@intCast(size)];
        errdefer std.crypto.secureZero(u8, bytes);
        var excess: [1]u8 = undefined;
        if (try file.readPositionalAll(self.io, bytes, 0) != bytes.len or
            try file.readPositionalAll(self.io, &excess, size) != 0 or
            !std.meta.eql(arena.blake3Multihash(bytes), want.object)) return error.AddressMismatch;
        if (!try self.objects.allow(self.objects.context, want)) return error.ErasedOrRevokedObject;
        return bytes.len;
    }
};

pub const Step = enum { copied, verified, rename, directory_sync };
pub const Hook = struct { context: *anyopaque, visit: *const fn (*anyopaque, Step) anyerror!void };

pub const Store = struct {
    allocator: A,
    io: Io,
    parent: Io.Dir,
    leaf: []const u8,
    binding: rejoin.Binding,
    target: rejoin.SeedTarget,
    image: Image,
    authority: rejoin.Host,
    objects: ObjectPolicy,
    import_history: ?@import("../storage/replica_evidence.zig").History = null,
    max_object_bytes: usize = 8 * 1024 * 1024,
    max_objects: u32 = 1 << 20,
    max_bytes: u64 = 64 << 30,
    max_replay_visits: u64 = 8 << 20,
    max_replay_bytes: u64 = 256 << 30,

    /// This host represents the dedicated reseed destination. It will never
    /// return the old replica's data as usable. Keep Store, Gate and all host
    /// state stable and serialize admission, storage and policy publication.
    pub fn host(self: *Store) rejoin.Host {
        return .{ .context = self, .current = current, .observed = observed, .confirmSeed = confirmSeed, .confirmFrontier = confirmFrontier };
    }

    fn current(context: *anyopaque, binding: rejoin.Binding, prior: ?codec.Position) !rejoin.Current {
        const self: *Store = @ptrCast(@alignCast(context));
        return self.authority.current(self.authority.context, binding, prior);
    }

    fn observed(context: *anyopaque, binding: rejoin.Binding) !rejoin.Observed {
        const self: *Store = @ptrCast(@alignCast(context));
        if (!std.meta.eql(binding, self.binding)) return error.WrongBinding;
        var state = try self.authority.observed(self.authority.context, binding);
        // The record is a locator. The gate must independently call
        // confirmSeed before any of these provisional counters become usable.
        state.data = null;
        const receipt = self.readReceipt() catch return state;
        state.data = .{
            .epoch = self.target.policy.rules.epoch,
            .erasure = self.target.policy.rules.erasure,
            .revocation = self.target.policy.rules.revocation,
            .key = null,
            .frontier = self.target.seed.cut,
            .seed_receipt = receipt,
        };
        return state;
    }

    fn confirmSeed(context: *anyopaque, target: rejoin.SeedTarget, receipt: rejoin.SeedReceipt) !bool {
        const self: *Store = @ptrCast(@alignCast(context));
        if (!std.meta.eql(target, self.target)) return false;
        return std.meta.eql(receipt, try self.verify());
    }

    fn confirmFrontier(context: *anyopaque, target: rejoin.FrontierTarget) !bool {
        const self: *Store = @ptrCast(@alignCast(context));
        if (!std.meta.eql(target.required_seed, @as(?rejoin.SeedTarget, self.target)) or
            !target.observed.frontier.eql(self.target.seed.cut)) return false;
        return self.authority.confirmFrontier(self.authority.context, target);
    }

    fn validate(self: *const Store) !void {
        if (self.leaf.len == 0 or self.leaf.len > 255 or
            std.mem.indexOfAny(u8, self.leaf, "/\\\x00") != null or
            std.mem.eql(u8, self.leaf, ".") or std.mem.eql(u8, self.leaf, "..") or
            std.mem.startsWith(u8, self.leaf, stage_prefix)) return error.InvalidPath;
        if (!self.target.scope.eql(self.binding.scope) or !self.target.scope.eql(self.image.slot.scope) or
            !std.meta.eql(self.binding.channel.store, self.binding.scope.store_id) or
            !std.meta.eql(self.binding.channel.scope, @as(?t.Scope, self.binding.scope)) or
            !rejoin.validChannel(self.binding.channel) or
            !std.meta.eql(self.target.node, self.binding.channel.remote.device) or
            self.target.policy.rules.epoch != self.image.slot.epoch or
            !std.meta.eql(self.target.seed.image, try self.image.address())) return error.WrongImage;
        // The loose RURALTX1 profile has no approved sealed read path.
        if (self.target.policy.rules.key != .unsealed) return error.UnsupportedSeedKey;
        if (self.max_object_bytes == 0 or self.max_object_bytes > (arena.Options{}).max_blob_bytes or
            self.max_objects == 0 or self.max_objects > 1 << 22) return error.InvalidBudget;
    }

    fn requireCurrent(self: *const Store, prior: ?codec.Position) !codec.Position {
        try self.validate();
        const auth = self.authority;
        const live = try auth.current(auth.context, self.binding, prior);
        const installed = try auth.observed(auth.context, self.binding);
        const rules = self.target.policy.rules;
        const membership = try live.membership.stamp(self.binding.channel.store);
        if (!std.meta.eql(live.binding, self.binding) or
            !rejoin.validCurrent(live, membership) or !std.meta.eql(membership, self.target.policy.membership) or
            !std.meta.eql(live.membership.trust.pin.admin_key, self.target.policy.administrator) or
            !std.meta.eql(live.rules, rules) or
            !std.meta.eql(live.seed, @as(?rejoin.Seed, self.target.seed)) or
            !std.meta.eql(installed.policy, @as(?rejoin.Policy, self.target.policy)) or
            !rejoin.contains(installed.readable, rules.read_format) or
            !rejoin.contains(installed.writable, rules.write_format)) return error.PolicyChanged;
        _ = try check.checkPeerDevices(live.membership.table.?, self.binding.channel.local.device, self.target.node);
        if (rejoin.regressed(prior, live.head)) return error.PolicyChanged;
        return live.head;
    }

    fn receiptBytes(self: *const Store) ![receipt_len]u8 {
        const p = self.target.policy;
        const n = self.target.node;
        return receipt_domain.* ++ scopeBytes(self.target.scope) ++ n.node.raw ++ n.key ++ n.machine ++
            le(u64, p.membership.table.version) ++ p.membership.table.digest ++ le(u64, p.membership.enrollment_floor) ++
            le(u16, p.membership.formats.reader) ++ le(u16, p.membership.formats.writer) ++
            p.membership.required_features ++ p.administrator ++ le(u64, p.rules.revision) ++ p.rules.digest ++
            le(u64, p.rules.epoch) ++ le(u64, p.rules.retention) ++ le(u64, p.rules.erasure) ++ le(u64, p.rules.revocation) ++
            le(u16, p.rules.read_format) ++ le(u16, p.rules.write_format) ++ [1]u8{0} ++
            try self.target.seed.cut.encode() ++ self.target.seed.image;
    }

    fn readReceipt(self: *const Store) !rejoin.SeedReceipt {
        try self.validate();
        const dir = try self.parent.openDir(self.io, self.leaf, .{ .follow_symlinks = false });
        defer dir.close(self.io);
        const lock = try self.openRecord(dir);
        defer lock.close(self.io);
        return .{ .target = self.target, .install_record = arena.blake3Multihash(&try self.receiptBytes()) };
    }

    fn openRecord(self: *const Store, dir: Io.Dir) !Io.File {
        const expected = try self.receiptBytes();
        const before = try dir.statFile(self.io, record, .{ .follow_symlinks = false });
        if (before.kind != .file or before.nlink != 1 or before.size != expected.len) return error.InvalidReceipt;
        const file = try dir.openFile(self.io, record, .{
            .allow_directory = false,
            .follow_symlinks = false,
            .lock = .shared,
            .lock_nonblocking = true,
        });
        errdefer file.close(self.io);
        const after = try file.stat(self.io);
        if (after.kind != .file or after.nlink != 1 or after.inode != before.inode or after.size != expected.len)
            return error.InvalidReceipt;
        var bytes: [receipt_len + 1]u8 = undefined;
        if (try file.readPositionalAll(self.io, &bytes, 0) != expected.len or
            !std.mem.eql(u8, bytes[0..expected.len], &expected)) return error.InvalidReceipt;
        return file;
    }

    /// The caller must put this host on the actual session admission gate.
    /// Expected errors or interruptions may leave private staging, or a
    /// renamed image with an unknown outcome. Reopen with verify(), which
    /// performs a local-only walk and completes the publication barrier.
    pub fn install(self: *Store, gate: *rejoin.Gate, source: Source, hook: ?Hook) !rejoin.SeedReceipt {
        try self.validate();
        if (!std.meta.eql(source.channel, self.binding.channel) or
            !std.meta.eql(gate.binding, self.binding)) return error.WrongBinding;
        const target = switch (gate.evaluate(self.host())) {
            .needs_verified_reseed => |selection| selection orelse return error.SeedUnavailable,
            .needs_policy => return error.PolicyRequired,
            .isolated => return error.PeerIsolated,
            else => return error.ReseedNotRequired,
        };
        if (!std.meta.eql(target, self.target)) return error.WrongImage;
        var anchor = try self.requireCurrent(gate.authority_head);
        if (self.parent.statFile(self.io, self.leaf, .{ .follow_symlinks = false })) |_| {
            return error.PathAlreadyExists;
        } else |err| if (err != error.FileNotFound) return err;

        var nonce: [16]u8 = undefined;
        try self.io.randomSecure(&nonce);
        const staging = stage_prefix.* ++ std.fmt.bytesToHex(nonce, .lower);
        try self.parent.createDir(self.io, &staging, .fromMode(0o700));
        var published = false;
        defer if (!published) {
            const protection = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(protection);
            self.parent.deleteTree(self.io, &staging) catch {};
        };
        const dir = try self.parent.openDir(self.io, &staging, .{ .follow_symlinks = false });
        defer dir.close(self.io);
        const lock = try dir.createFile(self.io, record, .{
            .exclusive = true,
            .read = true,
            .permissions = .fromMode(0o600),
            .lock = .exclusive,
            .lock_nonblocking = true,
        });
        defer lock.close(self.io);
        try dir.createDir(self.io, "arena", .fromMode(0o700));
        const data = try dir.openDir(self.io, "arena", .{ .follow_symlinks = false });
        defer data.close(self.io);
        var writer = self.directory(dir, lock, data, true);
        {
            const scratch = try self.allocator.alloc(u8, @intCast(@min(self.max_object_bytes, self.max_bytes)));
            defer self.allocator.free(scratch);
            var pull: Walk = .{
                .store = self,
                .anchor = anchor,
                .source = source,
                .dest = &writer.data,
                .scratch = scratch,
                .objects_left = self.max_objects,
                .bytes_left = self.max_bytes,
            };
            defer pull.seen.deinit(self.allocator);
            try pull.replay(&writer);
            anchor = pull.anchor;
        }
        try mark(hook, .copied);
        const bytes = try self.receiptBytes();
        try lock.writePositionalAll(self.io, &bytes, 0);
        try slots.barrier(self.io, lock);
        try syncDir(self.io, data);
        try syncDir(self.io, dir);

        var audit: Walk = .{ .store = self, .anchor = anchor };
        defer audit.seen.deinit(self.allocator);
        try audit.replay(&writer);
        try layout.verify(self.io, dir, &audit.seen);
        try mark(hook, .verified);
        try audit.recheck();
        try publication.install(self.io, self.parent, &staging, self.parent, self.leaf);
        published = true;
        mark(hook, .rename) catch return error.OutcomeUnknown;
        syncDir(self.io, self.parent) catch return error.OutcomeUnknown;
        mark(hook, .directory_sync) catch return error.OutcomeUnknown;
        audit.recheck() catch return error.PublishedUnverified;
        return .{ .target = self.target, .install_record = arena.blake3Multihash(&bytes) };
    }

    /// Reopen a receipt from the dedicated destination, without a donor.
    /// The calling host certifies the physical destination belongs to the
    /// returning device and keeps the on-disk files stable through use.
    pub fn verify(self: *const Store) !rejoin.SeedReceipt {
        const anchor = try self.requireCurrent(null);
        const dir = try self.parent.openDir(self.io, self.leaf, .{ .follow_symlinks = false });
        defer dir.close(self.io);
        const lock = try self.openRecord(dir);
        defer lock.close(self.io);
        const data = try dir.openDir(self.io, "arena", .{ .follow_symlinks = false });
        defer data.close(self.io);
        var view = self.directory(dir, lock, data, false);
        var audit: Walk = .{ .store = self, .anchor = anchor };
        defer audit.seen.deinit(self.allocator);
        try audit.replay(&view);
        try layout.verify(self.io, dir, &audit.seen);
        try syncDir(self.io, self.parent);
        try audit.recheck();
        return .{ .target = self.target, .install_record = arena.blake3Multihash(&try self.receiptBytes()) };
    }

    /// Serve only current seed data through ordinary ReadAt validation and
    /// the authenticated host's access capability. Historical generations
    /// and a newer authoritative head require a separate authorized path.
    pub fn readAt(self: *Store, gate: *rejoin.Gate, access: Access, query: t.ReadAt) !pages.Page {
        if (!std.meta.eql(gate.binding, self.binding) or !access.read or
            !access.scope.eql(self.binding.scope) or !query.scope.eql(access.scope) or
            access.epoch != self.image.slot.epoch or !std.meta.eql(access.authority, self.image.authority))
            return error.AccessDenied;
        const request: t.Request = .{ .read_at = query };
        try wire.validate(request);
        if (access.policy) |permit| {
            if (!permit.allow(permit.context, access.client, request)) return error.AccessDenied;
        }
        if (query.generation != self.image.slot.generation) return error.StaleGeneration;
        const ready = try gate.requireReady(self.host());
        const dir = try self.parent.openDir(self.io, self.leaf, .{ .follow_symlinks = false });
        defer dir.close(self.io);
        const lock = try self.openRecord(dir);
        defer lock.close(self.io);
        const data = try dir.openDir(self.io, "arena", .{ .follow_symlinks = false });
        defer data.close(self.io);
        var view = self.directory(dir, lock, data, false);
        const slot = self.image.slot;
        const head = try tx_state.descriptor(&view.data, self.allocator, slot.descriptor, slot.scope, slot.epoch, slot.generation);
        const tree = (tx_state.State{
            .a = self.allocator,
            .data = &view.data,
            .head = head,
            .hash = slot.descriptor,
            .rows = &.{},
            .max_replies = self.image.max_replies,
            .verify_only = true,
        }).tree(.keys);
        const result = try pages.read(self.allocator, tree, query);
        errdefer result.deinit(self.allocator);
        if (!ready.eql(try self.requireCurrent(ready))) return error.SuffixRequired;
        if (access.policy) |permit| {
            if (!permit.allow(permit.context, access.client, request)) return error.AccessDenied;
        }
        return result;
    }

    fn directory(self: *const Store, dir: Io.Dir, lock: Io.File, data: Io.Dir, writing: bool) dirs.Directory {
        return .{
            .dir = dir,
            .lock = lock,
            .slot = self.image.slot,
            .genesis = self.image.genesis,
            .data = .{ .allocator = self.allocator, .io = self.io, .dir = data, .options = .{
                .transaction = .{},
                .sync = writing,
                .redaction = false,
                .store_id = self.binding.scope.store_id,
                .max_blob_bytes = self.max_object_bytes,
            } },
        };
    }
};

const receipt_domain = "rural/peer-seed-install/1\x00";
const receipt_len = receipt_domain.len + 48 + 33 + 33 + 16 + 8 + 32 + 8 + 4 + 32 + 33 +
    8 + 32 + 4 * 8 + 4 + 1 + 42 + 34;

const Walk = struct {
    store: *const Store,
    anchor: codec.Position,
    source: ?Source = null,
    dest: ?*arena.Arena = null,
    scratch: []u8 = &.{},
    objects_left: u32 = 0,
    bytes_left: u64 = 0,
    seen: std.AutoHashMapUnmanaged(Hash, void) = .empty,
    failure: ?anyerror = null,

    fn want(self: *const Walk, hash: Hash) Want {
        return .{ .binding = self.store.binding, .target = self.store.target, .object = hash };
    }

    fn permit(self: *const Walk, hash: Hash) !void {
        const policy = self.store.objects;
        if (!try policy.allow(policy.context, self.want(hash))) return error.ErasedOrRevokedObject;
    }

    fn authorize(context: *anyopaque, hash: Hash) !void {
        const self: *Walk = @ptrCast(@alignCast(context));
        self.permit(hash) catch |err| {
            self.failure = err;
            return err;
        };
    }

    fn fetch(context: *anyopaque, hash: Hash, _: u64) !void {
        const self: *Walk = @ptrCast(@alignCast(context));
        self.pull(hash) catch |err| {
            self.failure = err;
            return err;
        };
    }

    fn pull(self: *Walk, hash: Hash) !void {
        if (self.objects_left == 0 or self.bytes_left == 0) return error.OverBudget;
        self.objects_left -= 1;
        const source = self.source.?;
        self.anchor = try self.store.requireCurrent(self.anchor);
        const buf = self.scratch[0..@intCast(@min(self.scratch.len, self.bytes_left))];
        const n = try source.receive(source.context, self.want(hash), buf);
        if (n > buf.len) return error.OverBudget;
        self.bytes_left -= n;
        const bytes = buf[0..n];
        if (!std.meta.eql(arena.blake3Multihash(bytes), hash)) return error.AddressMismatch;
        self.anchor = try self.store.requireCurrent(self.anchor);
        try self.permit(hash);
        const dest = self.dest.?;
        if (!std.meta.eql(try loose.put(dest, bytes), hash)) return error.AddressMismatch;
        const file = try loose.open(dest.io, dest.dir, hash, bytes.len, .{});
        defer file.close(dest.io);
        try slots.barrier(dest.io, file);
        const name = arena.hexName(hash);
        const shard = try dest.dir.openDir(dest.io, name[4..6], .{ .follow_symlinks = false });
        defer shard.close(dest.io);
        try syncDir(dest.io, shard);
    }

    fn observe(context: *anyopaque, hash: Hash, _: u64) !void {
        const self: *Walk = @ptrCast(@alignCast(context));
        if (self.seen.contains(hash)) return;
        if (self.seen.count() == self.store.max_objects) {
            self.failure = error.OverBudget;
            return error.OverBudget;
        }
        try self.seen.put(self.store.allocator, hash, {});
    }

    fn replay(self: *Walk, directory: *dirs.Directory) !void {
        var meter: loose.Meter = .{
            .visits = self.store.max_replay_visits,
            .bytes = self.store.max_replay_bytes,
            .observe = .{ .context = self, .visit = observe },
        };
        directory.data.options.transaction = .{
            .meter = &meter,
            .authorize = .{ .context = self, .fetch = authorize },
            .pull = if (self.source != null) .{ .context = self, .fetch = fetch } else null,
        };
        defer directory.data.options.transaction = .{};
        const image = self.store.image;
        const result = recovery.recover(self.store.allocator, directory, .{
            .scope = image.slot.scope,
            .epoch = image.slot.epoch,
            .authority = image.authority,
            .max_replies = image.max_replies,
            .import_history = self.store.import_history,
        }) catch |err| {
            if (self.failure) |failure| return failure;
            if (meter.exhausted) return error.OverBudget;
            return err;
        };
        self.store.allocator.free(result.rows);
    }

    fn recheck(self: *Walk) !void {
        self.anchor = try self.store.requireCurrent(self.anchor);
        var it = self.seen.keyIterator();
        while (it.next()) |hash| try self.permit(hash.*);
        self.anchor = try self.store.requireCurrent(self.anchor);
    }
};

fn mark(hook: ?Hook, step: Step) !void {
    if (hook) |h| try h.visit(h.context, step);
}

fn syncDir(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true, .follow_symlinks = false });
    defer file.close(io);
    try slots.barrier(io, file);
}

fn scopeBytes(scope: t.Scope) [48]u8 {
    return scope.store_id ++ scope.tenant_id ++ scope.domain_id;
}

fn le(comptime T: type, n: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, n, .little);
    return bytes;
}
