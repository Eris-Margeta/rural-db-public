//! Build a closed transaction archive by pulling just the addresses required
//! by verification-only replay. No FORMAT, writer slot, token or executable
//! state is installed. A closed history is never a second active home.
const std = @import("std");
const Io = std.Io;
const A = std.mem.Allocator;
const arena = @import("arena.zig");
const dirs = @import("transaction_directory.zig");
const loose = @import("transaction_loose.zig");
const recovery = @import("transaction_recovery.zig");
const slots = @import("transaction_slots.zig");
const objects = @import("restore_object.zig");
const receipts = @import("custody_receipts.zig");
const placement = @import("custody_placement.zig");
pub const authority = @import("restore_authority.zig");
const publication = @import("publish_directory.zig");
const staging = ".rural-restore-";
const record = "CLOSURE";
const record_size = authority.message_len + 64;

pub const Authorization = struct {
    statement: authority.Statement,
    proof: authority.Proof,
    /// Mandatory local decision under the same policy guard as proof.
    /// No historical replay, even from a healthy backup, bypasses erasure.
    objects: struct {
        context: *anyopaque,
        allow: *const fn (*anyopaque, arena.Hash) bool,
    },
    import_history: ?@import("replica_evidence.zig").History = null,

    fn require(self: Authorization, minimum: u64) !void {
        if (self.statement.slot.generation < minimum) return error.StaleGeneration;
        try self.proof.verify(self.statement);
    }

    fn envelope(self: Authorization) ![record_size]u8 {
        return try self.statement.message() ++ self.proof.signature;
    }
};

pub const Step = enum { copied, replayed, sealed, rename, directory_sync };
pub const Hook = struct { context: *anyopaque, visit: *const fn (*anyopaque, Step) anyerror!void };
pub const Options = struct {
    max_objects: u64 = 1 << 20,
    max_bytes: u64 = 64 << 30,
    max_replay_visits: u64 = 8 << 20,
    max_replay_bytes: u64 = 256 << 30,
    /// Cap the in-memory address set used to check the closed layout.
    max_unique: u32 = 1 << 20,
    minimum_generation: u64 = 0,
    /// If supplied, require the checkpoint and full history to agree.
    checkpoint: ?recovery.Audit = null,
    report: ?*Report = null,
    hook: ?Hook = null,

    fn mark(self: Options, step: Step) !void {
        if (self.hook) |hook| try hook.visit(hook.context, step);
    }
};
pub const Report = struct {
    attempted: u64 = 0,
    copied: u64 = 0,
    rejected_copies: u64 = 0,
    first_rejected: ?struct { source: usize, address: arena.Hash } = null,
    reserved_bytes: u64 = 0,
    replay_visits: u64 = 0,
    replay_bytes: u64 = 0,
    blocked: ?arena.Hash = null,
    checkpoint: recovery.Report = .{},
    published: bool = false,
    complete: bool = false,
};
pub const Result = struct {
    slot: slots.Slot,
    live_replies: u64,
    finish_debt: u64,
    intent_debt: u64,
    closure: arena.Hash,
    length: u64 = 0,
};

const Measure = struct {
    a: A,
    seen: std.AutoHashMapUnmanaged(arena.Hash, void) = .empty,
    max: u32,
    length: u64 = record_size,
    exceeded: bool = false,

    fn observe(context: *anyopaque, address: arena.Hash, size: u64) !void {
        const self: *Measure = @ptrCast(@alignCast(context));
        if (self.seen.contains(address)) return;
        if (self.seen.count() >= self.max or size > std.math.maxInt(u64) - self.length) {
            self.exceeded = true;
            return error.OverBudget;
        }
        try self.seen.put(self.a, address, {});
        self.length += size;
    }

    fn approve(self: *const Measure, walk: *Walk, minimum: u64) !void {
        var iter = self.seen.keyIterator();
        while (iter.next()) |hash| try Walk.check(walk, hash.*);
        try walk.auth.require(minimum);
    }
};

fn validLeaf(name: []const u8) !void {
    // Archive callers use one refusal for all invalid names.
    publication.validateDestination(name, staging) catch return error.InvalidPath;
}
fn sync(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true, .follow_symlinks = false });
    defer file.close(io);
    try slots.barrier(io, file);
}

const Walk = struct {
    io: Io,
    donors: []const Io.Dir,
    dest: Io.Dir,
    auth: *const Authorization,
    report: *Report,
    budget: objects.Budget,
    meter: loose.Meter,
    failure: ?anyerror = null,

    fn check(context: *anyopaque, hash: arena.Hash) !void {
        const self: *Walk = @ptrCast(@alignCast(context));
        const permit = self.auth.objects;
        if (!permit.allow(permit.context, hash)) {
            self.report.blocked = hash;
            self.failure = error.AccessDenied;
            return error.AccessDenied;
        }
    }

    fn fetch(context: *anyopaque, hash: arena.Hash, _: u64) !void {
        const self: *Walk = @ptrCast(@alignCast(context));
        self.pull(hash) catch |err| {
            self.failure = err;
            self.report.blocked = hash;
            return err;
        };
    }

    fn pull(self: *Walk, hash: arena.Hash) !void {
        var rejected = false;
        for (self.donors, 0..) |source, i| {
            objects.copyFromDonor(self.io, source, self.dest, hash, &self.budget) catch |err| switch (err) {
                error.NotFound => continue,
                error.UnverifiedDonor => {
                    if (self.report.first_rejected == null) self.report.first_rejected = .{ .source = i, .address = hash };
                    self.report.rejected_copies += 1;
                    rejected = true;
                    continue;
                },
                else => return err,
            };
            self.report.copied += 1;
            return;
        }
        // This is a hole in the supplied set, not proof of global loss.
        return if (rejected) error.UnverifiedDonor else error.MissingDependency;
    }

    fn finish(self: *Walk, options: Options) void {
        self.report.attempted = options.max_objects - self.budget.objects;
        self.report.reserved_bytes = options.max_bytes - self.budget.bytes;
        self.report.replay_visits = options.max_replay_visits - self.meter.visits;
        self.report.replay_bytes = options.max_replay_bytes - self.meter.bytes;
    }

    fn replay(self: *Walk, a: A, dir: *dirs.Directory, copying: bool, checkpoint: ?recovery.Audit) !Result {
        dir.data.options.transaction = .{ .meter = &self.meter, .authorize = .{ .context = self, .fetch = check }, .pull = if (copying) .{ .context = self, .fetch = fetch } else null };
        defer dir.data.options.transaction = .{};
        const statement = self.auth.statement;
        const config: dirs.Config = .{ .scope = statement.slot.scope, .epoch = statement.slot.epoch, .authority = statement.authority, .max_replies = statement.max_replies, .import_history = self.auth.import_history };
        const cut = (if (checkpoint) |audit|
            recovery.compare(a, dir, config, audit, &self.report.checkpoint)
        else
            recovery.recover(a, dir, config)) catch |err| {
            if (self.failure) |failure| return failure;
            if (self.meter.exhausted) return error.OverBudget;
            return err;
        };
        defer a.free(cut.rows);
        if (checkpoint != null and self.report.checkpoint.verdict != .matched) return error.CheckpointMismatch;
        return .{ .slot = dir.slot, .live_replies = cut.head.live_replies, .finish_debt = cut.finish_debt, .intent_debt = cut.intent_debt, .closure = arena.blake3Multihash(&try self.auth.envelope()) };
    }
};

fn readClosure(io: Io, dir: Io.Dir, auth: Authorization) !Io.File {
    const st = try dir.statFile(io, record, .{ .follow_symlinks = false });
    if (st.kind != .file or st.nlink != 1 or st.size != record_size) return error.Corrupt;
    const file = try dir.openFile(io, record, .{ .allow_directory = false, .follow_symlinks = false, .lock = .shared, .lock_nonblocking = true });
    errdefer file.close(io);
    const opened = try file.stat(io);
    if (opened.kind != .file or opened.nlink != 1 or opened.size != record_size or opened.inode != st.inode) return error.Corrupt;
    var bytes: [record_size + 1]u8 = undefined;
    if (try file.readPositionalAll(io, &bytes, 0) != record_size or !std.mem.eql(u8, bytes[0..record_size], &try auth.envelope()))
        return error.WrongClosure;
    return file;
}

/// Only the host chooses donor arena handles. A failed transfer does not
/// imply irreversible loss. Inspect report.blocked, retain the incident and
/// obtain a better surviving copy. No destination is replaced or merged.
pub fn build(a: A, io: Io, parent: Io.Dir, leaf: []const u8, donors: []const Io.Dir, auth: Authorization, options: Options) !Result {
    return run(a, io, parent, leaf, donors, auth, options);
}

/// Fresh verification after interruption or before a custody assessment.
/// No donor lookup or repair is performed, even for one missing byte.
pub fn verify(a: A, io: Io, parent: Io.Dir, leaf: []const u8, auth: Authorization, options: Options) !Result {
    return run(a, io, parent, leaf, null, auth, options);
}

fn run(a: A, io: Io, parent: Io.Dir, leaf: []const u8, sources: ?[]const Io.Dir, auth: Authorization, options: Options) !Result {
    var local: Report = .{};
    const report = options.report orelse &local;
    report.* = .{};
    try validLeaf(leaf);
    try auth.require(options.minimum_generation);
    if (options.checkpoint) |audit| {
        if (!std.meta.eql(audit.policy, auth.statement.policy)) return error.CheckpointMismatch;
    }
    const creating = sources != null;
    var random: [16]u8 = undefined;
    if (sources) |donors| {
        if (donors.len == 0 or donors.len > 128) return error.InvalidDonors;
        if (parent.statFile(io, leaf, .{ .follow_symlinks = false })) |_| {
            return error.PathAlreadyExists;
        } else |err| if (err != error.FileNotFound) return err;
        try io.randomSecure(&random);
    } else random = @splat(0);
    const temp = staging.* ++ std.fmt.bytesToHex(random, .lower);
    if (creating) try parent.createDir(io, &temp, .fromMode(0o700));
    var installed = false;
    errdefer if (creating and !installed) {
        const prev = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(prev);
        parent.deleteTree(io, &temp) catch {};
    };
    const dir = try parent.openDir(io, if (creating) &temp else leaf, .{ .follow_symlinks = false });
    defer dir.close(io);
    if (!creating) try publication.checkOpenedDestination(io, dir, leaf, staging);
    const lock = if (creating) try dir.createFile(io, record, .{ .exclusive = true, .read = true, .permissions = .fromMode(0o600), .lock = .exclusive, .lock_nonblocking = true }) else try readClosure(io, dir, auth);
    defer lock.close(io);
    if (creating) try dir.createDir(io, "arena", .fromMode(0o700));
    const data = try dir.openDir(io, "arena", .{ .follow_symlinks = false });
    defer data.close(io);
    const statement = auth.statement;
    var domain: dirs.Directory = .{ .dir = dir, .lock = lock, .genesis = statement.genesis, .slot = statement.slot, .data = .{ .allocator = a, .io = io, .dir = data, .options = .{ .transaction = .{}, .sync = false, .store_id = statement.slot.scope.store_id, .redaction = false } } };
    var walk: Walk = .{ .io = io, .donors = sources orelse &.{}, .dest = data, .auth = &auth, .report = report, .budget = .{ .objects = options.max_objects, .bytes = options.max_bytes }, .meter = .{ .visits = options.max_replay_visits, .bytes = options.max_replay_bytes } };
    defer walk.finish(options);
    if (creating) {
        _ = try walk.replay(a, &domain, true, null);
        try options.mark(.copied);
    }
    var measure: Measure = .{ .a = a, .max = @min(options.max_unique, 1 << 22) };
    defer measure.seen.deinit(a);
    walk.meter.observe = .{ .context = &measure, .visit = Measure.observe };
    var result = walk.replay(a, &domain, false, options.checkpoint) catch |err| {
        if (measure.exceeded) return error.OverBudget;
        return err;
    };
    result.length = measure.length;
    try options.mark(.replayed);
    if (creating) {
        const envelope = try auth.envelope();
        try lock.writePositionalAll(io, &envelope, 0);
        try slots.barrier(io, lock);
        var check: [record_size + 1]u8 = undefined;
        if (try lock.readPositionalAll(io, &check, 0) != record_size or !std.mem.eql(u8, &envelope, check[0..record_size]))
            return error.Corrupt;
        try sync(io, data);
        try sync(io, dir);
        try options.mark(.sealed);
        try @import("restore_layout.zig").verify(io, dir, &measure.seen);
        try measure.approve(&walk, options.minimum_generation);
        try publication.install(io, parent, &temp, parent, leaf);
        installed = true;
        report.published = true;
        options.mark(.rename) catch return error.OutcomeUnknown;
    }
    sync(io, parent) catch |err| {
        if (installed) return error.OutcomeUnknown;
        return err;
    };
    if (creating) options.mark(.directory_sync) catch return error.OutcomeUnknown;
    if (!creating) try @import("restore_layout.zig").verify(io, dir, &measure.seen);
    measure.approve(&walk, options.minimum_generation) catch |err| {
        if (installed) return error.PublishedUnverified;
        return err;
    };
    report.complete = true;
    return result;
}

test "custody replacement reports publication uncertainty and refuses revoked closure at the last barrier" {
    const e = std.testing;
    const a = e.allocator;
    const io = e.io;
    const config: dirs.Config = .{ .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) }, .authority = @splat(5), .max_replies = 16, .epoch = 7 };
    const Test = struct {
        target: Step,
        fixture: *authority.TestFixture,
        revoke: bool = false,

        fn observe(ctx: *anyopaque, step: Step) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.target != step) return;
            if (self.revoke) {
                self.fixture.allowed = false;
                return;
            }
            return error.Interrupted;
        }
        fn allow(_: *anyopaque, _: arena.Hash) bool {
            return true;
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try dirs.create(a, io, tmp.dir, "keeper", config, &.{});
    var source = try dirs.open(a, io, tmp.dir, "keeper", config);
    defer source.close(io);
    var fixture = try authority.TestFixture.init(source.slot, source.genesis, config.max_replies, config.authority);
    const auth: Authorization = .{ .statement = fixture.statement, .proof = try fixture.proof(), .objects = .{ .context = &fixture, .allow = Test.allow } };
    var attempt: Test = .{ .target = .sealed, .fixture = &fixture, .revoke = true };
    var report: Report = .{};
    const options: Options = .{ .report = &report, .hook = .{ .context = &attempt, .visit = Test.observe } };
    const donors = &[_]Io.Dir{source.data.dir};
    try e.expectError(error.UnconfirmedCut, build(a, io, tmp.dir, "revoked", donors, auth, options));
    try e.expectError(error.FileNotFound, tmp.dir.statFile(io, "revoked", .{}));
    fixture.allowed = true;
    attempt.revoke = false;
    for (std.enums.values(Step)) |step| {
        const name = @tagName(step);
        attempt.target = step;
        const published = step == .rename or step == .directory_sync;
        try e.expectError(if (published) error.OutcomeUnknown else error.Interrupted, build(a, io, tmp.dir, name, donors, auth, options));
        try e.expectEqual(published, report.published);
        try e.expect(!report.complete);
        if (published) {
            const result = try verify(a, io, tmp.dir, name, auth, .{ .report = &report });
            try e.expectEqual(source.slot, result.slot);
            try e.expect(report.complete and report.copied == 0);
            try e.expectError(error.PathAlreadyExists, build(a, io, tmp.dir, name, donors, auth, .{}));
        } else try e.expectError(error.FileNotFound, tmp.dir.statFile(io, name, .{}));
    }
}

/// A local public archival receipt is a separate observation after install.
/// The embedding supplies the independently selected device and current
/// inventory/plan, authenticates the physical location and protects it from
/// mutation until assessment. Never turn a public receipt into key credit.
pub const LocalCopy = struct {
    allocator: A,
    io: Io,
    parent: Io.Dir,
    leaf: []const u8,
    auth: Authorization,
    selected: receipts.Device,
    /// Host must certify this exact cut for public plaintext custody on
    /// this enrolled device at the observation time under its policy guard.
    public_at: u64,
    permit: *const fn (*anyopaque, authority.Statement, receipts.Device, u64) bool,
    options: Options = .{},

    pub fn reference(self: *const LocalCopy) !placement.Ref {
        if (!self.permit(self.auth.objects.context, self.auth.statement, self.selected, self.public_at))
            return error.AccessDenied;
        const claim = self.auth.proof.trust.replacement;
        if (!self.selected.node.eql(claim.node) or !std.meta.eql(self.selected.key, claim.key) or
            !std.meta.eql(self.selected.machine, claim.machine)) return error.WrongReplacement;
        const result = try verify(self.allocator, self.io, self.parent, self.leaf, self.auth, self.options);
        if (result.slot.generation == 0) return error.EmptyArchive;
        return .{ .scope = result.slot.scope, .root = result.closure, .generation = result.slot.generation, .length = result.length, .class = .public, .encoding = .plain };
    }

    pub fn evidence(self: *LocalCopy) receipts.Evidence {
        return .{ .context = self, .confirm = confirm };
    }

    fn confirm(ctx: *anyopaque, statement: receipts.Statement) !receipts.Confirmation {
        const self: *LocalCopy = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(statement.device, self.selected) or !std.meta.eql(statement.table, self.auth.statement.current) or
            statement.claim != .full_copy or statement.observed_at != self.public_at) return .unavailable;
        const actual = try self.reference();
        if (!std.meta.eql(actual, statement.reference) or statement.claim.full_copy != actual.length) return .unavailable;
        return .{ .full_copy = .{ .bytes = actual.length, .closure_verified = true, .durable = true } };
    }
};
