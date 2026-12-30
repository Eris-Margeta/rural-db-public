//! Serve only the replayed dependencies of one protected transaction cut.
//! Hold the directory lock through the last transfer. Never acquire a
//! writer life or infer reachability from the files present on disk.
const std = @import("std");
const Io = std.Io;
const t = @import("transaction_types.zig");
const loose = @import("transaction_loose.zig");
const dirs = @import("transaction_directory.zig");
const slots = @import("transaction_slots.zig");
const fence = @import("writer_fence.zig");
const recovery = @import("transaction_recovery.zig");
const source = @import("writer_recovery.zig");
const copies = @import("restore_object.zig");
const Index = std.AutoHashMapUnmanaged(t.Hash, u64);

pub const Donor = struct {
    const Self = @This();
    pub const Plan = struct {
        identity: fence.Identity,
        target: slots.Slot,
        context: *anyopaque,
        /// Bind to one authenticated recipient. Hold the source and grants
        /// stable and signal withdrawal here, including between frames.
        /// This check may repeat. Never reenter either store from it.
        allow: *const fn (*anyopaque, fence.Identity, slots.Slot, t.Hash) bool,
        max_objects: u32 = 1 << 20,
        max_replay_visits: u64 = 4 << 20,
        max_replay_bytes: u64 = 64 << 30,
        budget: *copies.Budget,
    };

    const Scan = struct {
        allocator: std.mem.Allocator,
        plan: Plan,
        index: Index = .empty,
        exhausted: bool = false,

        fn observe(context: *anyopaque, hash: t.Hash, size: u64) !void {
            const self: *Scan = @ptrCast(@alignCast(context));
            if (self.index.get(hash)) |seen| {
                if (seen != size) return error.Corrupt;
                return;
            }
            if (self.index.count() >= self.plan.max_objects) {
                self.exhausted = true;
                return error.OverBudget;
            }
            try self.index.put(self.allocator, hash, size);
        }

        fn authorize(context: *anyopaque, hash: t.Hash) !void {
            const self: *Scan = @ptrCast(@alignCast(context));
            const p = self.plan;
            if (!p.allow(p.context, p.identity, p.target, hash)) return error.AccessDenied;
        }
    };
    const Sending = struct {
        address: t.Hash,
        object: loose.Opened,
        offset: u64 = 0,
    };
    allocator: std.mem.Allocator,
    io: Io,
    directory: dirs.Directory,
    authority: ?fence.Authority,
    plan: Plan,
    index: Index,
    active: ?Sending = null,
    failed: bool = false,

    pub fn open(a: std.mem.Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, plan: Plan) !Self {
        if (config.writer == null) return error.WriterRequired;
        return openView(a, io, parent, leaf, config, plan);
    }

    /// Export only verified candidate material from an inactive replica.
    /// No selected slot moves and no current read is implied. The host
    /// must explicitly grant export of this exact proposal in Plan.allow.
    /// Never treat success as proof of election, acceptance or commitment.
    pub fn openStaged(a: std.mem.Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, plan: Plan) !Self {
        if (config.writer != null) return error.ConfigurationMismatch;
        return openView(a, io, parent, leaf, config, plan);
    }

    fn openView(a: std.mem.Allocator, io: Io, parent: Io.Dir, leaf: []const u8, config: dirs.Config, plan: Plan) !Self {
        var before = config;
        before.minimum_generation = 0;
        var directory = if (config.writer != null)
            try dirs.open(a, io, parent, leaf, config)
        else
            try dirs.forPreparation(a, io, parent, leaf, before);
        errdefer directory.close(io);
        if (!std.meta.eql(source.identity(&directory, config), plan.identity) or
            !plan.target.scope.eql(plan.identity.scope) or plan.target.epoch != plan.identity.epoch) return error.WrongAuthority;
        if (config.writer) |authority| {
            if (!std.meta.eql(directory.slot, plan.target) or
                !std.meta.eql(try authority.current(authority.context, plan.identity), plan.target)) return error.WrongAuthority;
        } else if (plan.target.generation <= directory.slot.generation or plan.target.generation < config.minimum_generation) return error.StaleGeneration;
        var scan = Scan{ .allocator = a, .plan = plan };
        errdefer scan.index.deinit(a);
        var meter = loose.Meter{
            .visits = plan.max_replay_visits,
            .bytes = plan.max_replay_bytes,
            .observe = .{ .context = &scan, .visit = Scan.observe },
        };
        // Apply the profile to a temporary replay view only. Nothing that
        // outlives this call holds a pointer into this stack frame.
        var view = directory;
        view.slot = plan.target;
        view.data.options.transaction = .{ .meter = &meter, .authorize = .{ .context = &scan, .fetch = Scan.authorize } };
        const cut = recovery.recover(a, &view, config) catch |err| {
            if (meter.exhausted or scan.exhausted) return error.OverBudget;
            return err;
        };
        defer a.free(cut.rows);
        if (config.writer) |authority| {
            if (!std.meta.eql(try authority.current(authority.context, plan.identity), plan.target)) return error.AuthorityChanged;
        } else {
            try source.confirmBase(.{
                .a = a,
                .data = &view.data,
                .head = cut.head,
                .hash = plan.target.descriptor,
                .rows = cut.rows,
                .max_replies = config.max_replies,
                .verify_only = true,
                .import_history = config.import_history,
                .intent_debt = cut.intent_debt,
                .finish_debt = cut.finish_debt,
            }, directory.slot);
        }
        try slots.confirm(io, directory.dir, directory.slot);
        return .{ .allocator = a, .io = io, .directory = directory, .plan = plan, .authority = config.writer, .index = scan.index };
    }

    pub fn close(self: *Self) void {
        if (self.active) |sending| sending.object.file.close(self.io);
        self.index.deinit(self.allocator);
        self.directory.close(self.io);
        self.* = undefined;
    }

    /// Keep this value at a stable address. Serialize calls. Only one
    /// sequential object may be outstanding. Any failure ends the stream.
    pub fn stream(self: *Self) copies.Stream {
        return .{ .context = self, .size = begin, .read = read };
    }

    fn require(self: *Self, hash: t.Hash) !void {
        const p = self.plan;
        if (!self.index.contains(hash) or !p.allow(p.context, p.identity, p.target, hash)) return error.AccessDenied;
        if (self.authority) |authority| {
            if (!std.meta.eql(try authority.current(authority.context, p.identity), p.target)) return error.AuthorityChanged;
        }
    }

    fn begin(ctx: *anyopaque, hash: t.Hash) !u64 {
        const self: *Self = @ptrCast(@alignCast(ctx));
        if (self.failed) return error.DonorClosed;
        errdefer self.failed = true;
        if (self.active != null) return error.InvalidRange;
        const budget = self.plan.budget;
        if (budget.objects == 0) return error.OverBudget;
        budget.objects -= 1;
        try self.require(hash);
        const size = self.index.get(hash).?;
        if (size > budget.bytes) return error.OverBudget;
        budget.bytes -= size;
        const object = try loose.openObserved(self.io, self.directory.data.dir, hash, size, .{});
        errdefer object.file.close(self.io);
        if (object.stat.size != size) return error.Corrupt;
        // Verify this exact inode before disclosing its first byte, even
        // when an external fault replaced the name since the replay.
        try copies.verifySource(self.io, object, hash);
        try self.require(hash);
        if (size == 0) object.file.close(self.io) else self.active = .{ .address = hash, .object = object };
        return size;
    }

    fn read(ctx: *anyopaque, hash: t.Hash, total: u64, offset: u64, out: []u8) !usize {
        const self: *Self = @ptrCast(@alignCast(ctx));
        if (self.failed) return error.DonorClosed;
        errdefer self.failed = true;
        const cursor = if (self.active) |*value| value else return error.InvalidRange;
        if (!std.meta.eql(cursor.address, hash) or cursor.object.stat.size != total or cursor.offset != offset or
            out.len == 0 or out.len > 64 * 1024 or offset >= total or out.len > total - offset) return error.InvalidRange;
        try self.require(hash);
        try cursor.object.confirm(self.io);
        errdefer @memset(out, 0);
        if (try cursor.object.file.readPositionalAll(self.io, out, offset) != out.len) return error.Corrupt;
        try cursor.object.confirm(self.io);
        try self.require(hash);
        cursor.offset += out.len;
        if (cursor.offset == total) {
            cursor.object.file.close(self.io);
            self.active = null;
        }
        return out.len;
    }
};
