//! Serialized owner-local ephemeral session over the existing state engine.
//! Move-only. The borrowed backing allocator must outlive this session AND all
//! retained snapshots. Closing releases engine references, never the allocator.
const std = @import("std");
const state = @import("engine/state.zig");
const documents = @import("commands/documents.zig");
const document = @import("model/document.zig");
const query_engine = @import("query/execute.zig");
const plan = @import("query/plan.zig");
const image = @import("engine/checkpoint_image.zig");

pub const Storage = enum { ephemeral };
pub const Result = struct { receipt: state.Receipt, replayed: bool, storage: Storage = .ephemeral };
pub const Options = struct {
    state_limits: state.Limits = .{},
    query_limits: query_engine.Limits = .{},
    max_image_bytes: usize = image.default_max_bytes,
};
pub const BatchOptions = struct { receipt_epoch: u64, logical_request_hash: ?state.Hash = null, index_generation: ?u64 = null };

pub const Session = struct {
    allocator: std.mem.Allocator,
    options: Options,
    engine: state.Engine,
    closed: bool = false,

    pub fn init(allocator: std.mem.Allocator, options: Options) !Session {
        try validateOptions(options);
        return .{ .allocator = allocator, .options = options, .engine = try state.Engine.init(allocator, options.state_limits) };
    }
    pub fn importImage(allocator: std.mem.Allocator, options: Options, value: *const image.Image) !Session {
        try validateOptions(options);
        return .{ .allocator = allocator, .options = options, .engine = try state.Engine.importCheckpoint(allocator, options.state_limits, value, options.max_image_bytes) };
    }
    /// Idempotent close; all calls except close/deinit subsequently refuse.
    /// Retained snapshots remain readable until their own deinit.
    pub fn close(self: *Session) void {
        if (!self.closed) self.engine.deinit();
        self.closed = true;
    }
    pub fn deinit(self: *Session) void {
        self.close();
    }
    fn open(self: *const Session) !void {
        if (self.closed) return error.SessionClosed;
    }
    pub fn head(self: *const Session, branch_id: u64) !u64 {
        try self.open();
        return self.engine.branchHead(branch_id);
    }
    /// Caller owns returned retained root; borrowed bytes end at root.deinit.
    pub fn snapshot(self: *const Session, branch_id: u64) !state.Snapshot {
        try self.open();
        return self.engine.snapshot(branch_id);
    }
    /// Owned encoded document; caller frees with output_allocator. Tombstones
    /// return null. Ordinary document branches exclude protected branch 2.
    pub fn get(self: *const Session, output_allocator: std.mem.Allocator, branch_id: u64, collection: []const u8, id: []const u8) !?[]u8 {
        try self.open();
        if (branch_id == 0 or branch_id == 2) return error.ForbiddenBranch;
        const key = try document.key(output_allocator, collection, id);
        defer output_allocator.free(key);
        var root = try self.snapshot(branch_id);
        defer root.deinit();
        const bytes = root.get(key) orelse return null;
        var arena = std.heap.ArenaAllocator.init(output_allocator);
        defer arena.deinit();
        const decoded = try document.decode(arena.allocator(), bytes);
        if (!document.matchesAddress(decoded.header, collection, id)) return error.DocumentIdentityMismatch;
        if (decoded.header.deleted) return null;
        return try output_allocator.dupe(u8, bytes);
    }
    /// Existing query semantics: field strings are literal top-level body keys.
    /// Results own allocations independently of session; deinitResults frees them.
    pub fn query(self: *const Session, output_allocator: std.mem.Allocator, value: plan.Plan) !std.array_list.Managed(query_engine.Result) {
        try self.open();
        try plan.validate(value, .{ .max_limit = self.options.query_limits.max_rows });
        var root = try self.snapshot(value.branch_id);
        defer root.deinit();
        return query_engine.run(output_allocator, &root, value, self.options.query_limits);
    }
    /// Low-level owner-local commands share the Engine receipt namespace. This
    /// API conveys no authentication, durability, journal or network authority.
    pub fn transact(self: *Session, receipt_epoch: u64, request_id: state.RequestId, command: state.Command, logical_hash: ?state.Hash) !Result {
        try self.open();
        var prepared = try self.engine.prepare(.{ .receipt_epoch = receipt_epoch, .context = self.engine.currentContext(), .request_id = request_id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical_hash, .command = command });
        defer prepared.deinit();
        const replayed = prepared.isReplay();
        return .{ .receipt = try self.engine.commit(&prepared), .replayed = replayed };
    }
    /// Typed create/replace/upsert/delete/patch, ordered atomically at one root.
    /// Caller serializes all Session access, including lowering and publication.
    /// Logical identity has the exact documents.batchWithOptions retry semantics.
    pub fn batch(self: *Session, request_id: state.RequestId, items: []const documents.BatchItem, options: BatchOptions) !Result {
        try self.open();
        if (items.len == 0) return error.NotFound;
        const branch_id = items[0].write.branch_id;
        if (branch_id == 0 or branch_id == 2) return error.ForbiddenBranch;
        if (options.logical_request_hash) |hash| {
            if (try self.engine.receipt(options.receipt_epoch, request_id)) |prior| {
                const original = prior.logical_request_hash orelse return error.IdempotencyConflict;
                if (!std.mem.eql(u8, &original, &hash)) return error.IdempotencyConflict;
                return .{ .receipt = prior, .replayed = true };
            }
        }
        if (items.len > self.options.state_limits.max_mutations) return error.MutationLimit;
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        var root = try self.snapshot(branch_id);
        defer root.deinit();
        const command = try documents.lowerBatch(arena.allocator(), &root, self.options.state_limits, items, options.index_generation);
        return self.transact(options.receipt_epoch, request_id, command, options.logical_request_hash);
    }
    pub fn fork(self: *Session, receipt_epoch: u64, request_id: state.RequestId, value: state.Fork) !Result {
        return self.transact(receipt_epoch, request_id, .{ .fork = value }, null);
    }
    pub fn drop(self: *Session, receipt_epoch: u64, request_id: state.RequestId, value: state.Drop) !Result {
        return self.transact(receipt_epoch, request_id, .{ .drop = value }, null);
    }
    /// Caller owns logical image (image.deinit). Export/import is an in-memory
    /// transfer only; it is not a serialized format or a restart guarantee.
    pub fn exportImage(self: *Session, output_allocator: std.mem.Allocator) !image.Owned {
        try self.open();
        return self.engine.exportCheckpoint(output_allocator, self.options.max_image_bytes);
    }
};

pub const deinitResults = query_engine.deinitResults;

fn validateOptions(options: Options) !void {
    const state_defaults: state.Limits = .{};
    inline for (std.meta.fields(state.Limits)) |field| {
        const value = @field(options.state_limits, field.name);
        const ceiling = if (comptime std.mem.eql(u8, field.name, "max_records_per_branch"))
            state.max_records_per_branch_ceiling
        else
            @field(state_defaults, field.name);
        if (value == 0 or value > ceiling) return error.InvalidLimits;
    }
    const query_defaults: query_engine.Limits = .{};
    inline for (.{ "max_visited", "max_rows", "max_bytes", "max_candidates", "max_candidate_bytes" }) |name| {
        const value = @field(options.query_limits, name);
        if (value == 0 or value > @field(query_defaults, name)) return error.InvalidLimits;
    }
    if (options.max_image_bytes == 0 or options.max_image_bytes > image.default_max_bytes) return error.InvalidLimits;
}

test "RAM record limits admit explicit server budget and restore its image" {
    const options: Options = .{ .state_limits = .{ .max_records_per_branch = 192_000, .max_receipts = 8 } };
    var session = try Session.init(std.testing.allocator, options);
    defer session.deinit();
    try std.testing.expectEqual(@as(usize, 192_000), session.engine.limits.max_records_per_branch);
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "record", .value = "value" } }} } };
    _ = try session.transact(1, .{1} ** 16, command, null);
    var exported = try session.exportImage(std.testing.allocator);
    defer exported.deinit();
    var restored = try Session.importImage(std.testing.allocator, options, &exported.image);
    defer restored.deinit();
    try std.testing.expectEqual(@as(usize, 192_000), restored.engine.limits.max_records_per_branch);
    var root = try restored.snapshot(1);
    defer root.deinit();
    try std.testing.expectEqualStrings("value", root.get("record").?);
    try std.testing.expectEqual(try session.head(1), try restored.head(1));
    for ([_]usize{ 0, state.max_records_per_branch_ceiling + 1, std.math.maxInt(usize) }) |invalid| {
        const rejected: Options = .{ .state_limits = .{ .max_records_per_branch = invalid, .max_receipts = 8 } };
        try std.testing.expectError(error.InvalidLimits, Session.init(std.testing.allocator, rejected));
        try std.testing.expectError(error.InvalidLimits, Session.importImage(std.testing.allocator, rejected, &exported.image));
    }
}

test "RAM record ceiling preserves default lower profiles and other limits" {
    try std.testing.expectEqual(@as(usize, 100_000), (Options{}).state_limits.max_records_per_branch);
    for ([_]usize{ 12_000, 48_000, 100_000, 100_001, state.max_records_per_branch_ceiling }) |limit| {
        var session = try Session.init(std.testing.allocator, .{ .state_limits = .{ .max_records_per_branch = limit, .max_receipts = 8 } });
        defer session.deinit();
        try std.testing.expectEqual(limit, session.engine.limits.max_records_per_branch);
    }
    const defaults: state.Limits = .{};
    inline for (std.meta.fields(state.Limits)) |field| {
        var options: Options = .{};
        @field(options.state_limits, field.name) = 0;
        try std.testing.expectError(error.InvalidLimits, validateOptions(options));
        if (comptime !std.mem.eql(u8, field.name, "max_records_per_branch")) {
            @field(options.state_limits, field.name) = @field(defaults, field.name) + 1;
            try std.testing.expectError(error.InvalidLimits, validateOptions(options));
        }
    }
}

test "RAM lower record limit remains enforced on writes and image restore" {
    var session = try Session.init(std.testing.allocator, .{ .state_limits = .{ .max_records_per_branch = 1, .max_receipts = 8 } });
    defer session.deinit();
    const first: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "one", .value = "value" } }} } };
    _ = try session.transact(1, .{1} ** 16, first, null);
    const second: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .put = .{ .key = "two", .value = "value" } }} } };
    try std.testing.expectError(error.RecordLimit, session.transact(1, .{2} ** 16, second, null));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
    var larger = try Session.init(std.testing.allocator, .{ .state_limits = .{ .max_records_per_branch = 2, .max_receipts = 8 } });
    defer larger.deinit();
    _ = try larger.transact(1, .{1} ** 16, first, null);
    _ = try larger.transact(1, .{2} ** 16, second, null);
    var exported = try larger.exportImage(std.testing.allocator);
    defer exported.deinit();
    try std.testing.expectError(error.RecordLimit, Session.importImage(std.testing.allocator, session.options, &exported.image));
}
