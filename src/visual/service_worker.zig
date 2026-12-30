//! One in-flight read and one owned result. The owner must remain at a stable
//! address after start; only its render thread calls start/poll/deinit. Allocator
//! and Io must support concurrent use and outlive the worker and transferred data.
const std = @import("std");
pub const view = @import("../client/view.zig");
pub const relations = @import("../client/relations.zig");
pub const branches = @import("../client/branches.zig");
pub const merge = @import("../client/merge.zig");
pub const sky = @import("../client/sky.zig");
pub const Result = union(enum) {
    branches: branches.Snapshot,
    merge: merge.Snapshot,
    documents: view.Snapshot,
    relations: relations.Snapshot,
    sky_catalog: sky.CatalogSnapshot,
    sky_analytics: sky.Snapshot,
    pub fn deinit(self: *Result, a: std.mem.Allocator) void {
        switch (self.*) {
            .branches => |*value| value.deinit(),
            .merge => |*value| value.deinit(),
            .documents => |*value| value.deinit(a),
            .relations => |*value| value.deinit(),
            .sky_catalog => |*value| value.deinit(),
            .sky_analytics => |*value| value.deinit(),
        }
        self.* = undefined;
    }
};
const Kind = enum { branches, documents, relations, sky_catalog, sky_analytics, merge };

pub const Worker = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    directory: []u8,
    collection: ?[]u8 = null,
    query_arena: ?std.heap.ArenaAllocator = null,
    query: ?sky.Query = null,
    merge_query: ?merge.Query = null,
    future: ?std.Io.Future(void) = null,
    done: std.atomic.Value(bool) = .init(false),
    result: ?Result = null,
    kind: Kind = .documents,
    failure: ?anyerror = null,
    /// Default loader includes owned schema bytes when available.
    /// Configure only while idle. The loader owns its returned snapshot and must
    /// clean partial allocations on errors, including cancellation.
    load_fn: *const fn (std.mem.Allocator, std.Io, []const u8, ?[16]u8, u64, []const u8) anyerror!view.Snapshot = view.load,

    /// Configure only while idle; returned relation snapshots own their arena.
    relations_load_fn: *const fn (std.mem.Allocator, std.Io, []const u8, ?[16]u8, u64, []const u8) anyerror!relations.Snapshot = relations.load,

    /// Configure only while idle. Callbacks transfer arena-owned results and
    /// release partial results on all errors, including cancellation.
    sky_catalog_load_fn: *const fn (std.mem.Allocator, std.Io, []const u8, ?[16]u8) anyerror!sky.CatalogSnapshot = sky.loadCatalog,
    sky_analytics_load_fn: *const fn (std.mem.Allocator, std.Io, []const u8, [16]u8, sky.Query) anyerror!sky.Snapshot = sky.loadAnalytics,

    branches_load_fn: *const fn (std.mem.Allocator, std.Io, []const u8, ?[16]u8) anyerror!branches.Snapshot = branches.load,

    /// Configure only while idle; callback returns an independent owned snapshot.
    merge_load_fn: *const fn (std.mem.Allocator, std.Io, []const u8, ?[16]u8, merge.Query) anyerror!merge.Snapshot = merge.load,

    pub fn startMerge(self: *Worker, expected_store: ?[16]u8, query: merge.Query) !void {
        if (self.future != null) return error.Busy;
        try merge.validateQuery(query);
        const collection = try self.allocator.dupe(u8, query.collection);
        errdefer self.allocator.free(collection);
        self.collection = collection;
        self.merge_query = query;
        self.merge_query.?.collection = collection;
        errdefer {
            self.collection = null;
            self.merge_query = null;
        }
        self.kind = .merge;
        self.done.store(false, .release);
        self.future = try self.io.concurrent(run, .{ self, expected_store, query.target_branch_id });
    }

    pub fn startBranches(self: *Worker, expected_store: ?[16]u8) !void {
        if (self.future != null) return error.Busy;
        self.kind = .branches;
        self.done.store(false, .release);
        self.future = try self.io.concurrent(run, .{ self, expected_store, @as(u64, 1) });
    }

    pub fn startSkyCatalog(self: *Worker, expected_store: ?[16]u8) !void {
        if (self.future != null) return error.Busy;
        self.kind = .sky_catalog;
        self.done.store(false, .release);
        self.future = try self.io.concurrent(run, .{ self, expected_store, @as(u64, 2) });
    }

    pub fn startSkyAnalytics(self: *Worker, expected_store: [16]u8, query: sky.Query) !void {
        if (self.future != null) return error.Busy;
        try sky.validateQuery(query);
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        errdefer arena.deinit();
        const a = arena.allocator();
        var copied = query;
        copied.metric_id = try a.dupe(u8, query.metric_id);
        copied.island_id = try a.dupe(u8, query.island_id);
        const sources = try a.alloc([]const u8, query.required_sources.len);
        for (query.required_sources, sources) |source, *owned| owned.* = try a.dupe(u8, source);
        copied.required_sources = sources;
        self.query_arena = arena;
        self.query = copied;
        errdefer {
            self.query_arena = null;
            self.query = null;
        }
        self.kind = .sky_analytics;
        self.done.store(false, .release);
        self.future = try self.io.concurrent(run, .{ self, @as(?[16]u8, expected_store), @as(u64, 1) });
    }

    pub fn init(a: std.mem.Allocator, io: std.Io, directory: []const u8) !Worker {
        return .{ .allocator = a, .io = io, .directory = try a.dupe(u8, directory) };
    }

    pub fn start(self: *Worker, expected_store: ?[16]u8, branch: u64, collection: []const u8) !void {
        return self.startRead(.documents, expected_store, branch, collection);
    }

    pub fn startRelations(self: *Worker, expected_store: ?[16]u8, branch: u64, source: []const u8) !void {
        return self.startRead(.relations, expected_store, branch, source);
    }

    fn startRead(self: *Worker, kind: Kind, expected_store: ?[16]u8, branch: u64, collection: []const u8) !void {
        if (self.future != null) return error.Busy;
        const copy = try self.allocator.dupe(u8, collection);
        errdefer self.allocator.free(copy);
        self.collection = copy;
        errdefer self.collection = null;
        self.kind = kind;
        self.done.store(false, .release);
        self.future = try self.io.concurrent(run, .{ self, expected_store, branch });
    }

    fn run(self: *Worker, expected_store: ?[16]u8, branch: u64) void {
        defer self.done.store(true, .release);
        const result = self.loadResult(expected_store, branch) catch |err| {
            self.failure = err;
            return;
        };
        self.result = result;
    }

    fn loadResult(self: *Worker, expected_store: ?[16]u8, branch: u64) !Result {
        return switch (self.kind) {
            .merge => .{ .merge = try self.merge_load_fn(self.allocator, self.io, self.directory, expected_store, self.merge_query.?) },
            .sky_catalog => .{ .sky_catalog = try self.sky_catalog_load_fn(self.allocator, self.io, self.directory, expected_store) },
            .branches => .{ .branches = try self.branches_load_fn(self.allocator, self.io, self.directory, expected_store) },
            .sky_analytics => .{ .sky_analytics = try self.sky_analytics_load_fn(self.allocator, self.io, self.directory, expected_store.?, self.query.?) },
            .documents => .{ .documents = try self.load_fn(self.allocator, self.io, self.directory, expected_store, branch, self.collection.?) },
            .relations => .{ .relations = try self.relations_load_fn(self.allocator, self.io, self.directory, expected_store, branch, self.collection.?) },
        };
    }

    /// Pending work returns immediately; only a completed task is joined. A
    /// successful tagged result transfers to the caller, which must deinit it.
    pub fn poll(self: *Worker) !?Result {
        if (self.future == null or !self.done.load(.acquire)) return null;
        self.future.?.await(self.io);
        self.future = null;
        self.releaseInput();
        if (self.failure) |err| {
            self.failure = null;
            return err;
        }
        const result = self.result;
        self.result = null;
        return result;
    }

    fn releaseInput(self: *Worker) void {
        if (self.collection) |collection| self.allocator.free(collection);
        self.collection = null;
        self.merge_query = null;
        if (self.query_arena) |*arena| arena.deinit();
        self.query_arena = null;
        self.query = null;
    }

    /// Cancellation drains the task before releasing any borrowed input or
    /// unread result. Shutdown may wait; it does not run in frame polling.
    pub fn deinit(self: *Worker) void {
        if (self.future) |*future| future.cancel(self.io);
        if (self.result) |*result| result.deinit(self.allocator);
        self.releaseInput();
        self.allocator.free(self.directory);
        self.* = undefined;
    }
};
