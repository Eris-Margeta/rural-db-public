//! Render-thread panel state and one bounded asynchronous wallet read.
const std = @import("std");
pub const client = @import("../client/wallet.zig");
pub const Principal = @import("../client/session.zig").Principal;
pub const Completion = struct {
    generation: u64,
    snapshot: client.Snapshot,
    pub fn deinit(self: *Completion) void {
        self.snapshot.deinit();
        self.* = undefined;
    }
};
pub const Panel = struct {
    visible: bool = false,
    principal: Principal = .fixture_a,
    snapshot: ?client.Snapshot = null,
    selection: usize = 0,
    generation: u64 = 0,
    pub fn init() Panel {
        return .{};
    }
    pub fn clear(self: *Panel) void {
        if (self.snapshot) |*snapshot| snapshot.deinit();
        self.snapshot = null;
        self.selection = 0;
        self.generation +%= 1;
    }
    pub fn deinit(self: *Panel) void {
        self.clear();
        self.* = undefined;
    }
    pub fn setPrincipal(self: *Panel, principal: Principal, pending: bool) !void {
        if (principal == self.principal) return;
        if (pending) return error.PendingMutation;
        self.clear();
        self.principal = principal;
    }
    pub fn readFailed(self: *Panel) void {
        self.clear();
    }
    /// Always consumes completion, including rejected stale/private results.
    pub fn adopt(self: *Panel, completion: *Completion) bool {
        const snapshot = &completion.snapshot;
        if (completion.generation != self.generation or snapshot.principal != self.principal) {
            completion.deinit();
            return false;
        }
        if (self.snapshot) |*old| old.deinit();
        self.snapshot = completion.snapshot;
        self.selection = 0;
        completion.* = undefined;
        return true;
    }
};
pub const Worker = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    directory: []u8,
    future: ?std.Io.Future(void) = null,
    done: std.atomic.Value(bool) = .init(false),
    result: ?Completion = null,
    failure: ?anyerror = null,
    load_fn: *const fn (std.mem.Allocator, std.Io, []const u8, ?[16]u8, Principal) anyerror!client.Snapshot = client.load,
    pub fn init(a: std.mem.Allocator, io: std.Io, directory: []const u8) !Worker {
        return .{ .allocator = a, .io = io, .directory = try a.dupe(u8, directory) };
    }
    /// Stable address after start; allocator/Io must support concurrency.
    /// Query has only values, so the task owns a complete copy of its input.
    pub fn start(self: *Worker, store: ?[16]u8, principal: Principal, generation: u64) !void {
        if (self.future != null) return error.Busy;
        self.done.store(false, .release);
        self.future = try self.io.concurrent(run, .{ self, store, principal, generation });
    }
    fn run(self: *Worker, store: ?[16]u8, principal: Principal, generation: u64) void {
        defer self.done.store(true, .release);
        const snapshot = self.load_fn(self.allocator, self.io, self.directory, store, principal) catch |err| {
            self.failure = err;
            return;
        };
        self.result = .{ .generation = generation, .snapshot = snapshot };
    }
    pub fn poll(self: *Worker) !?Completion {
        if (self.future == null or !self.done.load(.acquire)) return null;
        self.future.?.await(self.io);
        self.future = null;
        if (self.failure) |err| {
            self.failure = null;
            return err;
        }
        const result = self.result;
        self.result = null;
        return result;
    }
    pub fn deinit(self: *Worker) void {
        if (self.future) |*future| future.cancel(self.io);
        if (self.result) |*result| result.deinit();
        self.allocator.free(self.directory);
        self.* = undefined;
    }
};
/// Presentation guards only; the service independently checks current authority.
pub fn canSpend(row: client.Row) bool {
    return row.status == .pending and !row.quarantined and row.reserved - row.captured - row.released > 0;
}
pub fn canReconcile(row: client.Row) bool {
    return (row.status == .pending or row.status == .unknown) and (row.quarantined or row.status == .unknown) and row.reserved - row.captured - row.released > 0;
}
