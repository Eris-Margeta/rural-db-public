//! Renderer-independent native application state.  It never waits for I/O.
const std = @import("std");
const contracts = @import("../product/contracts.zig");
const input = @import("input.zig");
const worker_mod = @import("io_worker.zig");

pub const Status = enum { loading, empty, ready, stale, disconnected, forbidden, conflict, storage_error };

pub const AppState = struct {
    allocator: std.mem.Allocator,
    worker: worker_mod.Worker,
    status: Status = .loading,
    generation: u64 = 0,
    applied_generation: u64 = 0,
    selection: ?[]u8 = null,
    input_storage: [1024]u8 = undefined,
    text: input.Buffer = undefined,

    pub fn init(allocator: std.mem.Allocator) AppState {
        var result: AppState = .{ .allocator = allocator, .worker = worker_mod.Worker.init(allocator) };
        result.text = input.Buffer.init(&result.input_storage);
        return result;
    }
    pub fn deinit(self: *AppState) void {
        self.worker.join();
        self.worker.deinit();
        if (self.selection) |value| self.allocator.free(value);
    }
    pub fn request(self: *AppState, operation: []const u8) !u64 {
        self.generation += 1;
        self.status = .loading;
        try self.worker.submit(self.generation, operation);
        return self.generation;
    }
    pub fn applyNext(self: *AppState) void {
        var response = self.worker.popResponse() orelse return;
        defer response.packet.deinit(self.allocator);
        if (response.generation < self.generation or response.generation <= self.applied_generation) return;
        self.applied_generation = response.generation;
        self.status = if (response.packet.records.len == 0) .empty else .ready;
        if (response.packet.selected_id) |id| self.setSelection(id) catch {
            self.status = .storage_error;
        };
    }
    pub fn applyError(self: *AppState, generation: u64, code: contracts.ErrorCode) void {
        if (generation < self.generation) return;
        self.applied_generation = generation;
        self.status = switch (code) {
            .forbidden => .forbidden,
            .conflict, .idempotency_conflict => .conflict,
            .storage_unavailable, .corrupt_store => .storage_error,
            .stale_cursor => .stale,
            .unauthorized => .disconnected,
            else => .disconnected,
        };
    }
    pub fn edit(self: *AppState, bytes: []const u8) !bool {
        return self.text.insert(bytes);
    }
    pub fn backspace(self: *AppState) void {
        self.text.backspace();
    }
    fn setSelection(self: *AppState, id: []const u8) !void {
        const copy = try self.allocator.dupe(u8, id);
        if (self.selection) |old| self.allocator.free(old);
        self.selection = copy;
    }
};

test "visual state discards stale replies and maps error states" {
    var state = AppState.init(std.testing.allocator);
    defer state.deinit();
    _ = try state.request("first");
    const second = try state.request("second");
    const stamp: contracts.ViewStamp = .{ .store_id = .{0} ** 16, .branch_id = 1, .snapshot = 1, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 };
    try state.worker.deliverBorrowed(1, .{ .stamp = stamp, .generation = 1, .selected_id = "old", .records = &.{"old"}, .diagnostics = &.{} });
    state.applyNext();
    try std.testing.expectEqual(Status.loading, state.status);
    try state.worker.deliverBorrowed(second, .{ .stamp = stamp, .generation = second, .selected_id = "new", .records = &.{"new"}, .diagnostics = &.{} });
    state.applyNext();
    try std.testing.expectEqual(Status.ready, state.status);
    try std.testing.expectEqualStrings("new", state.selection.?);
    state.applyError(second + 1, .forbidden);
    try std.testing.expectEqual(Status.forbidden, state.status);
}
