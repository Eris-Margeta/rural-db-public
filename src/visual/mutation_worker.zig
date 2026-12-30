//! One in-flight mutation and one owned result. The owner must remain at a stable
//! address after start; only its render thread calls start/poll/deinit. Allocator
//! and Io must support concurrent use and outlive the worker and transferred data.
const std = @import("std");
pub const client = @import("../client/client.zig");
pub const mutation = @import("../client/mutation.zig");
const pending = @import("../client/pending.zig");
pub const Principal = @import("../client/session.zig").Principal;
const Session = @import("../client/session.zig").Session;

pub const Worker = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    directory: []u8,
    body: ?[]u8 = null,
    store_id: [16]u8 = undefined,
    request_id: [16]u8 = undefined,
    pending_version: u8 = 2,
    principal: Principal = .owner,
    future: ?std.Io.Future(void) = null,
    done: std.atomic.Value(bool) = .init(false),
    result: ?client.Response = null,
    failure: ?anyerror = null,
    /// Configure only while idle. Sender owns its response and rolls back partial
    /// allocations, including on cancellation. Exactly one exchange per start.
    send_fn: *const fn (std.mem.Allocator, std.Io, []const u8, [16]u8, []const u8, u8, Principal) anyerror!client.Response = send,

    fn send(a: std.mem.Allocator, io: std.Io, directory: []const u8, store_id: [16]u8, body: []const u8, pending_version: u8, principal: Principal) !client.Response {
        const session = Session.loadPrincipal(a, io, directory, principal) catch |err| {
            // A new fixture intent remains recoverable when its credential is
            // missing; owner credential-failure ordering stays unchanged.
            if (pending_version == 5 or pending_version == 6 or pending_version == 7 or pending_version == 8) {
                var retained = try pending.fromBodyPrincipal(a, store_id, body, pending_version, principal);
                defer retained.deinit(a);
                try pending.save(a, io, directory, &retained);
            }
            return err;
        };
        if (!std.mem.eql(u8, &session.descriptor.store_id, &store_id)) return error.RuntimeIdentityMismatch;
        var command = try pending.fromBodyPrincipal(a, store_id, body, pending_version, principal);
        defer command.deinit(a);
        try pending.save(a, io, directory, &command);
        var response = try session.send(a, io, .command, body, 10_000);
        errdefer response.deinit();
        if (response.ok) {
            _ = try mutation.receipt(&command, &response);
            try pending.clear(a, io, directory, &command);
        } else if (pending.definitiveRejection(&response)) {
            try pending.clear(a, io, directory, &command);
        }
        return response;
    }

    pub fn init(a: std.mem.Allocator, io: std.Io, directory: []const u8) !Worker {
        return .{ .allocator = a, .io = io, .directory = try a.dupe(u8, directory) };
    }

    pub fn start(self: *Worker, command: *const mutation.Command) !void {
        if (self.future != null) return error.Busy;
        const copy = try self.allocator.dupe(u8, command.body);
        errdefer self.allocator.free(copy);
        self.body = copy;
        errdefer self.body = null;
        self.store_id = command.store_id;
        self.request_id = command.request_id;
        self.pending_version = command.pending_version;
        self.principal = command.principal;
        self.done.store(false, .release);
        self.future = try self.io.concurrent(run, .{self});
    }

    fn run(self: *Worker) void {
        defer self.done.store(true, .release);
        self.result = self.send_fn(self.allocator, self.io, self.directory, self.store_id, self.body.?, self.pending_version, self.principal) catch |err| {
            self.failure = err;
            return;
        };
    }

    /// Pending work returns immediately; only a completed task is joined. A
    /// successful response transfers to the caller, which must deinit it.
    pub fn poll(self: *Worker) !?client.Response {
        if (self.future == null or !self.done.load(.acquire)) return null;
        self.future.?.await(self.io);
        self.future = null;
        self.allocator.free(self.body.?);
        self.body = null;
        if (self.failure) |err| {
            self.failure = null;
            return err;
        }
        const result = self.result;
        self.result = null;
        return result;
    }

    /// Cancellation drains the task before releasing any borrowed input or
    /// unread result. Shutdown may wait; it does not run in frame polling.
    pub fn deinit(self: *Worker) void {
        if (self.future) |*future| future.cancel(self.io);
        if (self.result) |*result| result.deinit();
        if (self.body) |body| self.allocator.free(body);
        self.allocator.free(self.directory);
        self.* = undefined;
    }
};
