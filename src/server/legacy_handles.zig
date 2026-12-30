//! Connection-local class C handles for the RU-05 client. One client owner
//! serializes lookup and transport use, and resets the table on reconnect.
const std = @import("std");

pub const Kind = enum { fork, stream };

// The engine supports eight open streams globally. Forks have an independent
// client-side bound so they cannot consume those stream entries.
pub const max_forks = 64;
pub const max_streams = 8;

const Entry = struct {
    local: u64 = 0,
    remote: u64 = 0,
};

pub const Handles = struct {
    forks: [max_forks]Entry = @splat(.{}),
    streams: [max_streams]Entry = @splat(.{}),
    last: u64 = 0,

    pub fn init() Handles {
        return .{};
    }

    /// Invalidate every remote binding. Keep the token sequence for this
    /// client so that reused remote numbers cannot revive stale handles.
    pub fn reset(self: *Handles) void {
        self.forks = @splat(.{});
        self.streams = @splat(.{});
    }

    /// Call before asking the server to create a handle. With exclusive
    /// client ownership the subsequent insert cannot run out of space.
    pub fn checkCapacity(self: *const Handles, kind: Kind) error{LimitExceeded}!void {
        _ = try self.freeIndex(kind);
    }

    pub fn insert(self: *Handles, kind: Kind, remote: u64) error{ LimitExceeded, InvalidRemoteHandle }!u64 {
        if (remote == 0) return error.InvalidRemoteHandle;
        const index = try self.freeIndex(kind);
        for (self.entries(kind)) |entry| {
            if (entry.remote == remote) return error.InvalidRemoteHandle;
        }
        self.last += 1;
        self.entriesMut(kind)[index] = .{ .local = self.last, .remote = remote };
        return self.last;
    }

    pub fn get(self: *const Handles, kind: Kind, local: u64) error{ UnknownFork, UnknownStream }!u64 {
        return self.entries(kind)[try self.find(kind, local)].remote;
    }

    pub fn remove(self: *Handles, kind: Kind, local: u64) error{ UnknownFork, UnknownStream }!u64 {
        const index = try self.find(kind, local);
        const entry = &self.entriesMut(kind)[index];
        const remote = entry.remote;
        entry.* = .{};
        return remote;
    }

    fn freeIndex(self: *const Handles, kind: Kind) error{LimitExceeded}!usize {
        if (self.last == std.math.maxInt(u64)) return error.LimitExceeded;
        for (self.entries(kind), 0..) |entry, index| {
            if (entry.local == 0) return index;
        }
        return error.LimitExceeded;
    }

    fn find(self: *const Handles, kind: Kind, local: u64) error{ UnknownFork, UnknownStream }!usize {
        if (local != 0) {
            for (self.entries(kind), 0..) |entry, index| {
                if (entry.local == local) return index;
            }
        }
        return switch (kind) {
            .fork => error.UnknownFork,
            .stream => error.UnknownStream,
        };
    }

    fn entries(self: *const Handles, kind: Kind) []const Entry {
        return switch (kind) {
            .fork => &self.forks,
            .stream => &self.streams,
        };
    }

    fn entriesMut(self: *Handles, kind: Kind) []Entry {
        return switch (kind) {
            .fork => &self.forks,
            .stream => &self.streams,
        };
    }
};

test "transaction legacy handles reject old tokens after remote ID reuse" {
    const e = std.testing;
    var client = Handles.init();
    const fork = try client.insert(.fork, 1);
    const stream = try client.insert(.stream, 1);
    try e.expect(stream > fork);
    try e.expectError(error.UnknownFork, client.get(.fork, stream));
    try e.expectError(error.UnknownStream, client.remove(.stream, fork));
    try e.expectEqual(1, try client.get(.fork, fork));
    try e.expectEqual(1, try client.get(.stream, stream));
    var other = Handles.init();
    try e.expectError(error.UnknownFork, other.get(.fork, fork));
    try e.expectError(error.UnknownStream, other.get(.stream, stream));
    _ = try other.insert(.fork, 14);
    try e.expectEqual(1, try client.get(.fork, fork));

    client.reset();
    client.reset();
    const fresh_fork = try client.insert(.fork, 1);
    const fresh_stream = try client.insert(.stream, 1);
    try e.expect(fresh_fork > stream and fresh_stream > fresh_fork);
    try e.expectError(error.UnknownFork, client.get(.fork, fork));
    try e.expectError(error.UnknownStream, client.get(.stream, stream));
    try e.expectEqual(1, try client.get(.fork, fresh_fork));
    try e.expectEqual(1, try client.get(.stream, fresh_stream));
}

test "transaction legacy handles bound streams separately and do not recycle removed tokens" {
    const e = std.testing;
    var client = Handles.init();
    try e.expectError(error.UnknownFork, client.get(.fork, 0));
    try e.expectError(error.InvalidRemoteHandle, client.insert(.stream, 0));
    const first = try client.insert(.fork, 1);
    try e.expectError(error.InvalidRemoteHandle, client.insert(.fork, 1));
    for (2..max_forks + 1) |remote| _ = try client.insert(.fork, remote);
    try e.expectError(error.LimitExceeded, client.checkCapacity(.fork));
    try e.expectError(error.LimitExceeded, client.insert(.fork, max_forks + 1));
    try client.checkCapacity(.stream);
    for (1..max_streams + 1) |remote| _ = try client.insert(.stream, remote);
    try e.expectError(error.LimitExceeded, client.checkCapacity(.stream));
    try e.expectError(error.LimitExceeded, client.insert(.stream, max_streams + 1));

    try e.expectEqual(1, try client.remove(.fork, first));
    try e.expectError(error.UnknownFork, client.remove(.fork, first));
    try client.checkCapacity(.fork);
    const replacement = try client.insert(.fork, 1);
    try e.expectEqual(max_forks + max_streams + 1, replacement);
    try e.expectEqual(1, try client.get(.fork, replacement));
    try e.expectError(error.LimitExceeded, client.checkCapacity(.stream));
}

test "transaction legacy handles refuse token exhaustion across reset" {
    const e = std.testing;
    var client = Handles.init();
    client.last = std.math.maxInt(u64) - 1;
    const last = try client.insert(.stream, 7);
    try e.expectEqual(std.math.maxInt(u64), last);
    try e.expectEqual(7, try client.get(.stream, last));
    try e.expectError(error.LimitExceeded, client.checkCapacity(.fork));
    client.reset();
    try e.expectError(error.UnknownStream, client.get(.stream, last));
    try e.expectError(error.LimitExceeded, client.insert(.stream, 7));
}
