//! Resident, immutable copies of content-addressed transaction dependencies.
//! The caller verifies the checkpoint and its complete dependency set before
//! accepting a snapshot as evidence. This module owns only the retained bytes.
const std = @import("std");
const arena = @import("arena.zig");
const Allocator = std.mem.Allocator;
pub const Hash = [34]u8;

pub const Limits = struct { objects: u64, bytes: u64 };
pub const Record = struct { hash: Hash, bytes: []const u8 };

pub const Builder = struct {
    a: Allocator,
    limits: Limits,
    entries: std.AutoHashMapUnmanaged(Hash, []u8) = .empty,
    bytes: u64 = 0,

    pub fn init(a: Allocator, limits: Limits) Builder {
        return .{ .a = a, .limits = limits };
    }

    pub fn deinit(self: *Builder) void {
        var iter = self.entries.valueIterator();
        while (iter.next()) |data| erase(self.a, data.*);
        self.entries.deinit(self.a);
        self.* = undefined;
    }

    pub fn contains(self: *const Builder, hash: Hash) bool {
        return self.entries.contains(hash);
    }

    pub fn put(self: *Builder, hash: Hash, data: []const u8) !void {
        const held = self.entries.get(hash);
        if (held) |stored| if (data.len != stored.len) return error.HashMismatch;
        const size = std.math.cast(u64, data.len) orelse return error.RetentionLimit;
        if (held == null and (self.entries.count() >= self.limits.objects or
            size > self.limits.bytes - self.bytes)) return error.RetentionLimit;
        if (!std.mem.eql(u8, &hash, &arena.blake3Multihash(data))) return error.HashMismatch;
        if (held) |stored| {
            if (!std.mem.eql(u8, stored, data)) return error.HashMismatch;
            return;
        }

        const copy = try self.a.dupe(u8, data);
        errdefer erase(self.a, copy);
        try self.entries.putNoClobber(self.a, hash, copy);
        self.bytes += size;
    }

    /// Publish an immutable sorted snapshot with one owned reference. A
    /// failure leaves all copies in the builder. Success empties the builder.
    pub fn finish(self: *Builder) !*Snapshot {
        const storage = try self.a.create(Storage);
        errdefer self.a.destroy(storage);
        const entries = try self.a.alloc(Object, self.entries.count());
        var iter = self.entries.iterator();
        for (entries) |*object| {
            const item = iter.next().?;
            object.* = .{ .hash = item.key_ptr.*, .bytes = item.value_ptr.* };
        }
        std.mem.sortUnstable(Object, entries, {}, Object.before);
        storage.* = .{ .a = self.a, .entries = entries, .bytes = self.bytes };
        self.entries.deinit(self.a);
        self.entries = .empty;
        self.bytes = 0;
        return @ptrCast(storage);
    }
};

/// A reference must stay owned while borrowing lookup or iteration bytes.
/// Retain from a live reference, including when sharing across threads.
/// The builder's allocator must outlive the snapshot's final release.
pub const Snapshot = opaque {
    pub fn lookup(self: *const Snapshot, hash: Hash) ?[]const u8 {
        const storage: *const Storage = @ptrCast(@alignCast(self));
        var left: usize = 0;
        var right = storage.entries.len;
        while (left < right) {
            const index = left + (right - left) / 2;
            const entry = &storage.entries[index];
            switch (std.mem.order(u8, &entry.hash, &hash)) {
                .lt => left = index + 1,
                .gt => right = index,
                .eq => return entry.bytes,
            }
        }
        return null;
    }

    pub fn at(self: *const Snapshot, index: usize) ?Record {
        const storage: *const Storage = @ptrCast(@alignCast(self));
        if (index >= storage.entries.len) return null;
        const entry = &storage.entries[index];
        return .{ .hash = entry.hash, .bytes = entry.bytes };
    }

    pub fn stats(self: *const Snapshot) Limits {
        const storage: *const Storage = @ptrCast(@alignCast(self));
        return .{ .objects = @intCast(storage.entries.len), .bytes = storage.bytes };
    }

    pub fn retain(self: *Snapshot) !void {
        const storage: *Storage = @ptrCast(@alignCast(self));
        var current = storage.refs.load(.monotonic);
        while (true) {
            std.debug.assert(current != 0);
            if (current == std.math.maxInt(usize)) return error.ReferenceOverflow;
            current = storage.refs.cmpxchgWeak(current, current + 1, .monotonic, .monotonic) orelse return;
        }
    }

    pub fn release(self: *Snapshot) void {
        const storage: *Storage = @ptrCast(@alignCast(self));
        const previous = storage.refs.fetchSub(1, .acq_rel);
        std.debug.assert(previous != 0);
        if (previous != 1) return;
        const a = storage.a;
        for (storage.entries) |object| erase(a, object.bytes);
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(storage.entries));
        a.free(storage.entries);
        std.crypto.secureZero(u8, std.mem.asBytes(storage));
        a.destroy(storage);
    }
};

const Object = struct {
    hash: Hash,
    bytes: []u8,

    fn before(_: void, left: Object, right: Object) bool {
        return std.mem.order(u8, &left.hash, &right.hash) == .lt;
    }
};

const Storage = struct {
    a: Allocator,
    entries: []Object,
    bytes: u64,
    refs: std.atomic.Value(usize) = .init(1),
};

fn erase(a: Allocator, bytes: []u8) void {
    if (bytes.len == 0) return;
    std.crypto.secureZero(u8, bytes);
    // Pass the cleared allocation directly to the allocator, before the
    // generic free wrapper can overwrite it with its debug poison pattern.
    a.rawFree(bytes, .of(u8), @returnAddress());
}
