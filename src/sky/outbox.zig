//! Bounded local producer spool. A caller keeps an entry until a matching
//! durable receipt arrives; transport timeouts therefore retry the same ID.

const std = @import("std");

pub const max_pending = 256;
pub const max_encoded_bytes = 256 * 1024;
pub const Pending = struct { request_id: []u8, payload: []u8 };

pub const Outbox = struct {
    allocator: std.mem.Allocator,
    pending: std.array_list.Managed(Pending),

    pub fn init(allocator: std.mem.Allocator) Outbox {
        return .{ .allocator = allocator, .pending = .init(allocator) };
    }
    pub fn deinit(self: *Outbox) void {
        for (self.pending.items) |item| {
            self.allocator.free(item.request_id);
            self.allocator.free(item.payload);
        }
        self.pending.deinit();
    }
    pub fn enqueue(self: *Outbox, request_id: []const u8, payload: []const u8) !void {
        if (request_id.len != 32 or !lowerHex(request_id) or payload.len == 0 or std.mem.indexOfAny(u8, payload, "\t\n") != null) return error.InvalidOutboxEntry;
        if (self.indexOf(request_id) != null) return error.DuplicateRequest;
        if (self.pending.items.len >= max_pending) return error.OutboxFull;
        const added = std.math.add(usize, payload.len, 34) catch return error.OutboxFull;
        const total = std.math.add(usize, try self.encodedSize(), added) catch return error.OutboxFull;
        if (total > max_encoded_bytes) return error.OutboxFull;
        const owned_id = try self.allocator.dupe(u8, request_id);
        errdefer self.allocator.free(owned_id);
        const owned_payload = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(owned_payload);
        try self.pending.append(.{ .request_id = owned_id, .payload = owned_payload });
    }
    pub fn acknowledge(self: *Outbox, request_id: []const u8) !void {
        const index = self.indexOf(request_id) orelse return error.UnknownReceipt;
        const removed = self.pending.orderedRemove(index);
        self.allocator.free(removed.request_id);
        self.allocator.free(removed.payload);
    }
    pub fn first(self: *const Outbox) ?Pending {
        return if (self.pending.items.len == 0) null else self.pending.items[0];
    }

    /// Single owner; serialize save/ack/enqueue and keep the trusted parent live.
    /// Caller must durably establish the parent and its ancestor entries first.
    /// Before rename, errors preserve the prior spool. SaveOutcomeUnknown means
    /// rename succeeded but directory sync failed: retain the published file.
    pub fn save(self: *const Outbox, io: std.Io, parent: std.Io.Dir, name: []const u8) !void {
        try validateName(name);
        const size = try self.encodedSize();
        const bytes = try self.allocator.alloc(u8, size);
        defer self.allocator.free(bytes);
        var offset: usize = 0;
        for (self.pending.items) |item| {
            @memcpy(bytes[offset..][0..32], item.request_id);
            offset += 32;
            bytes[offset] = '\t';
            offset += 1;
            @memcpy(bytes[offset..][0..item.payload.len], item.payload);
            offset += item.payload.len;
            bytes[offset] = '\n';
            offset += 1;
        }
        const staging = try std.fmt.allocPrint(self.allocator, ".rural-outbox-staging-{s}", .{name});
        defer self.allocator.free(staging);
        const file = try parent.createFile(io, staging, .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) });
        var published = false;
        errdefer if (!published) {
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            parent.deleteFile(io, staging) catch {};
        };
        defer file.close(io);
        try file.writePositionalAll(io, bytes, 0);
        try file.sync(io);
        try std.Io.Dir.rename(parent, staging, parent, name, io);
        published = true;
        const directory = parent.openFile(io, ".", .{ .allow_directory = true }) catch return error.SaveOutcomeUnknown;
        defer directory.close(io);
        directory.sync(io) catch return error.SaveOutcomeUnknown;
    }
    pub fn load(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, name: []const u8) !Outbox {
        try validateName(name);
        var output = Outbox.init(allocator);
        errdefer output.deinit();
        const file = parent.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
            error.FileNotFound => return output,
            else => return err,
        };
        defer file.close(io);
        const metadata = try file.stat(io);
        if (metadata.kind != .file) return error.CorruptOutbox;
        if (metadata.size > max_encoded_bytes) return error.OutboxFull;
        const bytes = try allocator.alloc(u8, @intCast(metadata.size));
        defer allocator.free(bytes);
        if (try file.readPositionalAll(io, bytes, 0) != bytes.len or (try file.stat(io)).size != metadata.size) return error.CorruptOutbox;
        if (bytes.len == 0) return output;
        if (bytes[bytes.len - 1] != '\n') return error.CorruptOutbox;
        var lines = std.mem.splitScalar(u8, bytes[0 .. bytes.len - 1], '\n');
        while (lines.next()) |line| {
            const separator = std.mem.indexOfScalar(u8, line, '\t') orelse return error.CorruptOutbox;
            output.enqueue(line[0..separator], line[separator + 1 ..]) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptOutbox,
            };
        }
        return output;
    }
    fn encodedSize(self: *const Outbox) !usize {
        if (self.pending.items.len > max_pending) return error.OutboxFull;
        var total: usize = 0;
        for (self.pending.items) |item| {
            if (item.request_id.len != 32 or !lowerHex(item.request_id) or item.payload.len == 0 or std.mem.indexOfAny(u8, item.payload, "\t\n") != null) return error.InvalidOutboxEntry;
            const size = std.math.add(usize, item.payload.len, 34) catch return error.OutboxFull;
            total = std.math.add(usize, total, size) catch return error.OutboxFull;
            if (total > max_encoded_bytes) return error.OutboxFull;
        }
        return total;
    }
    fn indexOf(self: *const Outbox, request_id: []const u8) ?usize {
        for (self.pending.items, 0..) |item, index| if (std.mem.eql(u8, item.request_id, request_id)) return index;
        return null;
    }
};
fn lowerHex(value: []const u8) bool {
    for (value) |byte| if (!std.ascii.isHex(byte) or (byte >= 'A' and byte <= 'F')) return false;
    return true;
}

test "outbox survives loss and restart until the matching receipt is reconciled" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var box = Outbox.init(std.testing.allocator);
    defer box.deinit();
    const id = "0123456789abcdef0123456789abcdef";
    try box.enqueue(id, "fixture batch");
    try box.save(std.testing.io, tmp.dir, "producer.outbox");
    var recovered = try Outbox.load(std.testing.allocator, std.testing.io, tmp.dir, "producer.outbox");
    defer recovered.deinit();
    try std.testing.expectEqualStrings(id, recovered.first().?.request_id);
    try recovered.acknowledge(id);
    try recovered.save(std.testing.io, tmp.dir, "producer.outbox");
    var drained = try Outbox.load(std.testing.allocator, std.testing.io, tmp.dir, "producer.outbox");
    defer drained.deinit();
    try std.testing.expect(drained.first() == null);
}

fn validateName(name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidPath;
    for (name) |byte| if (byte == 0 or byte == '/' or byte == '\\') return error.InvalidPath;
}
