//! Scoped, bounded result context and opaque evidence handles. This is data
//! for a client, never an authority grant: every use must be rechecked by the
//! service gateway.

const std = @import("std");

pub const Limits = struct {
    max_facts: usize = 32,
    max_handles: usize = 16,
    max_bytes: usize = 64 * 1024,
};

pub const Fact = struct {
    text: []const u8,
    evidence: ?[]const u8 = null,
    conflicting: bool = false,
};

pub const Context = struct {
    allocator: std.mem.Allocator,
    branch_id: u64,
    authority_epoch: u64,
    coverage: []const u8,
    facts: std.array_list.Managed(Fact),
    omitted_detail: bool = false,
    used_bytes: usize = 0,

    pub fn init(allocator: std.mem.Allocator, branch_id: u64, authority_epoch: u64, coverage: []const u8) Context {
        return .{ .allocator = allocator, .branch_id = branch_id, .authority_epoch = authority_epoch, .coverage = coverage, .facts = std.array_list.Managed(Fact).init(allocator) };
    }

    pub fn deinit(self: *Context) void {
        for (self.facts.items) |fact| {
            self.allocator.free(fact.text);
            if (fact.evidence) |handle| self.allocator.free(handle);
        }
        self.facts.deinit();
        self.* = undefined;
    }

    /// Owns accepted values so a released database snapshot cannot leak into a
    /// later expansion. Rejected additions do not partially modify the view.
    pub fn add(self: *Context, limits: Limits, text: []const u8, evidence: ?[]const u8, conflicting: bool) !void {
        if (self.facts.items.len >= limits.max_facts) return error.LimitExceeded;
        const handles = countHandles(self.facts.items) + @intFromBool(evidence != null);
        if (handles > limits.max_handles) return error.LimitExceeded;
        const remaining = std.math.sub(usize, limits.max_bytes, self.used_bytes) catch return error.LimitExceeded;
        const size = std.math.add(usize, text.len, if (evidence) |value| value.len else 0) catch return error.LimitExceeded;
        if (size > remaining) return error.LimitExceeded;
        const owned_text = try self.allocator.dupe(u8, text);
        errdefer self.allocator.free(owned_text);
        const owned_evidence = if (evidence) |value| try self.allocator.dupe(u8, value) else null;
        errdefer if (owned_evidence) |value| self.allocator.free(value);
        try self.facts.append(.{ .text = owned_text, .evidence = owned_evidence, .conflicting = conflicting });
        self.used_bytes += size;
    }

    pub fn handleCount(self: *const Context) usize {
        return countHandles(self.facts.items);
    }
};

fn countHandles(facts: []const Fact) usize {
    var count: usize = 0;
    for (facts) |fact| {
        if (fact.evidence != null) count += 1;
    }
    return count;
}

/// Process-local, bounded opaque evidence handle store. Handles bind store,
/// branch, authority epoch, principal, collection and document identity; they
/// never survive service restart and never widen scope.
pub const HandleStore = struct {
    pub const max_entries: usize = 256;

    pub const Entry = struct {
        handle: [35]u8, // "ev_" + 32 lowercase hex chars
        store_id: [16]u8,
        branch_id: u64,
        authority_epoch: u64,
        principal_id: []u8,
        collection: []u8,
        document_id: []u8,
        issued_revision: u64,
        issued_snapshot: u64,
    };

    pub const Lookup = struct {
        store_id: [16]u8,
        branch_id: u64,
        authority_epoch: u64,
        principal_id: []const u8,
        collection: []const u8,
        document_id: []const u8,
        issued_revision: u64,
        issued_snapshot: u64,
    };

    allocator: std.mem.Allocator,
    slots: [max_entries]?Entry = [_]?Entry{null} ** max_entries,
    next_evict: usize = 0,

    pub fn init(allocator: std.mem.Allocator) HandleStore {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *HandleStore) void {
        for (&self.slots) |*slot| {
            if (slot.*) |entry| {
                self.freeEntry(entry);
                slot.* = null;
            }
        }
    }

    fn freeEntry(self: *HandleStore, entry: Entry) void {
        self.allocator.free(entry.principal_id);
        self.allocator.free(entry.collection);
        self.allocator.free(entry.document_id);
    }

    pub fn issue(
        self: *HandleStore,
        io: std.Io,
        store_id: [16]u8,
        branch_id: u64,
        authority_epoch: u64,
        principal_id: []const u8,
        collection: []const u8,
        document_id: []const u8,
        issued_revision: u64,
        issued_snapshot: u64,
    ) ![35]u8 {
        var raw: [16]u8 = undefined;
        try io.randomSecure(&raw);
        const hex = std.fmt.bytesToHex(raw, .lower);
        var handle: [35]u8 = undefined;
        @memcpy(handle[0..3], "ev_");
        @memcpy(handle[3..35], &hex);

        const owned_principal = try self.allocator.dupe(u8, principal_id);
        errdefer self.allocator.free(owned_principal);
        const owned_collection = try self.allocator.dupe(u8, collection);
        errdefer self.allocator.free(owned_collection);
        const owned_doc_id = try self.allocator.dupe(u8, document_id);
        errdefer self.allocator.free(owned_doc_id);

        var target: ?usize = null;
        for (&self.slots, 0..) |*slot, idx| {
            if (slot.* == null) {
                target = idx;
                break;
            }
        }
        const index = target orelse blk: {
            const evict = self.next_evict;
            self.next_evict = (self.next_evict + 1) % max_entries;
            if (self.slots[evict]) |old| {
                self.freeEntry(old);
                self.slots[evict] = null;
            }
            break :blk evict;
        };

        self.slots[index] = .{
            .handle = handle,
            .store_id = store_id,
            .branch_id = branch_id,
            .authority_epoch = authority_epoch,
            .principal_id = owned_principal,
            .collection = owned_collection,
            .document_id = owned_doc_id,
            .issued_revision = issued_revision,
            .issued_snapshot = issued_snapshot,
        };
        return handle;
    }

    pub fn resolve(self: *const HandleStore, handle: []const u8) ?Lookup {
        if (handle.len != 35 or !std.mem.startsWith(u8, handle, "ev_")) return null;
        for (&self.slots) |slot| {
            if (slot) |entry| {
                if (std.mem.eql(u8, &entry.handle, handle)) {
                    return .{
                        .store_id = entry.store_id,
                        .branch_id = entry.branch_id,
                        .authority_epoch = entry.authority_epoch,
                        .principal_id = entry.principal_id,
                        .collection = entry.collection,
                        .document_id = entry.document_id,
                        .issued_revision = entry.issued_revision,
                        .issued_snapshot = entry.issued_snapshot,
                    };
                }
            }
        }
        return null;
    }
};

test "context bounds facts and keeps evidence owned" {
    var context = Context.init(std.testing.allocator, 1, 9, "complete through 12");
    defer context.deinit();
    var source = [_]u8{ 'f', 'a', 'c', 't' };
    try context.add(.{ .max_facts = 1, .max_handles = 1, .max_bytes = 16 }, &source, "e1", false);
    source[0] = 'x';
    try std.testing.expectEqualStrings("fact", context.facts.items[0].text);
    try std.testing.expectError(error.LimitExceeded, context.add(.{ .max_facts = 1 }, "other", null, false));
}

test "handle store issues opaque handles and rejects unknown handles" {
    var store = HandleStore.init(std.testing.allocator);
    defer store.deinit();
    const h = try store.issue(std.testing.io, .{1} ** 16, 1, 7, "reader", "projects", "doc-1", 2, 10);
    try std.testing.expect(std.mem.startsWith(u8, &h, "ev_"));
    const resolved = store.resolve(&h).?;
    try std.testing.expectEqual(@as(u64, 7), resolved.authority_epoch);
    try std.testing.expectEqualStrings("reader", resolved.principal_id);
    try std.testing.expectEqualStrings("projects", resolved.collection);
    try std.testing.expectEqualStrings("doc-1", resolved.document_id);
    try std.testing.expect(store.resolve("ev_00000000000000000000000000000000") == null);
    try std.testing.expect(store.resolve("bad-handle") == null);
}
