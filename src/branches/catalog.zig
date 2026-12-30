//! Bounded data-branch names and lineage. Persistence is deliberately outside
//! this value: the service must commit its encoded state with the durable fork
//! or drop receipt, never reconstruct names from currently live branches.

const std = @import("std");

pub const BranchId = u64;
pub const internal_branch: BranchId = 0;
pub const main_branch: BranchId = 1;
pub const control_branch: BranchId = 2;
pub const first_data_branch: BranchId = 3;
pub const record_key = "__rural/branch-catalog/v1";
const format_magic = "RBRANCH1";
const format_version: u32 = 1;

pub const Limits = struct {
    max_live: usize,
    max_lifetime: usize,
    max_depth: usize,
    max_name_bytes: usize = 128,
};

pub const Error = std.mem.Allocator.Error || error{
    InvalidLimits,
    ReservedBranch,
    BranchExists,
    UnknownBranch,
    BranchDeleted,
    NameExists,
    InvalidName,
    NameTooLong,
    LiveLimit,
    LifetimeLimit,
    DepthLimit,
};

pub const Entry = struct {
    id: BranchId,
    parent_id: BranchId,
    base_head: u64,
    name: []const u8,
    depth: usize,
    deleted: bool = false,
};

/// Exact engine fork/drop inputs. The service lowers this to the engine command union
/// together with the protected catalog record mutation in one service intent.
pub const EngineCommand = union(enum) {
    fork: struct { source_branch_id: BranchId, target_branch_id: BranchId, expected_source_head: u64 },
    drop: struct { branch_id: BranchId, expected_head: u64 },
};

pub const CatalogMutation = struct {
    branch_id: BranchId = control_branch,
    key: []const u8 = record_key,
    value: []u8,
};

/// The service lowers both fields under one service admission decision. The mutation
/// is written only to the protected control branch; generic data writes must
/// reject `record_key`.
pub const Plan = struct {
    engine_command: EngineCommand,
    catalog_mutation: CatalogMutation,

    pub fn deinit(self: *Plan, allocator: std.mem.Allocator) void {
        allocator.free(self.catalog_mutation.value);
        self.* = undefined;
    }
};

pub const Catalog = struct {
    allocator: std.mem.Allocator,
    limits: Limits,
    entries: std.AutoHashMap(BranchId, Entry),
    /// Live names only. Tombstones keep their original names in entries.
    names: std.StringHashMap(BranchId),
    live_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, limits: Limits) Error!Catalog {
        if (limits.max_live == 0 or limits.max_lifetime < limits.max_live or limits.max_depth == 0 or limits.max_name_bytes == 0)
            return error.InvalidLimits;
        return .{ .allocator = allocator, .limits = limits, .entries = .init(allocator), .names = .init(allocator) };
    }

    pub fn deinit(self: *Catalog) void {
        var it = self.entries.valueIterator();
        while (it.next()) |entry| self.allocator.free(entry.name);
        self.entries.deinit();
        self.names.deinit();
        self.* = undefined;
    }

    /// Register only a successfully durable engine fork. The caller supplies
    /// the parent's immutable fork head from that same admission decision.
    pub fn registerFork(self: *Catalog, id: BranchId, parent_id: BranchId, base_head: u64, name: []const u8) Error!void {
        if (id < first_data_branch or parent_id == internal_branch or parent_id == control_branch) return error.ReservedBranch;
        if (self.entries.contains(id)) return error.BranchExists;
        if (self.entries.count() >= self.limits.max_lifetime) return error.LifetimeLimit;
        if (self.live_count >= self.limits.max_live) return error.LiveLimit;
        try validateName(self.limits, name);
        if (self.names.contains(name)) return error.NameExists;
        const parent = self.entries.get(parent_id) orelse return error.UnknownBranch;
        if (parent.deleted) return error.BranchDeleted;
        const depth = std.math.add(usize, parent.depth, 1) catch return error.DepthLimit;
        if (depth > self.limits.max_depth) return error.DepthLimit;
        const owned_name = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(owned_name);
        try self.entries.put(id, .{ .id = id, .parent_id = parent_id, .base_head = base_head, .name = owned_name, .depth = depth });
        errdefer _ = self.entries.remove(id);
        try self.names.put(owned_name, id);
        self.live_count += 1;
    }

    /// Seeds durable main data lineage at service initialization. It is not a
    /// user data branch and does not consume a user-created branch identity.
    pub fn registerMain(self: *Catalog, name: []const u8) Error!void {
        if (self.entries.contains(main_branch)) return error.BranchExists;
        try validateName(self.limits, name);
        if (self.names.contains(name)) return error.NameExists;
        const owned_name = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(owned_name);
        try self.entries.put(main_branch, .{ .id = main_branch, .parent_id = internal_branch, .base_head = 0, .name = owned_name, .depth = 0 });
        errdefer _ = self.entries.remove(main_branch);
        try self.names.put(owned_name, main_branch);
        self.live_count += 1;
    }

    /// Tombstones the identity after the engine's durable drop. Descendants
    /// retain their parent ID and fixed base; no lookup walks parent data.
    pub fn registerDrop(self: *Catalog, id: BranchId) Error!void {
        if (id < first_data_branch) return error.ReservedBranch;
        const entry = self.entries.getPtr(id) orelse return error.UnknownBranch;
        if (entry.deleted) return error.BranchDeleted;
        _ = self.names.remove(entry.name);
        entry.deleted = true;
        self.live_count -= 1;
    }

    pub fn byId(self: *const Catalog, id: BranchId) Error!Entry {
        return self.entries.get(id) orelse error.UnknownBranch;
    }

    pub fn byName(self: *const Catalog, name: []const u8) Error!Entry {
        const id = self.names.get(name) orelse return error.UnknownBranch;
        return self.byId(id);
    }

    pub fn forkPlan(self: *const Catalog, id: BranchId, parent_id: BranchId, base_head: u64, name: []const u8) Error!Plan {
        var next = try self.clone();
        defer next.deinit();
        try next.registerFork(id, parent_id, base_head, name);
        return .{ .engine_command = .{ .fork = .{ .source_branch_id = parent_id, .target_branch_id = id, .expected_source_head = base_head } }, .catalog_mutation = .{ .value = try next.serialize() } };
    }

    pub fn dropPlan(self: *const Catalog, id: BranchId, expected_head: u64) Error!Plan {
        var next = try self.clone();
        defer next.deinit();
        try next.registerDrop(id);
        return .{ .engine_command = .{ .drop = .{ .branch_id = id, .expected_head = expected_head } }, .catalog_mutation = .{ .value = try next.serialize() } };
    }

    /// The returned bytes are an owned, bounded record payload. Loading does
    /// not infer any name, parent, or pin from live engine branches.
    pub fn serialize(self: *const Catalog) Error![]u8 {
        var total: usize = 16;
        var it = self.entries.valueIterator();
        while (it.next()) |entry| total = std.math.add(usize, total, 29 + entry.name.len) catch return error.LifetimeLimit;
        var bytes = try self.allocator.alloc(u8, total);
        errdefer self.allocator.free(bytes);
        @memcpy(bytes[0..8], format_magic);
        std.mem.writeInt(u32, bytes[8..12], format_version, .little);
        std.mem.writeInt(u32, bytes[12..16], @intCast(self.entries.count()), .little);
        var offset: usize = 16;
        it = self.entries.valueIterator();
        while (it.next()) |entry| {
            std.mem.writeInt(u64, bytes[offset..][0..8], entry.id, .little);
            offset += 8;
            std.mem.writeInt(u64, bytes[offset..][0..8], entry.parent_id, .little);
            offset += 8;
            std.mem.writeInt(u64, bytes[offset..][0..8], entry.base_head, .little);
            offset += 8;
            bytes[offset] = if (entry.deleted) 1 else 0;
            offset += 1;
            std.mem.writeInt(u32, bytes[offset..][0..4], @intCast(entry.name.len), .little);
            offset += 4;
            @memcpy(bytes[offset..][0..entry.name.len], entry.name);
            offset += entry.name.len;
        }
        return bytes;
    }

    pub fn deserialize(allocator: std.mem.Allocator, limits: Limits, bytes: []const u8) Error!Catalog {
        if (bytes.len < 16 or !std.mem.eql(u8, bytes[0..8], format_magic) or std.mem.readInt(u32, bytes[8..12], .little) != format_version) return error.InvalidName;
        const count: usize = std.mem.readInt(u32, bytes[12..16], .little);
        if (count > limits.max_lifetime) return error.LifetimeLimit;
        var result = try Catalog.init(allocator, limits);
        errdefer result.deinit();
        const Raw = struct { id: BranchId, parent_id: BranchId, base_head: u64, deleted: bool, name: []const u8 };
        const raw = try allocator.alloc(Raw, count);
        defer allocator.free(raw);
        var offset: usize = 16;
        var index: usize = 0;
        while (index < count) : (index += 1) {
            if (bytes.len -| offset < 29) return error.InvalidName;
            const id = std.mem.readInt(u64, bytes[offset..][0..8], .little);
            offset += 8;
            const parent_id = std.mem.readInt(u64, bytes[offset..][0..8], .little);
            offset += 8;
            const base_head = std.mem.readInt(u64, bytes[offset..][0..8], .little);
            offset += 8;
            const deleted_byte = bytes[offset];
            offset += 1;
            if (deleted_byte > 1) return error.InvalidName;
            const name_len: usize = std.mem.readInt(u32, bytes[offset..][0..4], .little);
            offset += 4;
            if (bytes.len -| offset < name_len) return error.InvalidName;
            const name = bytes[offset..][0..name_len];
            offset += name_len;
            raw[index] = .{ .id = id, .parent_id = parent_id, .base_head = base_head, .deleted = deleted_byte == 1, .name = name };
        }
        if (offset != bytes.len) return error.InvalidName;
        var remaining = count;
        while (remaining != 0) {
            var progressed = false;
            for (raw) |entry| {
                if (result.entries.contains(entry.id)) continue;
                if (entry.id != main_branch and !result.entries.contains(entry.parent_id)) continue;
                try result.loadEntry(entry.id, entry.parent_id, entry.base_head, entry.deleted, entry.name);
                remaining -= 1;
                progressed = true;
            }
            if (!progressed) return error.UnknownBranch;
        }
        return result;
    }

    fn clone(self: *const Catalog) Error!Catalog {
        var copy = try Catalog.init(self.allocator, self.limits);
        errdefer copy.deinit();
        var it = self.entries.valueIterator();
        while (it.next()) |entry| try copy.insertEntry(entry.*);
        return copy;
    }

    fn loadEntry(self: *Catalog, id: BranchId, parent_id: BranchId, base_head: u64, deleted: bool, name: []const u8) Error!void {
        if (id == internal_branch or id == control_branch or self.entries.contains(id)) return error.ReservedBranch;
        try validateName(self.limits, name);
        if (!deleted and self.names.contains(name)) return error.NameExists;
        if (self.entries.count() >= self.limits.max_lifetime) return error.LifetimeLimit;
        const depth: usize = if (id == main_branch) blk: {
            if (parent_id != internal_branch) return error.InvalidName;
            break :blk 0;
        } else blk: {
            const parent = self.entries.get(parent_id) orelse return error.UnknownBranch;
            break :blk std.math.add(usize, parent.depth, 1) catch return error.DepthLimit;
        };
        if (depth > self.limits.max_depth) return error.DepthLimit;
        try self.insertEntry(.{ .id = id, .parent_id = parent_id, .base_head = base_head, .name = name, .depth = depth, .deleted = deleted });
    }

    fn insertEntry(self: *Catalog, entry: Entry) Error!void {
        var owned = entry;
        owned.name = try self.allocator.dupe(u8, entry.name);
        errdefer self.allocator.free(owned.name);
        try self.entries.put(owned.id, owned);
        errdefer _ = self.entries.remove(owned.id);
        if (!owned.deleted) {
            try self.names.put(owned.name, owned.id);
            self.live_count += 1;
        }
    }
};

fn validateName(limits: Limits, name: []const u8) Error!void {
    if (name.len == 0) return error.InvalidName;
    if (name.len > limits.max_name_bytes) return error.NameTooLong;
    for (name) |byte| if (byte < 0x21 or byte == '/' or byte == '\\') return error.InvalidName;
}

test "recursive lineage survives a parent tombstone" {
    var value = try Catalog.init(std.testing.allocator, .{ .max_live = 8, .max_lifetime = 12, .max_depth = 4 });
    defer value.deinit();
    try value.registerMain("main");
    try value.registerFork(3, main_branch, 10, "alpha");
    try value.registerFork(4, 3, 20, "beta");
    try value.registerFork(5, 4, 30, "gamma");
    try value.registerDrop(3);
    const child = try value.byId(4);
    try std.testing.expect(!child.deleted);
    try std.testing.expectEqual(@as(u64, 3), child.parent_id);
    try std.testing.expectEqual(@as(u64, 20), child.base_head);
    try std.testing.expectEqual(@as(usize, 3), (try value.byName("gamma")).depth);
}

test "serialized catalog reload retains a grandchild after parent drop" {
    var value = try Catalog.init(std.testing.allocator, .{ .max_live = 8, .max_lifetime = 12, .max_depth = 4 });
    defer value.deinit();
    try value.registerMain("main");
    try value.registerFork(3, main_branch, 10, "alpha");
    try value.registerFork(4, 3, 20, "beta");
    try value.registerDrop(3);
    const bytes = try value.serialize();
    defer std.testing.allocator.free(bytes);
    var loaded = try Catalog.deserialize(std.testing.allocator, value.limits, bytes);
    defer loaded.deinit();
    try std.testing.expect((try loaded.byId(3)).deleted);
    try std.testing.expectEqual(@as(u64, 3), (try loaded.byId(4)).parent_id);
}

test "registerDrop rejects a tombstoned branch" {
    var catalog = try Catalog.init(std.testing.allocator, .{ .max_live = 8, .max_lifetime = 12, .max_depth = 4 });
    defer catalog.deinit();

    try std.testing.expectError(error.ReservedBranch, catalog.registerDrop(first_data_branch - 1));

    try catalog.registerMain("main");
    try catalog.registerFork(first_data_branch, main_branch, 10, "alpha");
    try catalog.registerDrop(first_data_branch);
    try std.testing.expectError(error.BranchDeleted, catalog.registerDrop(first_data_branch));

    const dropped = try catalog.byId(first_data_branch);
    try std.testing.expect(dropped.deleted);
    try std.testing.expectEqual(@as(usize, 1), catalog.live_count);
}

test "loadEntry rejects depth above max_depth and accepts the boundary" {
    var catalog = try Catalog.init(std.testing.allocator, .{ .max_live = 8, .max_lifetime = 12, .max_depth = 2 });
    defer catalog.deinit();

    try catalog.registerMain("main");
    try catalog.registerFork(first_data_branch, main_branch, 10, "alpha");
    try catalog.registerFork(first_data_branch + 1, first_data_branch, 20, "beta");

    try std.testing.expectError(error.DepthLimit, catalog.loadEntry(first_data_branch + 2, first_data_branch + 1, 30, false, "gamma"));
    try std.testing.expectError(error.UnknownBranch, catalog.byId(first_data_branch + 2));

    try catalog.loadEntry(first_data_branch + 3, first_data_branch, 40, false, "delta");
    const edge = try catalog.byId(first_data_branch + 3);
    try std.testing.expectEqual(@as(usize, 2), edge.depth);
}

test "registerFork respects max_live limit" {
    var catalog = try Catalog.init(std.testing.allocator, .{ .max_live = 2, .max_lifetime = 10, .max_depth = 4 });
    defer catalog.deinit();

    // One live entry from the main branch.
    try catalog.registerMain("main");
    // Fill up to the live limit.
    try catalog.registerFork(first_data_branch, main_branch, 10, "branch1");
    // At this point live_count == max_live, further forks must fail.
    try std.testing.expectError(error.LiveLimit, catalog.registerFork(first_data_branch + 1, main_branch, 20, "branch2"));
    // Ensure the count hasn't changed.
    try std.testing.expectEqual(@as(usize, 2), catalog.live_count);
}

test "registerFork succeeds when below max_live limit" {
    var catalog = try Catalog.init(std.testing.allocator, .{ .max_live = 3, .max_lifetime = 10, .max_depth = 4 });
    defer catalog.deinit();

    try catalog.registerMain("main");
    // Two forks bring live_count to the limit without exceeding it.
    try catalog.registerFork(first_data_branch, main_branch, 10, "branch1");
    try catalog.registerFork(first_data_branch + 1, main_branch, 20, "branch2");
    // All registrations should succeed; live_count should equal max_live.
    try std.testing.expectEqual(@as(usize, 3), catalog.live_count);
}
