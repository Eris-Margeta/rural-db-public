//! Effect adapter only: query semantics remain in execute.zig.
const std = @import("std");
const state = @import("state.zig");
const map = @import("../storage/persistent_map.zig");
const native = @import("../storage/paged_store.zig");
const json_limits = @import("../product/json_limits.zig");
pub const key_capacity = 256;
pub const value_capacity = 8192;
/// Shared working-memory owner supplies these nonallocating reservation hooks.
/// It accounts cursor buffers together with merge/decode/query allocations.
pub const BufferReservation = struct {
    context: *anyopaque,
    /// Stable allocator counts actual cursor ownership, independently of stack reservations.
    allocator: std.mem.Allocator,
    reserve: *const fn (*anyopaque, usize) anyerror!void,
    release: *const fn (*anyopaque, usize) void,
};
pub const cursor_buffer_bytes = key_capacity + value_capacity;
/// Includes tagged iterator metadata and padding, not only payload arrays.
pub const cursor_owner_bytes = @sizeOf(CursorState) + @sizeOf(NativeCursorState);
pub const Work = struct {
    native: native.Counters = .{},
    envelope_keys: usize = 0,
    encoded_physical_key_bytes: usize = 0,
    observed_physical_key_bytes: usize = 0,
    overlay_effect_visits: usize = 0,
};
pub const range_scratch_bytes = 2 * key_capacity;
pub const Entry = struct {
    key: []const u8,
    value: []const u8,
    /// Native entries expire on the next operation on the same cursor/buffer.
    ephemeral: bool,
};
/// Borrowed owner must remain pinned through every synchronous point operation.
pub const Source = union(enum) {
    ram: *const state.Snapshot,
    disk: *const native.NativeReadView,
    overlay: *const Overlay,

    pub fn isNative(self: Source) bool {
        return switch (self) {
            .ram => false,
            .disk => true,
            .overlay => |view| view.base.isNative(),
        };
    }
    /// Native recursive JSON consumers admit depth before parsing/stringifying.
    /// RAM defaults remain unchanged; allocations use the supplied shared owner.
    pub fn checkJson(self: Source, allocator: std.mem.Allocator, bytes: []const u8) !void {
        if (!self.isNative()) return;
        try json_limits.preflight(allocator, bytes, .{ .max_message_bytes = value_capacity, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = value_capacity });
    }
    /// Interpreted embedding values are bounded before recursive encoders run.
    /// remaining_depth includes this value, excluding any enclosing envelope.
    pub fn checkValue(self: Source, value: std.json.Value, remaining_depth: usize) !void {
        if (!self.isNative()) return;
        if (remaining_depth > 16) return error.InvalidLimits;
        var values: usize = 0;
        try checkValueDepth(value, remaining_depth, &values);
    }
    pub fn branchId(self: Source) u64 {
        return switch (self) {
            .ram => |view| view.branch_id,
            .disk => |view| view.identity().branch_id,
            .overlay => |view| view.base.branchId(),
        };
    }
    pub fn validateBuffers(self: Source) !void {
        switch (self) {
            .ram => {},
            .overlay => |view| {
                if (view.base == .overlay) return error.NestedOverlay;
                try view.base.validateBuffers();
            },
            .disk => |view| {
                const limits = view.limits();
                if (limits.max_key_bytes > key_capacity or limits.max_value_bytes > value_capacity) return error.ReadProfileUnsupported;
            },
        }
    }
    /// Returned disk bytes borrow the caller's buffer; RAM bytes borrow the pin.
    pub fn getInto(self: Source, key: []const u8, buffer: []u8, work: ?*Work) !?Entry {
        try self.validateBuffers();
        return switch (self) {
            .overlay => |view| blk: {
                for (view.effects[0..view.len]) |effect| {
                    observeEffect(work);
                    if (std.mem.eql(u8, effect.key, key)) break :blk if (effect.value) |value| .{ .key = effect.key, .value = value, .ephemeral = false } else null;
                }
                break :blk try view.base.getInto(key, buffer, work);
            },
            .ram => |view| if (view.get(key)) |value| .{ .key = key, .value = value, .ephemeral = false } else null,
            .disk => |view| blk: {
                var physical: [key_capacity]u8 = undefined;
                const wrapped = try boundKey(view.identity().branch_id, key, &physical, work);
                if (key.len == 0) return error.LogicalKeyLimit;
                break :blk if (try view.getInto(wrapped, buffer, nativeWork(work))) |value|
                    .{ .key = key, .value = value, .ephemeral = true }
                else
                    null;
            },
        };
    }
    /// Bounds remain borrowed until cursor drain. Each cursor owns its buffers.
    pub fn range(self: Source, lower: ?[]const u8, upper: ?[]const u8, work: ?*Work, reservation: ?BufferReservation) !Cursor {
        try self.validateBuffers();
        if (self == .overlay) {
            const view = self.overlay;
            var cursor = try view.base.range(lower, upper, work, reservation);
            errdefer cursor.deinit();
            var merge: OverlayCursor = .{ .owner = view };
            for (view.effects[0..view.len], 0..) |effect, index| {
                observeEffect(work);
                if (lower) |key| if (std.mem.order(u8, effect.key, key) == .lt) continue;
                if (upper) |key| if (std.mem.order(u8, effect.key, key) != .lt) continue;
                var at = merge.len;
                while (at != 0) {
                    observeEffect(work);
                    if (std.mem.order(u8, view.effects[merge.indices[at - 1]].key, effect.key) == .lt) break;
                    merge.indices[at] = merge.indices[at - 1];
                    at -= 1;
                }
                merge.indices[at] = @intCast(index);
                merge.len += 1;
            }
            cursor.state.overlay = merge;
            return cursor;
        }
        switch (self) {
            .disk => if (reservation == null) return error.WorkingBudgetRequired,
            .ram => {},
            .overlay => unreachable,
        }
        const allocator = if (reservation) |owner| owner.allocator else switch (self) {
            .ram => |view| view.data.allocator,
            else => unreachable,
        };
        const iterator_bytes: usize = switch (self) {
            .ram => @sizeOf(map.Map.Iterator),
            .disk => @sizeOf(NativeCursorState),
            .overlay => unreachable,
        };
        const owner_bytes = @sizeOf(CursorState) + iterator_bytes;
        // A capacity preflight performs no allocation or IO. Its reservation is
        // released before the same bytes are charged by the counted allocator.
        if (reservation) |owner| {
            try owner.reserve(owner.context, owner_bytes);
            owner.release(owner.context, owner_bytes);
        }
        const state_owner = try allocator.create(CursorState);
        errdefer allocator.destroy(state_owner);
        state_owner.work = work;
        state_owner.branch = self.branchId();
        state_owner.overlay = null;
        state_owner.iterator = switch (self) {
            .overlay => unreachable,
            .ram => |view| blk: {
                const iterator = try allocator.create(map.Map.Iterator);
                iterator.* = view.data.rangeIterator(.{ .lower = lower, .upper = upper });
                break :blk .{ .ram = iterator };
            },
            .disk => |view| blk: {
                const iterator = try allocator.create(NativeCursorState);
                errdefer allocator.destroy(iterator);
                const owner = reservation.?;
                try owner.reserve(owner.context, range_scratch_bytes);
                defer owner.release(owner.context, range_scratch_bytes);
                var lower_storage: [key_capacity]u8 = undefined;
                var upper_storage: [key_capacity]u8 = undefined;
                const branch = view.identity().branch_id;
                const physical_lower = try boundKey(branch, lower orelse "", &lower_storage, work);
                const physical_upper = if (upper) |key| try boundKey(branch, key, &upper_storage, work) else upper_bound: {
                    if (branch == std.math.maxInt(u64)) {
                        upper_storage[0] = 2;
                        observeEnvelope(work, 1);
                        break :upper_bound upper_storage[0..1];
                    }
                    break :upper_bound try boundKey(branch + 1, "", &upper_storage, work);
                };
                iterator.iterator = try view.rangeObserved(.{ .lower = physical_lower, .upper = physical_upper }, nativeWork(work));
                break :blk .{ .disk = iterator };
            },
        };
        return .{ .state = state_owner, .allocator = allocator };
    }
};
/// Move-only, synchronous, independently buffered. Deinit even after exhaustion.
pub const Cursor = struct {
    state: *CursorState,
    allocator: std.mem.Allocator,
    pub fn next(self: *Cursor) !?Entry {
        return self.state.next();
    }
    pub fn deinit(self: *Cursor) void {
        const owned = self.state;
        const allocator = self.allocator;
        switch (owned.iterator) {
            .ram => |iterator| {
                iterator.deinit();
                allocator.destroy(iterator);
            },
            .disk => |iterator| {
                iterator.iterator.deinit();
                allocator.destroy(iterator);
            },
        }
        allocator.destroy(owned);
        self.* = undefined;
    }
};
const NativeCursorState = struct {
    iterator: native.NativeIterator,
    key_buffer: [key_capacity]u8 = undefined,
    value_buffer: [value_capacity]u8 = undefined,
};
const CursorState = struct {
    iterator: union(enum) { ram: *map.Map.Iterator, disk: *NativeCursorState },
    work: ?*Work,
    branch: u64,
    overlay: ?OverlayCursor,
    pub fn next(self: *CursorState) !?Entry {
        if (self.overlay) |*merge| {
            while (true) {
                if (!merge.loaded) {
                    merge.base = try self.nextBase();
                    merge.loaded = true;
                }
                const effect = if (merge.next < merge.len) merge.owner.effects[merge.indices[merge.next]] else null;
                if (effect) |change| {
                    const order = if (merge.base) |base| std.mem.order(u8, change.key, base.key) else .lt;
                    observeEffect(self.work);
                    if (order != .gt) {
                        merge.next += 1;
                        if (order == .eq) merge.loaded = false;
                        if (change.value) |value| return .{ .key = change.key, .value = value, .ephemeral = false };
                        continue;
                    }
                }
                const row = merge.base orelse return null;
                merge.loaded = false;
                return row;
            }
        }
        return self.nextBase();
    }
    fn nextBase(self: *CursorState) !?Entry {
        return switch (self.iterator) {
            .ram => |iterator| if (iterator.next()) |entry| .{ .key = entry.key, .value = entry.value, .ephemeral = false } else null,
            .disk => |owned| blk: {
                const entry = (try owned.iterator.nextInto(&owned.key_buffer, &owned.value_buffer, nativeWork(self.work))) orelse break :blk null;
                if (self.work) |work| work.observed_physical_key_bytes +|= entry.key.len;
                if (entry.key.len <= 9 or entry.key[0] != 1 or std.mem.readInt(u64, entry.key[1..9], .big) != self.branch) return error.InvalidLogicalRecord;
                break :blk .{ .key = entry.key[9..], .value = entry.value, .ephemeral = true };
            },
        };
    }
};

fn nativeWork(work: ?*Work) ?*native.Counters {
    return if (work) |value| &value.native else null;
}
fn observeEnvelope(work: ?*Work, bytes: usize) void {
    if (work) |value| {
        value.envelope_keys +|= 1;
        value.encoded_physical_key_bytes +|= bytes;
    }
}
fn boundKey(branch: u64, logical: []const u8, output: *[key_capacity]u8, work: ?*Work) ![]const u8 {
    if (branch == 0 or logical.len > key_capacity - 9) return error.LogicalKeyLimit;
    output[0] = 1;
    std.mem.writeInt(u64, output[1..9], branch, .big);
    @memcpy(output[9..][0..logical.len], logical);
    observeEnvelope(work, 9 + logical.len);
    return output[0 .. 9 + logical.len];
}

/// Private staged effects borrow owned lowering bytes; base pin and effects must
/// outlive cursors. Mutating an overlay while one of its cursors is live is forbidden.
/// This layer never grants qualification or publication authority.
pub const Overlay = struct {
    pub const capacity = 8;
    pub const Effect = struct { key: []const u8, value: ?[]const u8 };
    base: Source,
    effects: [capacity]Effect = undefined,
    len: usize = 0,
    pub fn init(base: Source) !Overlay {
        if (base == .overlay) return error.NestedOverlay;
        try base.validateBuffers();
        return .{ .base = base };
    }
    pub fn source(self: *const Overlay) Source {
        return .{ .overlay = self };
    }
    pub fn put(self: *Overlay, key: []const u8, value: ?[]const u8, work: ?*Work) !void {
        if (key.len == 0) return error.LogicalKeyLimit;
        if (self.base == .disk) {
            if (key.len > 247) return error.LogicalKeyLimit;
            if (value) |bytes| if (bytes.len > value_capacity) return error.ValueLimit;
        }
        for (self.effects[0..self.len]) |*effect| {
            observeEffect(work);
            if (std.mem.eql(u8, effect.key, key)) {
                effect.value = value;
                return;
            }
        }
        if (self.len == capacity) return error.MutationLimit;
        self.effects[self.len] = .{ .key = key, .value = value };
        self.len += 1;
    }
};
const OverlayCursor = struct {
    owner: *const Overlay,
    indices: [Overlay.capacity]u8 = undefined,
    len: usize = 0,
    next: usize = 0,
    loaded: bool = false,
    base: ?Entry = null,
};
fn observeEffect(work: ?*Work) void {
    if (work) |value| value.overlay_effect_visits +|= 1;
}

fn checkValueDepth(value: std.json.Value, remaining: usize, values: *usize) !void {
    if (values.* == 8192) return error.TooManyValues;
    values.* += 1;
    switch (value) {
        .object => |object| {
            if (remaining == 0) return error.TooDeep;
            for (object.values()) |child| try checkValueDepth(child, remaining - 1, values);
        },
        .array => |array| {
            if (remaining == 0) return error.TooDeep;
            for (array.items) |child| try checkValueDepth(child, remaining - 1, values);
        },
        else => {},
    }
}
