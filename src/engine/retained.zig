//! Preallocated receipt and intake-result tables.
//! Slots are append-only. A second owner stages into a private delta and
//! folds only while it is the unique owner, so a retained snapshot never
//! observes a torn write. Snapshots read and release the tables without the
//! publication lock: reference counts are atomic, and an index cell is
//! published with release ordering after its slot is written, so a lock-free
//! reader that loads the cell with acquire ordering sees the whole slot.
//! No eviction: a full table rejects new records.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const max_delta = 128;
pub const max_key = 64;
pub const max_result_bytes = 384;
pub const max_accounting_bytes = 512;
const empty: u32 = std.math.maxInt(u32);

pub const ReceiptSlot = struct {
    receipt_epoch: u64 = 0,
    sequence: u64,
    branch_id: u64,
    head: u64,
    request_id: [16]u8,
    request_hash: [32]u8,
    logical: [32]u8,
    kind: u8,
    has_logical: u8,
};

pub const SideKind = enum(u8) { create, replace, tombstone };

pub const SideOp = struct {
    branch_id: u64,
    key_len: u16,
    value_len: u16,
    kind: SideKind,
    key: [max_key]u8 = undefined,
    value: [max_result_bytes]u8 = undefined,

    pub fn keySlice(self: *const SideOp) []const u8 {
        return self.key[0..self.key_len];
    }
};

const SideSlot = struct {
    branch_id: u64,
    previous: u32,
    key_len: u16,
    value_len: u16,
    tombstone: u8,
    key: [max_key]u8,
    value: [max_result_bytes]u8,
};

pub const Hit = union(enum) { miss, tombstone, value: []const u8 };

pub const Store = struct {
    allocator: Allocator,
    /// Lifetime retains: engines and snapshots. Freed at zero. Snapshots
    /// release outside the publication lock, so the count is atomic.
    refs: std.atomic.Value(usize),
    /// Engines that may append. A snapshot does not take a writer, so the
    /// unique engine can append in place while readers still hold a floor.
    writers: std.atomic.Value(usize),
    /// Reader retains (snapshots, frozen views), counted on their own so that
    /// `readerCount` is one load, never a torn difference of two counters
    /// that a concurrent writer retain/release can move in between.
    readers: std.atomic.Value(usize),
    receipt_cap: u32,
    receipt_count: u32,
    side_cap: u32,
    side_count: u32,
    receipts: []ReceiptSlot,
    receipt_index: []u32,
    sides: []SideSlot,
    side_index: []u32,

    pub fn create(allocator: Allocator, cap: u32) !*Store {
        const store = try allocator.create(Store);
        errdefer allocator.destroy(store);
        const receipts = try allocator.alloc(ReceiptSlot, cap);
        errdefer allocator.free(receipts);
        const sides = try allocator.alloc(SideSlot, cap);
        errdefer allocator.free(sides);
        const width = indexWidth(cap);
        const receipt_index = try allocator.alloc(u32, width);
        errdefer allocator.free(receipt_index);
        const side_index = try allocator.alloc(u32, width);
        @memset(std.mem.sliceAsBytes(receipts), 0);
        @memset(std.mem.sliceAsBytes(sides), 0);
        @memset(receipt_index, empty);
        @memset(side_index, empty);
        store.* = .{
            .allocator = allocator,
            .refs = .init(1),
            .writers = .init(1),
            .readers = .init(0),
            .receipt_cap = cap,
            .receipt_count = 0,
            .side_cap = cap,
            .side_count = 0,
            .receipts = receipts,
            .receipt_index = receipt_index,
            .sides = sides,
            .side_index = side_index,
        };
        return store;
    }

    /// Lifetime retain with no writer. A snapshot that owns this store can
    /// `release` it; `create` leaves a writer, and `release` refuses to free
    /// while a writer remains.
    pub fn createReader(allocator: Allocator, cap: u32) !*Store {
        const store = try create(allocator, cap);
        store.writers.store(0, .monotonic);
        store.readers.store(1, .monotonic);
        return store;
    }

    pub fn retain(self: *Store) void {
        _ = self.readers.fetchAdd(1, .monotonic);
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    pub fn retainWriter(self: *Store) void {
        _ = self.refs.fetchAdd(1, .monotonic);
        _ = self.writers.fetchAdd(1, .acq_rel);
    }

    /// Engines that may append. Only the unique writer appends in place.
    pub fn readerCount(self: *const Store) usize {
        return self.readers.load(.acquire);
    }

    pub fn sideOpAt(self: *const Store, index: u32) SideOp {
        std.debug.assert(index < self.side_count);
        const side = self.sides[index];
        return .{ .branch_id = side.branch_id, .key_len = side.key_len, .value_len = side.value_len, .key = side.key, .value = side.value, .kind = if (side.tombstone == 1) .tombstone else .replace };
    }

    pub fn writerCount(self: *const Store) usize {
        return self.writers.load(.acquire);
    }

    /// Drops a reader retain (`retain` or `createReader`).
    pub fn release(self: *Store) void {
        _ = self.readers.fetchSub(1, .acq_rel);
        self.drop();
    }

    fn drop(self: *Store) void {
        if (self.refs.fetchSub(1, .acq_rel) != 1) return;
        std.debug.assert(self.writers.load(.acquire) == 0);
        const allocator = self.allocator;
        allocator.free(self.receipts);
        allocator.free(self.sides);
        allocator.free(self.receipt_index);
        allocator.free(self.side_index);
        allocator.destroy(self);
    }

    pub fn releaseWriter(self: *Store) void {
        _ = self.writers.fetchSub(1, .acq_rel);
        self.drop();
    }

    pub fn appendReceipt(self: *Store, slot: ReceiptSlot) error{Full}!void {
        if (self.receipt_count >= self.receipt_cap) return error.Full;
        const index = self.receipt_count;
        self.receipts[index] = slot;
        const at = self.locateReceipt(slot.receipt_epoch, &slot.request_id);
        std.debug.assert(self.receipt_index[at] == empty);
        @atomicStore(u32, &self.receipt_index[at], index, .release);
        self.receipt_count += 1;
    }

    pub fn appendSide(self: *Store, op: SideOp) error{Full}!u32 {
        if (self.side_count >= self.side_cap) return error.Full;
        const index = self.side_count;
        const key = op.keySlice();
        const at = self.locateSide(op.branch_id, key);
        const previous = self.side_index[at];
        self.sides[index] = .{
            .branch_id = op.branch_id,
            .previous = if (previous == empty) empty else previous,
            .key_len = op.key_len,
            .value_len = op.value_len,
            .tombstone = @intFromBool(op.kind == .tombstone),
            .key = undefined,
            .value = undefined,
        };
        @memcpy(self.sides[index].key[0..key.len], key);
        if (op.kind != .tombstone) @memcpy(self.sides[index].value[0..op.value_len], op.value[0..op.value_len]);
        // Publish the cell only after the slot is complete.
        @atomicStore(u32, &self.side_index[at], index, .release);
        self.side_count += 1;
        return index;
    }

    pub fn receiptAt(self: *const Store, index: u32) ReceiptSlot {
        return self.receipts[index];
    }

    pub const VisibleSide = struct { branch_id: u64, tombstone: bool, key: []const u8, value: []const u8 };

    pub fn sideAt(self: *const Store, index: u32) VisibleSide {
        const slot = &self.sides[index];
        return .{
            .branch_id = slot.branch_id,
            .tombstone = slot.tombstone != 0,
            .key = slot.key[0..slot.key_len],
            .value = if (slot.tombstone == 0) slot.value[0..slot.value_len] else &.{},
        };
    }

    pub fn findReceipt(self: *const Store, floor: u32, epoch: u64, request_id: [16]u8) ?ReceiptSlot {
        if (self.receipt_index.len == 0) return null;
        const at = self.locateReceipt(epoch, &request_id);
        const index = @atomicLoad(u32, &self.receipt_index[at], .acquire);
        if (index == empty or index >= floor) return null;
        return self.receipts[index];
    }

    /// Newest visible version of one branch key. `limit` is an exclusive slot bound.
    pub fn findSide(self: *const Store, floor: u32, branch_id: u64, limit: u32, key: []const u8) Hit {
        if (self.side_index.len == 0 or key.len > max_key) return .miss;
        const at = self.locateSide(branch_id, key);
        var index = @atomicLoad(u32, &self.side_index[at], .acquire);
        const bound = @min(floor, limit);
        while (index != empty) {
            const slot = &self.sides[index];
            if (index < bound and slot.branch_id == branch_id and std.mem.eql(u8, slot.key[0..slot.key_len], key)) {
                if (slot.tombstone != 0) return .tombstone;
                return .{ .value = slot.value[0..slot.value_len] };
            }
            index = slot.previous;
        }
        return .miss;
    }

    fn locateReceipt(self: *const Store, epoch: u64, request_id: *const [16]u8) u32 {
        var cursor: u32 = @intCast(mix(epoch, request_id) & (self.receipt_index.len - 1));
        var steps: usize = 0;
        while (steps < self.receipt_index.len) : (steps += 1) {
            const index = @atomicLoad(u32, &self.receipt_index[cursor], .acquire);
            if (index == empty) return cursor;
            const slot = &self.receipts[index];
            if (slot.receipt_epoch == epoch and std.mem.eql(u8, &slot.request_id, request_id)) return cursor;
            cursor = if (cursor + 1 == self.receipt_index.len) 0 else cursor + 1;
        }
        unreachable;
    }

    fn locateSide(self: *const Store, branch_id: u64, key: []const u8) u32 {
        var cursor: u32 = @intCast(mix(branch_id, key) & (self.side_index.len - 1));
        var steps: usize = 0;
        while (steps < self.side_index.len) : (steps += 1) {
            const index = @atomicLoad(u32, &self.side_index[cursor], .acquire);
            if (index == empty) return cursor;
            const slot = &self.sides[index];
            if (slot.branch_id == branch_id and std.mem.eql(u8, slot.key[0..slot.key_len], key)) return cursor;
            cursor = if (cursor + 1 == self.side_index.len) 0 else cursor + 1;
        }
        unreachable;
    }
};

pub fn indexWidth(cap: u32) u32 {
    if (cap == 0) return 0;
    var width: u32 = 1;
    const need = cap *| 2;
    while (width < need) {
        const next = std.math.mul(u32, width, 2) catch return width;
        width = next;
    }
    return width;
}

pub fn byteBudget(cap: u32) usize {
    const width: usize = indexWidth(cap);
    return @sizeOf(ReceiptSlot) * @as(usize, cap) + @sizeOf(SideSlot) * @as(usize, cap) + width * @sizeOf(u32) * 2;
}

pub fn deltaBudget() usize {
    return max_delta * (@sizeOf(ReceiptSlot) + @sizeOf(SideOp));
}

fn mix(branch_id: u64, key: []const u8) u64 {
    var hash: u64 = 0xcbf29ce484222325;
    for (std.mem.asBytes(&branch_id)) |byte| {
        hash ^= byte;
        hash *%= 0x100000001b3;
    }
    for (key) |byte| {
        hash ^= byte;
        hash *%= 0x100000001b3;
    }
    return hash;
}
