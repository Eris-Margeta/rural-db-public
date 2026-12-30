//! Canonical immutable native runs. native_backend.zig does durable root selection and retirement.
//! Every returned entry borrows caller buffers, never cache storage.
const std = @import("std");
const pages = @import("paged_cache.zig");
const manifest = @import("paged_manifest.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const Limits = manifest.Limits;
pub const RootId = manifest.RootId;
pub const Manifest = manifest.Manifest;
pub const Entry = struct { key: []const u8, value: []const u8 };
pub const Range = struct { lower: ?[]const u8 = null, upper: ?[]const u8 = null };
pub const max_key = pages.payload_size - 16;
pub const OpenWork = struct { reserved_read_bytes: u64 = 0 };
pub const Counters = struct { seeks: u64 = 0, navigation_steps: u64 = 0, record_reads: u64 = 0, logical_bytes: u64 = 0 };

const PinEntry = struct { identity: RootId, refs: usize, closed: bool = false, reservation_nonce: u64 = 0 };
var reservation_counter: std.atomic.Value(u64) = .init(0);
fn nextReservationNonce() !u64 {
    var old = reservation_counter.load(.monotonic);
    while (true) {
        const next = std.math.add(u64, old, 1) catch return error.ReservationExhausted;
        old = reservation_counter.cmpxchgWeak(old, next, .monotonic, .monotonic) orelse return next;
    }
}
pub const PinReservation = struct {
    owner: *PinBudget,
    nonce: u64,
    /// Idempotent for consumed/stale tokens; never releases a later owner.
    pub fn cancel(self: PinReservation, io: Io) bool {
        if (self.nonce == 0) return false;
        self.owner.gate.lockUncancelable(io);
        defer self.owner.gate.unlock(io);
        for (&self.owner.entries) |*slot| if (slot.*) |entry| {
            if (entry.reservation_nonce != self.nonce) continue;
            slot.* = null;
            std.debug.assert(self.owner.count.fetchSub(1, .acq_rel) != 0);
            return true;
        };
        return false;
    }
};
fn samePhysical(a: RootId, b: RootId) bool {
    return std.mem.eql(u8, &a.store_id, &b.store_id) and std.mem.eql(u8, &a.incarnation, &b.incarnation) and
        a.generation == b.generation and std.mem.eql(u8, &a.digest, &b.digest);
}
pub const PinBudget = struct {
    count: std.atomic.Value(usize) = .init(0),
    max: usize = 16,
    iterators: std.atomic.Value(usize) = .init(0),
    max_iterators: usize = 8,
    gate: Io.Mutex = .init,
    entries: [16]?PinEntry = @splat(null),
    pub fn reserve(self: *PinBudget, io: Io) !PinReservation {
        if (self.max == 0 or self.max > 16) return error.InvalidLimits;
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        const count = self.count.load(.acquire);
        if (count >= self.max) return error.PinCapacity;
        for (&self.entries) |*slot| if (slot.* == null) {
            const nonce = try nextReservationNonce();
            slot.* = .{ .identity = undefined, .refs = 1, .reservation_nonce = nonce };
            self.count.store(count + 1, .release);
            return .{ .owner = self, .nonce = nonce };
        };
        return error.RootCapacity;
    }
    fn activate(self: *PinBudget, io: Io, reservation: PinReservation, identity: RootId) !void {
        if (reservation.owner != self or reservation.nonce == 0) return error.InvalidReservation;
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        var reserved: ?usize = null;
        var existing: ?usize = null;
        for (self.entries, 0..) |slot, i| if (slot) |entry| {
            if (entry.reservation_nonce == reservation.nonce) reserved = i;
            if (entry.reservation_nonce != 0) continue;
            if (samePhysical(entry.identity, identity)) {
                if (entry.closed) return error.RootRetired;
                existing = i;
            }
        };
        const index = reserved orelse return error.InvalidReservation;
        if (existing) |target| {
            self.entries[target].?.refs += 1;
            self.entries[index] = null;
        } else self.entries[index] = .{ .identity = identity, .refs = 1 };
        // The already-reserved count is transferred, never incremented twice.
    }
    fn acquire(self: *PinBudget, io: Io, identity: RootId) !void {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        var free: ?usize = null;
        var selected: ?usize = null;
        for (&self.entries, 0..) |*slot, i| {
            if (slot.*) |entry| {
                if (entry.reservation_nonce != 0) continue;
                if (samePhysical(entry.identity, identity)) {
                    if (entry.closed) return error.RootRetired;
                    selected = i;
                    break;
                }
            } else free = i;
        }
        const count = self.count.load(.acquire);
        if (count >= self.max) return error.PinCapacity;
        const index = selected orelse free orelse return error.RootCapacity;
        if (self.entries[index]) |*entry| entry.refs += 1 else self.entries[index] = .{ .identity = identity, .refs = 1 };
        self.count.store(count + 1, .release);
    }
    fn acquireIterator(self: *PinBudget) !void {
        var old = self.iterators.load(.acquire);
        while (true) {
            if (old >= self.max_iterators) return error.IteratorCapacity;
            if (self.iterators.cmpxchgWeak(old, old + 1, .acq_rel, .acquire)) |changed| old = changed else return;
        }
    }
    fn release(self: *PinBudget, io: Io, identity: RootId) void {
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        for (&self.entries) |*slot| if (slot.*) |*entry| {
            if (entry.reservation_nonce != 0) continue;
            if (!samePhysical(entry.identity, identity)) continue;
            std.debug.assert(entry.refs != 0);
            entry.refs -= 1;
            if (entry.refs == 0 and !entry.closed) slot.* = null;
            std.debug.assert(self.count.fetchSub(1, .acq_rel) != 0);
            return;
        };
        unreachable;
    }
    /// The caller first proves durable unreachability under its publication lock.
    /// Closing then blocks every later open/clone/iterator pin before effects.
    pub fn closeRootAdmission(self: *PinBudget, io: Io, identity: RootId) !void {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        var free: ?usize = null;
        for (&self.entries, 0..) |*slot, i| {
            if (slot.*) |*entry| {
                if (entry.reservation_nonce != 0) continue;
                if (samePhysical(entry.identity, identity)) {
                    entry.closed = true;
                    return;
                }
            } else free = i;
        }
        const index = free orelse return error.RootCapacity;
        self.entries[index] = .{ .identity = identity, .refs = 0, .closed = true };
    }
    /// Observation only; it is not deletion authority or a TOCTOU-safe token.
    pub fn isPinned(self: *PinBudget, io: Io, identity: RootId) !bool {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        for (self.entries) |slot| if (slot) |entry| {
            if (entry.reservation_nonce != 0) continue;
            if (samePhysical(entry.identity, identity)) return entry.refs != 0;
        };
        return false;
    }
    /// Call this only after owned unlink AND directory sync are confirmed. An
    /// uncertain deletion keeps the closed slot; no caller may resurrect it.
    pub fn releaseRetiredSlot(self: *PinBudget, io: Io, identity: RootId) !void {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        for (&self.entries) |*slot| if (slot.*) |entry| {
            if (entry.reservation_nonce != 0) continue;
            if (!samePhysical(entry.identity, identity)) continue;
            if (!entry.closed or entry.refs != 0) return error.RootBusy;
            slot.* = null;
            return;
        };
        return error.UnknownRoot;
    }
};

const Shared = struct {
    allocator: Allocator,
    io: Io,
    file: Io.File,
    descriptor: Manifest,
    cache: *pages.Cache,
    budget: *PinBudget,
    open_nonce: u64,
    refs: std.atomic.Value(usize) = .init(1),
};
pub const NativeReadView = struct {
    shared: *Shared,
    logical_identity: ?RootId = null,
    pub fn limits(self: *const NativeReadView) Limits {
        return self.shared.descriptor.limits;
    }
    pub fn recordCount(self: *const NativeReadView) u64 {
        return self.shared.descriptor.records;
    }
    pub fn fileBytes(self: *const NativeReadView) u64 {
        return self.shared.descriptor.file_bytes;
    }
    pub fn custodyNonce(self: *const NativeReadView) u64 {
        return self.shared.open_nonce;
    }
    pub fn physicalIdentity(self: *const NativeReadView) RootId {
        return self.shared.descriptor.root;
    }
    pub fn identity(self: *const NativeReadView) RootId {
        return self.logical_identity orelse self.shared.descriptor.root;
    }
    /// Trusted native owner binds these logical fields from the immutable,
    /// validated catalog. This adapter grants no caller/wire authority.
    /// Physical cache/file/pin ownership remains the exact sealed descriptor.
    pub fn cloneAtBranch(self: *const NativeReadView, branch: u64, head: u64) !NativeReadView {
        if (branch == 0 or head > self.shared.descriptor.root.sequence) return error.InvalidBranch;
        var result = try self.clone();
        var root = self.shared.descriptor.root;
        root.branch_id = branch;
        root.head = head;
        result.logical_identity = root;
        return result;
    }
    /// Transfer a pre-admitted pin to this sealed immutable root without an
    /// allocation or a second capacity acquisition. Trusted owner binds branch.
    pub fn cloneReserved(self: *const NativeReadView, reservation: PinReservation, branch: u64, head: u64) !NativeReadView {
        if (branch == 0 or head > self.shared.descriptor.root.sequence) return error.InvalidBranch;
        try self.shared.budget.activate(self.shared.io, reservation, self.shared.descriptor.root);
        _ = self.shared.refs.fetchAdd(1, .acq_rel);
        var result = self.*;
        var root = self.shared.descriptor.root;
        root.branch_id = branch;
        root.head = head;
        result.logical_identity = root;
        return result;
    }
    pub fn clone(self: *const NativeReadView) !NativeReadView {
        try self.shared.budget.acquire(self.shared.io, self.shared.descriptor.root);
        _ = self.shared.refs.fetchAdd(1, .acq_rel);
        return self.*;
    }
    pub fn deinit(self: *NativeReadView) void {
        const s = self.shared;
        const budget = s.budget;
        const io = s.io;
        const root_id = s.descriptor.root;
        // A zero registry pin count must mean last file/metadata ownership has
        // drained, not merely that close is about to start.
        if (s.refs.fetchSub(1, .acq_rel) == 1) {
            s.file.close(io);
            s.allocator.destroy(s);
        }
        budget.release(io, root_id);
        self.* = undefined;
    }
    pub fn getInto(self: *const NativeReadView, key: []const u8, value_buffer: []u8, counters: ?*Counters) !?[]const u8 {
        if (key.len == 0 or key.len > self.shared.descriptor.limits.max_key_bytes) return error.KeyLimit;
        var remaining = self.shared.descriptor.limits.max_read_bytes;
        const slot = try seek(self.shared, key, &remaining, counters);
        if (slot == self.shared.descriptor.records) return null;
        var probe: [pages.page_size]u8 = undefined;
        try self.shared.cache.copyInto(self.shared.io, self.shared.file, cacheKey(self.shared, try slotPage(self.shared.descriptor, slot)), &probe, &remaining);
        const h = try recordHeader(&probe, self.shared.descriptor.limits);
        if (!std.mem.eql(u8, probe[16 .. 16 + h.key_len], key)) return null;
        var key_buffer: [max_key]u8 = undefined;
        const entry = try readRecord(self.shared, slot, &key_buffer, value_buffer, &remaining, counters);
        if (!std.mem.eql(u8, entry.key, key)) return null;
        return entry.value;
    }
    pub fn range(self: *const NativeReadView, bounds: Range) !NativeIterator {
        return self.rangeObserved(bounds, null);
    }
    pub fn rangeObserved(self: *const NativeReadView, bounds: Range, counters: ?*Counters) !NativeIterator {
        if (bounds.lower) |key| if (key.len > self.shared.descriptor.limits.max_key_bytes) return error.KeyLimit;
        if (bounds.upper) |key| if (key.len > self.shared.descriptor.limits.max_key_bytes) return error.KeyLimit;
        if (bounds.lower != null and bounds.upper != null and std.mem.order(u8, bounds.lower.?, bounds.upper.?) == .gt) return error.InvalidRange;
        try self.shared.budget.acquireIterator();
        errdefer _ = self.shared.budget.iterators.fetchSub(1, .acq_rel);
        var retained = try self.clone();
        errdefer retained.deinit();
        var remaining = self.shared.descriptor.limits.max_read_bytes;
        const start = if (bounds.lower) |key| try seek(self.shared, key, &remaining, counters) else 0;
        const stop = if (bounds.upper) |key| try seek(self.shared, key, &remaining, counters) else self.shared.descriptor.records;
        return .{ .view = retained, .slot = start, .stop = stop, .remaining_reads = remaining };
    }
};
pub const NativeIterator = struct {
    view: NativeReadView,
    slot: u64,
    remaining_reads: u64,
    stop: u64,
    pub fn nextInto(self: *NativeIterator, key_buffer: []u8, value_buffer: []u8, counters: ?*Counters) !?Entry {
        if (self.slot >= self.stop) return null;
        const entry = try readRecord(self.view.shared, self.slot, key_buffer, value_buffer, &self.remaining_reads, counters);
        self.slot += 1;
        return entry;
    }
    pub fn deinit(self: *NativeIterator) void {
        std.debug.assert(self.view.shared.budget.iterators.fetchSub(1, .acq_rel) != 0);
        self.view.deinit();
        self.* = undefined;
    }
};

fn cacheKey(s: *const Shared, page: u64) pages.Key {
    return .{ .store = s.descriptor.root.store_id, .incarnation = s.descriptor.root.incarnation, .generation = s.descriptor.root.generation, .digest = s.descriptor.root.digest, .physical_nonce = s.open_nonce, .page = page };
}
fn slotPage(m: Manifest, slot: u64) !u64 {
    if (slot >= m.records) return error.InvalidSlot;
    return try std.math.add(u64, 1, try std.math.mul(u64, slot, try m.limits.slotPages()));
}
const RecordHeader = struct { key_len: usize, value_len: usize };
fn recordHeader(page: *const [pages.page_size]u8, limits: Limits) !RecordHeader {
    const key_len = std.mem.readInt(u32, page[0..4], .little);
    const value_len = std.mem.readInt(u32, page[4..8], .little);
    if (key_len == 0 or key_len > limits.max_key_bytes or value_len > limits.max_value_bytes or !std.mem.allEqual(u8, page[8..16], 0)) return error.CorruptRecord;
    return .{ .key_len = key_len, .value_len = value_len };
}
fn seek(s: *Shared, key: []const u8, remaining: *u64, counters: ?*Counters) !u64 {
    var low: u64 = 0;
    var high = s.descriptor.records;
    if (counters) |c| c.seeks +|= 1;
    var page: [pages.page_size]u8 = undefined;
    while (low < high) {
        try s.io.checkCancel();
        const middle = low + (high - low) / 2;
        try s.cache.copyInto(s.io, s.file, cacheKey(s, try slotPage(s.descriptor, middle)), &page, remaining);
        const h = try recordHeader(&page, s.descriptor.limits);
        if (counters) |c| c.navigation_steps +|= 1;
        if (std.mem.order(u8, page[16 .. 16 + h.key_len], key) == .lt) low = middle + 1 else high = middle;
    }
    return low;
}
fn readRecord(s: *Shared, slot: u64, key_buffer: []u8, value_buffer: []u8, remaining: *u64, counters: ?*Counters) !Entry {
    var page: [pages.page_size]u8 = undefined;
    const first = try slotPage(s.descriptor, slot);
    try s.cache.copyInto(s.io, s.file, cacheKey(s, first), &page, remaining);
    const h = try recordHeader(&page, s.descriptor.limits);
    if (key_buffer.len < h.key_len or value_buffer.len < h.value_len) return error.BufferTooSmall;
    @memcpy(key_buffer[0..h.key_len], page[16 .. 16 + h.key_len]);
    const end = 16 + h.key_len + h.value_len;
    const count = try s.descriptor.limits.slotPages();
    for (0..@as(usize, @intCast(count))) |i| {
        if (i != 0) try s.cache.copyInto(s.io, s.file, cacheKey(s, first + i), &page, remaining);
        const at = i * pages.payload_size;
        const start = @max(at, 16 + h.key_len);
        const stop = @min(at + pages.payload_size, end);
        if (start < stop) @memcpy(value_buffer[start - 16 - h.key_len .. stop - 16 - h.key_len], page[start - at .. stop - at]);
        const padding = if (end > at) @min(end - at, pages.payload_size) else 0;
        if (!std.mem.allEqual(u8, page[padding..pages.payload_size], 0)) return error.CorruptPadding;
    }
    if (counters) |c| {
        c.record_reads +|= 1;
        c.logical_bytes +|= h.key_len + h.value_len;
    }
    return .{ .key = key_buffer[0..h.key_len], .value = value_buffer[0..h.value_len] };
}

fn nameValid(name: []const u8) bool {
    return name.len != 0 and !std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..") and std.mem.indexOfScalar(u8, name, '/') == null and std.mem.indexOfScalar(u8, name, 0) == null;
}
fn runHeader(root: RootId, limits: Limits, records: u64) [pages.page_size]u8 {
    var p: [pages.page_size]u8 = @splat(0);
    @memcpy(p[0..8], "RURALPG3");
    std.mem.writeInt(u32, p[8..12], 3, .little);
    std.mem.writeInt(u32, p[12..16], limits.max_key_bytes, .little);
    std.mem.writeInt(u32, p[16..20], limits.max_value_bytes, .little);
    @memcpy(p[24..40], &root.store_id);
    @memcpy(p[40..56], &root.incarnation);
    std.mem.writeInt(u64, p[56..64], root.generation, .little);
    std.mem.writeInt(u64, p[64..72], records, .little);
    const semantic = [_]u64{ root.branch_id, root.head, root.sequence, root.receipt_epoch, root.receipt_floor, root.receipt_sequence_floor };
    inline for (0..semantic.len) |i| std.mem.writeInt(u64, p[72 + i * 8 .. 80 + i * 8], semantic[i], .little);
    const bounds = [_]u64{ limits.max_records, limits.max_file_bytes, limits.max_read_bytes, limits.max_write_bytes };
    inline for (0..bounds.len) |i| std.mem.writeInt(u64, p[120 + i * 8 .. 128 + i * 8], bounds[i], .little);
    pages.seal(&p);
    return p;
}
/// Physical descriptor facts only. Decoding never selects a root or grants a pin.
/// The caller must verify the full file digest and all intrinsic records privately.
pub fn decodePhysicalHeader(p: *const [pages.page_size]u8, digest: [32]u8, trusted: Limits) !Manifest {
    try pages.verify(p);
    if (!std.mem.eql(u8, p[0..8], "RURALPG3") or std.mem.readInt(u32, p[8..12], .little) != 3 or
        !std.mem.allEqual(u8, p[20..24], 0) or !std.mem.allEqual(u8, p[152..pages.payload_size], 0)) return error.InvalidRun;
    const limits: Limits = .{
        .max_key_bytes = std.mem.readInt(u32, p[12..16], .little),
        .max_value_bytes = std.mem.readInt(u32, p[16..20], .little),
        .max_records = std.mem.readInt(u64, p[120..128], .little),
        .max_file_bytes = std.mem.readInt(u64, p[128..136], .little),
        .max_read_bytes = std.mem.readInt(u64, p[136..144], .little),
        .max_write_bytes = std.mem.readInt(u64, p[144..152], .little),
    };
    try limits.admit(trusted);
    var root: RootId = undefined;
    @memcpy(&root.store_id, p[24..40]);
    @memcpy(&root.incarnation, p[40..56]);
    root.generation = std.mem.readInt(u64, p[56..64], .little);
    root.digest = digest;
    root.branch_id = std.mem.readInt(u64, p[72..80], .little);
    root.head = std.mem.readInt(u64, p[80..88], .little);
    root.sequence = std.mem.readInt(u64, p[88..96], .little);
    root.receipt_epoch = std.mem.readInt(u64, p[96..104], .little);
    root.receipt_floor = std.mem.readInt(u64, p[104..112], .little);
    root.receipt_sequence_floor = std.mem.readInt(u64, p[112..120], .little);
    const records = std.mem.readInt(u64, p[64..72], .little);
    const slots = try std.math.mul(u64, records, try limits.slotPages());
    const bytes = try std.math.mul(u64, try std.math.add(u64, slots, 1), pages.page_size);
    const descriptor: Manifest = .{ .root = root, .records = records, .file_bytes = bytes, .limits = limits };
    try descriptor.validate();
    return descriptor;
}
fn hashFile(io: Io, file: Io.File, length: u64, remaining: *u64, provider: ?*pages.ProviderBudget) ![32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var page: [pages.page_size]u8 = undefined;
    var at: u64 = 0;
    while (at < length) {
        try io.checkCancel();
        if (remaining.* < pages.page_size) return error.ReadBudget;
        if (provider) |budget| try budget.read(io, pages.page_size);
        remaining.* -= pages.page_size;
        if (try file.readPositionalAll(io, &page, at) != pages.page_size) return error.TruncatedPage;
        try pages.verify(&page);
        hasher.update(&page);
        at += pages.page_size;
    }
    return hasher.finalResult();
}
/// Bounded streaming validation before admission. No decoded corpus is retained.
pub fn openRun(a: Allocator, io: Io, dir: Io.Dir, name: []const u8, descriptor: Manifest, trusted_limits: Limits, cache: *pages.Cache, budget: *PinBudget, open_nonce: u64, work: ?*OpenWork) !NativeReadView {
    return openRunInternal(a, io, dir, name, descriptor, trusted_limits, cache, budget, open_nonce, work, null);
}
/// Reservation was admitted before staged writes. On failed opening the active
/// pin is released; a still-unactivated token remains caller-owned to cancel.
pub fn openRunReserved(a: Allocator, io: Io, dir: Io.Dir, name: []const u8, descriptor: Manifest, trusted_limits: Limits, cache: *pages.Cache, budget: *PinBudget, open_nonce: u64, work: ?*OpenWork, reservation: PinReservation) !NativeReadView {
    return openRunInternal(a, io, dir, name, descriptor, trusted_limits, cache, budget, open_nonce, work, reservation);
}
fn openRunInternal(a: Allocator, io: Io, dir: Io.Dir, name: []const u8, descriptor: Manifest, trusted_limits: Limits, cache: *pages.Cache, budget: *PinBudget, open_nonce: u64, work: ?*OpenWork, reservation: ?PinReservation) !NativeReadView {
    if (work) |w| w.* = .{};
    if (!nameValid(name)) return error.InvalidName;
    if (open_nonce == 0) return error.InvalidIncarnation;
    try descriptor.validate();
    try descriptor.limits.admit(trusted_limits);
    if (budget.max == 0 or budget.max > 16 or budget.max_iterators == 0 or budget.max_iterators > 8) return error.InvalidLimits;
    if (reservation) |reserved| try budget.activate(io, reserved, descriptor.root) else try budget.acquire(io, descriptor.root);
    errdefer budget.release(io, descriptor.root);
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
    errdefer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.nlink != 1 or stat.size != descriptor.file_bytes) return error.InvalidRun;
    var remaining = descriptor.limits.max_read_bytes;
    defer {
        if (work) |w| {
            w.reserved_read_bytes = descriptor.limits.max_read_bytes - remaining;
        }
    }
    const digest = try hashFile(io, file, stat.size, &remaining, cache.provider);
    if (!std.mem.eql(u8, &digest, &descriptor.root.digest)) return error.CorruptRun;
    var header: [pages.page_size]u8 = undefined;
    if (remaining < pages.page_size) return error.ReadBudget;
    if (cache.provider) |provider| try provider.read(io, pages.page_size);
    remaining -= pages.page_size;
    if (try file.readPositionalAll(io, &header, 0) != pages.page_size) return error.TruncatedPage;
    const expected = runHeader(descriptor.root, descriptor.limits, descriptor.records);
    if (!std.mem.eql(u8, &header, &expected)) return error.InvalidRun;
    const shared = try a.create(Shared);
    errdefer a.destroy(shared);
    shared.* = .{ .allocator = a, .io = io, .file = file, .descriptor = descriptor, .cache = cache, .budget = budget, .open_nonce = open_nonce };
    var previous: [max_key]u8 = undefined;
    var previous_len: usize = 0;
    var key: [max_key]u8 = undefined;
    // Order and padding validation use one page, not max-value scratch.
    var page: [pages.page_size]u8 = undefined;
    var slot: u64 = 0;
    while (slot < descriptor.records) : (slot += 1) {
        const first = try slotPage(descriptor, slot);
        try cache.copyInto(io, file, cacheKey(shared, first), &page, &remaining);
        const h = try recordHeader(&page, descriptor.limits);
        @memcpy(key[0..h.key_len], page[16 .. 16 + h.key_len]);
        if (previous_len != 0 and std.mem.order(u8, previous[0..previous_len], key[0..h.key_len]) != .lt) return error.UnsortedRun;
        @memcpy(previous[0..h.key_len], key[0..h.key_len]);
        previous_len = h.key_len;
        const end = 16 + h.key_len + h.value_len;
        const count = try descriptor.limits.slotPages();
        for (0..@as(usize, @intCast(count))) |i| {
            if (i != 0) try cache.copyInto(io, file, cacheKey(shared, first + i), &page, &remaining);
            const at = i * pages.payload_size;
            const padding = if (end > at) @min(end - at, pages.payload_size) else 0;
            if (!std.mem.allEqual(u8, page[padding..pages.payload_size], 0)) return error.CorruptPadding;
        }
    }
    const after = try file.stat(io);
    if (after.size != stat.size or after.mtime.nanoseconds != stat.mtime.nanoseconds or after.ctime.nanoseconds != stat.ctime.nanoseconds) return error.RunChanged;
    return .{ .shared = shared };
}

/// Streaming sorted creation/rewrite. Never selects CURRENT or deletes inputs.
pub const Writer = struct {
    io: Io,
    file: Io.File,
    root: RootId,
    limits: Limits,
    records: u64 = 0,
    remaining_writes: u64,
    provider: ?*pages.ProviderBudget = null,
    previous: [max_key]u8 = undefined,
    previous_len: usize = 0,
    finished: bool = false,
    failed: bool = false,
    adopted: bool = false,
    sealed_manifest: ?Manifest = null,
    sealed_mtime: i96 = 0,
    sealed_ctime: i96 = 0,
    finish_read_bytes: u64 = 0,
    pub fn reservedWriteBytes(self: *const Writer) u64 {
        return self.limits.max_write_bytes - self.remaining_writes;
    }
    pub fn create(io: Io, dir: Io.Dir, name: []const u8, root: RootId, limits: Limits) !Writer {
        return createBudgeted(io, dir, name, root, limits, null);
    }
    pub fn createBudgeted(io: Io, dir: Io.Dir, name: []const u8, root: RootId, limits: Limits, provider: ?*pages.ProviderBudget) !Writer {
        if (!nameValid(name)) return error.InvalidName;
        try limits.validate();
        try (Manifest{ .root = root, .records = 0, .file_bytes = pages.page_size, .limits = limits }).validate();
        const file = try dir.createFile(io, name, .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) });
        errdefer file.close(io);
        var w: Writer = .{ .io = io, .file = file, .root = root, .limits = limits, .remaining_writes = limits.max_write_bytes, .provider = provider };
        const header = runHeader(root, limits, 0);
        try w.writePage(&header, 0);
        return w;
    }
    pub fn deinit(self: *Writer) void {
        if (!self.adopted) self.file.close(self.io);
        self.* = undefined;
    }
    fn writePage(self: *Writer, page: *const [pages.page_size]u8, page_number: u64) !void {
        if (self.failed) return error.WriterFailed;
        self.io.checkCancel() catch |err| {
            self.failed = true;
            return err;
        };
        if (self.remaining_writes < pages.page_size) return error.WriteBudget;
        const at = try std.math.mul(u64, page_number, pages.page_size);
        if (at > self.limits.max_file_bytes - pages.page_size) return error.FileLimit;
        if (self.provider) |budget| try budget.write(self.io, pages.page_size);
        self.remaining_writes -= pages.page_size;
        self.file.writePositionalAll(self.io, page, at) catch |err| {
            self.failed = true;
            return err;
        };
    }
    pub fn append(self: *Writer, entry: Entry) !void {
        if (self.failed) return error.WriterFailed;
        if (self.finished) return error.WriterFinished;
        if (entry.key.len == 0 or entry.key.len > self.limits.max_key_bytes) return error.KeyLimit;
        if (entry.value.len > self.limits.max_value_bytes) return error.ValueLimit;
        if (self.records == self.limits.max_records) return error.RecordLimit;
        if (self.previous_len != 0 and std.mem.order(u8, self.previous[0..self.previous_len], entry.key) != .lt) return error.UnsortedRun;
        const count = try self.limits.slotPages();
        const first = try std.math.add(u64, 1, try std.math.mul(u64, self.records, count));
        const bytes = try std.math.mul(u64, count, pages.page_size);
        if (self.remaining_writes < bytes or self.remaining_writes - bytes < pages.page_size) return error.WriteBudget;
        const end_offset = try std.math.mul(u64, try std.math.add(u64, first, count), pages.page_size);
        if (end_offset > self.limits.max_file_bytes) return error.FileLimit;
        var record_header: [16]u8 = @splat(0);
        std.mem.writeInt(u32, record_header[0..4], @intCast(entry.key.len), .little);
        std.mem.writeInt(u32, record_header[4..8], @intCast(entry.value.len), .little);
        const end = 16 + entry.key.len + entry.value.len;
        for (0..@as(usize, @intCast(count))) |i| {
            var page: [pages.page_size]u8 = @splat(0);
            const at = i * pages.payload_size;
            const stop = @min(at + pages.payload_size, end);
            var p = at;
            while (p < stop) : (p += 1) page[p - at] = if (p < 16) record_header[p] else if (p < 16 + entry.key.len) entry.key[p - 16] else entry.value[p - 16 - entry.key.len];
            pages.seal(&page);
            try self.writePage(&page, first + i);
        }
        @memcpy(self.previous[0..entry.key.len], entry.key);
        self.previous_len = entry.key.len;
        self.records += 1;
    }
    pub fn finish(self: *Writer) !Manifest {
        if (self.failed) return error.WriterFailed;
        if (self.finished) return error.WriterFinished;
        errdefer self.failed = true;
        const header = runHeader(self.root, self.limits, self.records);
        try self.writePage(&header, 0);
        self.file.sync(self.io) catch |err| {
            self.failed = true;
            return err;
        };
        const bytes = try std.math.mul(u64, try std.math.add(u64, 1, try std.math.mul(u64, self.records, try self.limits.slotPages())), pages.page_size);
        const before = try self.file.stat(self.io);
        if (before.kind != .file or before.nlink != 1 or before.size != bytes) return error.InvalidRun;
        var remaining = self.limits.max_read_bytes;
        defer self.finish_read_bytes = self.limits.max_read_bytes - remaining;
        var root = self.root;
        root.digest = try self.validateReadback(&remaining);
        const after = try self.file.stat(self.io);
        if (after.size != before.size or after.mtime.nanoseconds != before.mtime.nanoseconds or after.ctime.nanoseconds != before.ctime.nanoseconds) return error.RunChanged;
        const result: Manifest = .{ .root = root, .records = self.records, .file_bytes = bytes, .limits = self.limits };
        try result.validate();
        self.finished = true;
        self.sealed_manifest = result;
        self.sealed_mtime = after.mtime.nanoseconds;
        self.sealed_ctime = after.ctime.nanoseconds;
        return result;
    }
    fn readbackPage(self: *Writer, number: u64, remaining: *u64, hasher: *std.crypto.hash.sha2.Sha256, output: *[pages.page_size]u8) !void {
        try self.io.checkCancel();
        if (remaining.* < pages.page_size) return error.ReadBudget;
        if (self.provider) |budget| try budget.read(self.io, pages.page_size);
        remaining.* -= pages.page_size;
        const offset = try std.math.mul(u64, number, pages.page_size);
        if (try self.file.readPositionalAll(self.io, output, offset) != pages.page_size) return error.TruncatedPage;
        try pages.verify(output);
        hasher.update(output);
    }
    /// The same successful readback establishes bytes/hash, canonical header,
    /// sorted unique keys, admitted lengths and every slot's zero padding.
    fn validateReadback(self: *Writer, remaining: *u64) ![32]u8 {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var page: [pages.page_size]u8 = undefined;
        try self.readbackPage(0, remaining, &hasher, &page);
        const expected = runHeader(self.root, self.limits, self.records);
        if (!std.mem.eql(u8, &page, &expected)) return error.InvalidRun;
        var previous: [max_key]u8 = undefined;
        var previous_len: usize = 0;
        const count = try self.limits.slotPages();
        var slot: u64 = 0;
        while (slot < self.records) : (slot += 1) {
            const first = try std.math.add(u64, 1, try std.math.mul(u64, slot, count));
            try self.readbackPage(first, remaining, &hasher, &page);
            const h = try recordHeader(&page, self.limits);
            const key = page[16 .. 16 + h.key_len];
            if (previous_len != 0 and std.mem.order(u8, previous[0..previous_len], key) != .lt) return error.UnsortedRun;
            @memcpy(previous[0..h.key_len], key);
            previous_len = h.key_len;
            const end = 16 + h.key_len + h.value_len;
            for (0..@as(usize, @intCast(count))) |i| {
                if (i != 0) try self.readbackPage(first + i, remaining, &hasher, &page);
                const at = i * pages.payload_size;
                const padding = if (end > at) @min(end - at, pages.payload_size) else 0;
                if (!std.mem.allEqual(u8, page[padding..pages.payload_size], 0)) return error.CorruptPadding;
            }
        }
        return hasher.finalResult();
    }
    /// Consumes only this successfully sealed producer. No caller-supplied
    /// descriptor can mint custody. Reopen continues to use full openRun audit.
    pub fn adoptFinished(self: *Writer, a: Allocator, cache: *pages.Cache, budget: *PinBudget, reservation: PinReservation, physical_nonce: u64) !NativeReadView {
        if (self.failed) return error.WriterFailed;
        if (self.adopted) return error.WriterAdopted;
        const descriptor = self.sealed_manifest orelse return error.WriterUnfinished;
        if (!self.finished or physical_nonce == 0) return error.InvalidRun;
        const shared = try a.create(Shared);
        errdefer a.destroy(shared);
        try budget.activate(self.io, reservation, descriptor.root);
        errdefer budget.release(self.io, descriptor.root);
        const stat = try self.file.stat(self.io);
        if (stat.kind != .file or stat.nlink != 1 or stat.size != descriptor.file_bytes or
            stat.mtime.nanoseconds != self.sealed_mtime or stat.ctime.nanoseconds != self.sealed_ctime) return error.RunChanged;
        shared.* = .{ .allocator = a, .io = self.io, .file = self.file, .descriptor = descriptor, .cache = cache, .budget = budget, .open_nonce = physical_nonce };
        self.adopted = true;
        return .{ .shared = shared };
    }
};

pub const Mutation = struct { key: []const u8, value: ?[]const u8 };
/// Canonical publication owner supplies already-admitted, immutable staged
/// changes. This helper only streams a sorted physical rewrite; it grants no
/// authority, request identity, create/delete precondition or CURRENT selection.
/// Borrowed synchronous predicate; errors abort the unpublished output.
/// The canonical owner uses it to stream expired receipt rows away without a
/// corpus-sized deletion list. Logical data is never filtered by that policy.
pub const RewriteFilter = struct {
    context: *const anyopaque,
    retain: *const fn (*const anyopaque, Entry) anyerror!bool,
};
pub fn rewriteInto(writer: *Writer, source: *const NativeReadView, changes: []const Mutation, key_buffer: []u8, value_buffer: []u8) !void {
    return rewriteFiltered(writer, source, changes, key_buffer, value_buffer, null);
}
pub fn rewriteFiltered(writer: *Writer, source: *const NativeReadView, changes: []const Mutation, key_buffer: []u8, value_buffer: []u8, filter: ?RewriteFilter) !void {
    try validateRewrite(writer, source, changes);
    var iterator = try source.range(.{});
    defer iterator.deinit();
    return rewriteFromCursor(writer, source, &iterator, changes, key_buffer, value_buffer, filter);
}
fn validateRewrite(writer: *const Writer, source: *const NativeReadView, changes: []const Mutation) !void {
    return validateRewriteBounded(writer, source, changes, 20);
}
fn validateRewriteBounded(writer: *const Writer, source: *const NativeReadView, changes: []const Mutation, comptime max_changes: usize) !void {
    // Canonical owner admits data8 after lowering plus fixed receipt/meta3.
    // All physical bytes/table entries remain inside its staging reservation.
    if (changes.len > max_changes) return error.MutationLimit;
    const source_id = source.identity();
    if (!std.mem.eql(u8, &writer.root.store_id, &source_id.store_id) or !std.mem.eql(u8, &writer.root.incarnation, &source_id.incarnation) or writer.root.generation <= source_id.generation) return error.InvalidGeneration;
    for (changes, 0..) |change, i| {
        if (change.key.len == 0 or change.key.len > writer.limits.max_key_bytes) return error.KeyLimit;
        if (change.value) |value| if (value.len > writer.limits.max_value_bytes) return error.ValueLimit;
        if (i != 0 and std.mem.order(u8, changes[i - 1].key, change.key) != .lt) return error.UnsortedMutations;
    }
}
/// Canonical owner supplies a cursor admitted before any private write. This
/// consumes no hidden pin/cursor acquisition and never releases borrowed leases.
pub fn rewriteFromCursor(writer: *Writer, source: *const NativeReadView, iterator: *NativeIterator, changes: []const Mutation, key_buffer: []u8, value_buffer: []u8, filter: ?RewriteFilter) !void {
    return rewriteFromCursorBounded(writer, source, iterator, changes, key_buffer, value_buffer, filter, 20);
}
/// Internal main-only NM2 lowering admits data8 + system4 + history9.
/// This is a physical bound, not request authority or a budget reservation.
pub fn rewriteNm2MainFromCursor(writer: *Writer, source: *const NativeReadView, iterator: *NativeIterator, changes: []const Mutation, key_buffer: []u8, value_buffer: []u8) !void {
    return rewriteFromCursorBounded(writer, source, iterator, changes, key_buffer, value_buffer, null, 21);
}
fn rewriteFromCursorBounded(writer: *Writer, source: *const NativeReadView, iterator: *NativeIterator, changes: []const Mutation, key_buffer: []u8, value_buffer: []u8, filter: ?RewriteFilter, comptime max_changes: usize) !void {
    try validateRewriteBounded(writer, source, changes, max_changes);
    if (!std.meta.eql(iterator.view.identity(), source.identity())) return error.StaleRoot;
    errdefer writer.failed = true;
    var next_change: usize = 0;
    while (try iterator.nextInto(key_buffer, value_buffer, null)) |entry| {
        while (next_change < changes.len and std.mem.order(u8, changes[next_change].key, entry.key) == .lt) : (next_change += 1) {
            const change = changes[next_change];
            if (change.value) |value| try writer.append(.{ .key = change.key, .value = value });
        }
        if (next_change < changes.len and std.mem.eql(u8, changes[next_change].key, entry.key)) {
            const change = changes[next_change];
            if (change.value) |value| try writer.append(.{ .key = change.key, .value = value });
            next_change += 1;
        } else {
            const retain = if (filter) |predicate| try predicate.retain(predicate.context, entry) else true;
            if (retain) try writer.append(entry);
        }
    }
    while (next_change < changes.len) : (next_change += 1) {
        const change = changes[next_change];
        if (change.value) |value| try writer.append(.{ .key = change.key, .value = value });
    }
}
