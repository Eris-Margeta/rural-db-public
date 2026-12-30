//! Bounded validated page copies. Cache bytes never escape as borrowed slices.
const std = @import("std");
pub const page_size = 4096;
pub const payload_size = page_size - 32;
pub const Key = struct { store: [16]u8, incarnation: [16]u8, generation: u64, digest: [32]u8, physical_nonce: u64 = 0, page: u64 };
pub const Counters = struct { hits: u64 = 0, reads: u64 = 0, read_bytes: u64 = 0, attempted_reads: u64 = 0, reserved_read_bytes: u64 = 0, peak_payload_bytes: usize = 0, allocated_bytes: usize = 0 };
/// Shared owner budget covers every actual provider dispatch, including failed
/// reads/writes. Cache hits have no provider-read charge. Admission reservations
/// are reported separately by the canonical owner and never reset this ledger.
pub const ProviderBudget = struct {
    gate: std.Io.Mutex = .init,
    max_reads: u64,
    max_writes: u64,
    read_bytes: u64 = 0,
    write_bytes: u64 = 0,
    read_calls: u64 = 0,
    write_calls: u64 = 0,
    pub fn read(self: *ProviderBudget, io: std.Io, bytes: u64) !void {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        const total = try std.math.add(u64, self.read_bytes, bytes);
        if (total > self.max_reads) return error.ReadBudget;
        self.read_bytes = total;
        self.read_calls += 1;
    }
    pub fn write(self: *ProviderBudget, io: std.Io, bytes: u64) !void {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        const total = try std.math.add(u64, self.write_bytes, bytes);
        if (total > self.max_writes) return error.WriteBudget;
        self.write_bytes = total;
        self.write_calls += 1;
    }
};
const Slot = struct { key: Key = undefined, valid: bool = false, bytes: [page_size]u8 = undefined };
pub const Cache = struct {
    allocator: std.mem.Allocator,
    slots: []Slot,
    next: usize = 0,
    mutex: std.Io.Mutex = .init,
    counters: Counters = .{},
    provider: ?*ProviderBudget = null,
    pub fn init(a: std.mem.Allocator, pages: usize) !Cache {
        if (pages == 0 or pages > 8) return error.InvalidLimits;
        const slots = try a.alloc(Slot, pages);
        for (slots) |*slot| slot.valid = false;
        return .{ .allocator = a, .slots = slots, .counters = .{ .allocated_bytes = slots.len * @sizeOf(Slot) } };
    }
    /// Caller drains every read/root owner before freeing the cache.
    pub fn deinit(self: *Cache) void {
        self.allocator.free(self.slots);
        self.* = undefined;
    }
    /// Page is ignored: invalidate one immutable physical root, not a page.
    pub fn invalidateRoot(self: *Cache, io: std.Io, identity: Key) !void {
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        for (self.slots) |*slot| if (slot.valid and std.mem.eql(u8, &slot.key.store, &identity.store) and
            std.mem.eql(u8, &slot.key.incarnation, &identity.incarnation) and slot.key.generation == identity.generation and
            std.mem.eql(u8, &slot.key.digest, &identity.digest))
        {
            slot.valid = false;
        };
    }
    pub fn copyInto(self: *Cache, io: std.Io, file: std.Io.File, key: Key, out: *[page_size]u8, remaining_reads: *u64) !void {
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        try io.checkCancel();
        for (self.slots) |*slot| if (slot.valid and std.meta.eql(slot.key, key)) {
            out.* = slot.bytes;
            self.counters.hits +|= 1;
            return;
        };
        if (remaining_reads.* < page_size) return error.ReadBudget;
        const offset = std.math.mul(u64, key.page, page_size) catch return error.InvalidOffset;
        if (offset > std.math.maxInt(i64) - page_size) return error.InvalidOffset;
        // Reserve attempted runtime IO before dispatch, including failed reads.
        if (self.provider) |budget| try budget.read(io, page_size);
        remaining_reads.* -= page_size;
        self.counters.attempted_reads +|= 1;
        self.counters.reserved_read_bytes +|= page_size;
        var candidate: [page_size]u8 = undefined;
        if (try file.readPositionalAll(io, &candidate, offset) != page_size) return error.TruncatedPage;
        self.counters.reads +|= 1;
        self.counters.read_bytes +|= page_size;
        try verify(&candidate);
        const slot = &self.slots[self.next];
        slot.* = .{ .key = key, .valid = true, .bytes = candidate };
        self.next = (self.next + 1) % self.slots.len;
        self.counters.peak_payload_bytes = self.slots.len * page_size;
        out.* = candidate;
    }
};
pub fn seal(page: *[page_size]u8) void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(page[0..payload_size], &digest, .{});
    @memcpy(page[payload_size..], &digest);
}
pub fn verify(page: *const [page_size]u8) !void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(page[0..payload_size], &digest, .{});
    if (!std.mem.eql(u8, &digest, page[payload_size..])) return error.CorruptPage;
}
