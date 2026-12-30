//! Canopy CV-07: the BlobPort of ports.zig bound to the grove arena (src/storage/arena.zig)
//! (master spec chapter 21 section 5 "Blobs are arena blobs, chunked kind when above 64 KiB",
//! section 7.8; chapter 03 section 4).
//!
//! - put: a blob of at most `chunk_threshold` (64 KiB) bytes goes through `Arena.put`
//!   (src/storage/arena.zig:470), a larger one through `Arena.putChunked` (:249). Both write and
//!   sync before returning (Options.sync, :20) and give the same BLAKE3 multihash address for the
//!   same bytes (chapter 03 section 4 test 6). The address is returned as the RF-109 36-byte slot.
//! - get: `Arena.get` (:837) with an optional range; it verifies the bytes against the address
//!   (whole file: BLAKE3; chunked: Bao slice).
//! - has: `Arena.has` (:436).
//!
//! The arena is opened lazily on the first call (`Arena.open`, :103), so a store that never
//! stores or reads a blob creates no directory, opens no file and allocates nothing
//! (VEC-1 section 8 item 4). The binding is not thread-safe: the store is its only caller and it is
//! serial.
const std = @import("std");
const ports = @import("ports.zig");
pub const arena_mod = @import("../../../storage/arena.zig");
pub const fault_io = @import("../../../storage/grove_fault_io.zig");

/// Blobs above this size are stored chunked (VEC-1 section 5; chapter 03 section 4).
pub const chunk_threshold: usize = 64 * 1024;

/// BLAKE3 multihash header of every arena address (`1E 20`, chapter 02 section 2 item 3).
pub const blake3_code: u8 = 0x1e;

pub const ArenaBlob = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    parent: std.Io.Dir,
    /// Arena directory name under `parent`; borrowed, must outlive the binding.
    name: []const u8,
    options: arena_mod.Options,
    arena: ?arena_mod.Arena = null,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, name: []const u8, options: arena_mod.Options) ArenaBlob {
        return .{ .allocator = allocator, .io = io, .parent = parent, .name = name, .options = options };
    }

    pub fn deinit(self: *ArenaBlob) void {
        if (self.arena) |*a| a.close();
        self.arena = null;
    }

    /// True once the arena has been opened (first put/get/has).
    pub fn isOpen(self: *const ArenaBlob) bool {
        return self.arena != null;
    }

    /// The opened arena (opening it now if needed). Tests attach fault hooks through it.
    pub fn handle(self: *ArenaBlob) ports.BlobError!*arena_mod.Arena {
        if (self.arena == null) {
            self.arena = arena_mod.Arena.open(self.allocator, self.io, self.parent, self.name, self.options) catch |err| return mapError(err);
        }
        return &self.arena.?;
    }

    pub fn port(self: *ArenaBlob) ports.BlobPort {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable: ports.BlobPort.VTable = .{ .put = putFn, .get = getFn, .has = hasFn };

    fn fromCtx(ctx: *anyopaque) *ArenaBlob {
        return @ptrCast(@alignCast(ctx));
    }

    fn putFn(ctx: *anyopaque, bytes: []const u8) ports.BlobError!ports.Addr {
        const self = fromCtx(ctx);
        const a = try self.handle();
        const hash = (if (bytes.len > chunk_threshold) a.putChunked(bytes) else a.put(bytes)) catch |err| return mapError(err);
        return ports.addrFromHash34(hash);
    }

    fn getFn(ctx: *anyopaque, allocator: std.mem.Allocator, addr: ports.Addr, range: ?ports.Range) ports.BlobError![]u8 {
        const self = fromCtx(ctx);
        const hash = try arenaHash(addr);
        const a = try self.handle();
        const r: ?arena_mod.Range = if (range) |x| .{ .start = x.start, .end = x.end } else null;
        return a.get(allocator, hash, r) catch |err| return mapError(err);
    }

    fn hasFn(ctx: *anyopaque, addr: ports.Addr) ports.BlobError!bool {
        const self = fromCtx(ctx);
        const hash = try arenaHash(addr);
        const a = try self.handle();
        return a.has(hash) catch |err| return mapError(err);
    }
};

/// The arena multihash inside an RF-109 slot; only BLAKE3 (`1E 20`) addresses are arena blobs.
pub fn arenaHash(addr: ports.Addr) ports.BlobError!arena_mod.Hash {
    const h = ports.hash34FromAddr(addr) orelse return error.InvalidAddress;
    if (h[0] != blake3_code) return error.InvalidAddress;
    return h;
}

/// Every arena/chunk-store failure becomes exactly one typed BlobError.
pub fn mapError(err: anyerror) ports.BlobError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.FileNotFound, error.NotFound => error.NotFound,
        error.Corrupt => error.Corrupt,
        error.InvalidRange => error.InvalidRange,
        error.BlobTooLarge => error.BlobTooLarge,
        error.Redacted => error.Redacted,
        error.NoSpaceLeft => error.NoSpaceLeft,
        else => error.InputOutput,
    };
}
