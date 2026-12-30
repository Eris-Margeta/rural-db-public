//! Canopy CV-07: the two narrow storage ports of the vector store (master spec chapter 21 section
//! 7.8; publication and replay rules section 5.8 and section 7.1, 7.2, 7.6; RF-184).
//!
//! The store (store.zig) talks only to these two interfaces:
//!   - BlobPort: put bytes -> 36-byte RF-109 `addr` slot (chapter 02 section 2), ranged get by
//!     address, has. A blob is immutable and content-addressed; `put` returns only once the blob
//!     is durable (written and synced), so a manifest naming it may be published afterwards.
//!   - PublishPort: publish one record set atomically with a commit, and replay the committed state
//!     at open. Every publication gets one log sequence `seq` (u64 >= 1, strictly rising), returned
//!     by `publish` and given again at replay (VEC-1 section 5.8). A publication carries an ordered
//!     set of tail records (`rural.canopy.vector-tail/1`) and/or the new current manifest
//!     (`rural.canopy.vector-manifest/1`); both become visible together or not at all, and
//!     `publish` returns only after the durable cut the binding reports (chapter 05 section 1).
//!     At most one manifest is current: the one in the publication with the highest `seq` that
//!     carries one.
//!
//! Bindings: port_arena.zig binds BlobPort to src/storage/arena.zig. The real PublishPort binding
//! is the commit path of the prototype service (CV-08); the only
//! PublishPort here is the test double in store_test.zig.
//!
//! Pure interface file: imports std only; no IO, no allocation.
const std = @import("std");

/// RF-109 `addr` slot: `code u8 || len u8 || digest[34]` zero-padded (chapter 02 section 2).
pub const addr_bytes: usize = 36;
pub const Addr = [addr_bytes]u8;

/// A byte range `[start, end)` of a blob; `end` past the blob is clamped by the binding.
pub const Range = struct { start: u64, end: u64 };

/// Typed blob refusals. A binding maps every lower-level failure onto exactly one of these.
pub const BlobError = error{
    OutOfMemory,
    /// No blob with this address is stored.
    NotFound,
    /// The stored bytes do not hash to the address (or a chunk proof failed).
    Corrupt,
    /// `range.start` past the end of the blob.
    InvalidRange,
    /// The address slot is malformed or not of a code this binding stores.
    InvalidAddress,
    /// The blob exceeds the binding's size limit.
    BlobTooLarge,
    /// The blob was redacted (chapter 03 section 4.10).
    Redacted,
    /// The device is full.
    NoSpaceLeft,
    /// Any other I/O failure.
    InputOutput,
};

pub const BlobPort = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Store `bytes` durably and return its address. Idempotent: the same bytes give the same
        /// address and store nothing new.
        put: *const fn (ctx: *anyopaque, bytes: []const u8) BlobError!Addr,
        /// The bytes of `range` (whole blob when null), verified against the address; caller owns
        /// the returned slice (allocated with `allocator`).
        get: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, addr: Addr, range: ?Range) BlobError![]u8,
        has: *const fn (ctx: *anyopaque, addr: Addr) BlobError!bool,
    };

    pub fn put(self: BlobPort, bytes: []const u8) BlobError!Addr {
        return self.vtable.put(self.ctx, bytes);
    }
    pub fn get(self: BlobPort, allocator: std.mem.Allocator, addr: Addr, range: ?Range) BlobError![]u8 {
        return self.vtable.get(self.ctx, allocator, addr, range);
    }
    pub fn has(self: BlobPort, addr: Addr) BlobError!bool {
        return self.vtable.has(self.ctx, addr);
    }
};

/// Typed publish refusals. A refused publish committed nothing.
pub const PublishError = error{
    OutOfMemory,
    NoSpaceLeft,
    InputOutput,
    /// The committed state read at replay is not a well-formed publication log.
    Corrupt,
};

/// One record set committed atomically.
pub const Publication = struct {
    /// Encoded `rural.canopy.vector-tail/1` records in order (pairwise distinct ids); may be empty.
    tail: []const []const u8 = &.{},
    /// Encoded `rural.canopy.vector-manifest/1` record that becomes current in the same commit.
    manifest: ?[]const u8 = null,
};

/// Receives the committed state at open, in this order: `manifest` at most once (the current one),
/// then `publication` once per committed publication that carries tail records, ascending `seq`.
/// Slices are borrowed for the duration of the call only.
pub const ReplayVisitor = struct {
    ctx: *anyopaque,
    manifest: *const fn (ctx: *anyopaque, bytes: []const u8) anyerror!void,
    publication: *const fn (ctx: *anyopaque, seq: u64, tail: []const []const u8) anyerror!void,
};

pub const PublishPort = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Commit `p` atomically and durably; returns its `seq`. At least one of `p.tail` and
        /// `p.manifest` is non-empty.
        publish: *const fn (ctx: *anyopaque, p: Publication) PublishError!u64,
        /// Replay the committed state into `visitor`. A visitor error stops the replay and is
        /// returned unchanged.
        replay: *const fn (ctx: *anyopaque, visitor: ReplayVisitor) anyerror!void,
    };

    pub fn publish(self: PublishPort, p: Publication) PublishError!u64 {
        std.debug.assert(p.tail.len > 0 or p.manifest != null);
        return self.vtable.publish(self.ctx, p);
    }
    pub fn replay(self: PublishPort, visitor: ReplayVisitor) anyerror!void {
        return self.vtable.replay(self.ctx, visitor);
    }
};

/// RF-109 slot of a 34-byte grove/arena multihash: the same bytes plus two zero pad bytes
/// (chapter 02 section 2 item 3).
pub fn addrFromHash34(hash: [34]u8) Addr {
    return hash ++ [2]u8{ 0, 0 };
}

/// The 34-byte multihash inside an RF-109 slot whose digest fits 34 bytes with the
/// `code, len` header of a 32-byte multihash (`len == 32`, zero padding); null otherwise.
pub fn hash34FromAddr(addr: Addr) ?[34]u8 {
    if (addr[0] == 0 or addr[1] != 32) return null;
    if (addr[34] != 0 or addr[35] != 0) return null;
    return addr[0..34].*;
}
