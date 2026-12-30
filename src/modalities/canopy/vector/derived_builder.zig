//! Canopy CV-14, the q8 part: build, publish and find again the C-Q8 table of one sealed segment
//! (master spec chapter 21 sections 5.3, 5.4, 7.3, 7.6, 8, 16; RF-176, RF-181, RF-184).
//!
//! A derived table is a cache of a computable fact. Losing one, or finding a wrong one, costs time and
//! never an answer or a row, so nothing here can fail a store call: every failure is an outcome.
//!
//! Order of one build (`run`; a record is never visible before its blob is safe):
//!   1. build the table from the decoded truth segment (q8.zig; same bytes at any thread count);
//!   2. BlobPort.put: returns only once the blob is durable (written and synced);
//!   3. BlobPort.get of the whole blob, byte comparison with step 1, strict decode;
//!   4. CatalogPort.publish of the `rural.canopy.vector-derived/1` record (derived_catalog.zig).
//! A crash before 4 leaves an unreferenced blob. The next build produces the same bytes, hence the
//! same address, and adopts it. Nothing is ever deleted here (the retention sweep is CV-12).
//!
//! Why a port of its own: a `Publication` (ports.zig) carries tail records and a manifest, nothing
//! else. A catalogue record sent as a tail record would make a reader that expects section 5.8 there
//! refuse the store. Kept apart, the truth log stays byte for byte what it is without tables, and a
//! failed catalogue commit cannot touch the write path. A binding must keep the records where a
//! reader of the truth log does not meet them.
//!
//! Threads: `run` reads only immutable segment bytes and the two ports of `Config`; it may run on any
//! thread if the allocator and those ports may be used there. port_arena.zig is not thread-safe: give
//! the builder its own ArenaBlob over the same directory when it runs beside the store.
//!
//! Size: one table per segment, dims + 8 bytes per row (dims + 16 for squared_l2), plus 2 bytes per
//! part and 109 bytes. While it is built, a second copy is held for the read-back comparison.
//!
//! Open (later slices): bits, graph, and the residency plan of section 8. Every usable q8 table is
//! resident for as long as its segment is.
const std = @import("std");
const ports = @import("ports.zig");
const ts = @import("truth_segment.zig");
pub const q8 = @import("q8.zig");
pub const catalog = @import("derived_catalog.zig");
const Allocator = std.mem.Allocator;

/// Receives committed catalogue records in commit order; the slice is borrowed for the call.
pub const CatalogVisitor = struct {
    ctx: *anyopaque,
    record: *const fn (ctx: *anyopaque, bytes: []const u8) anyerror!void,
};

/// Where catalogue records live. The key of a record is (definition_id, truth_digest, component); the
/// last committed record of a key counts. A binding may drop the ones it replaces.
pub const CatalogPort = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Commit one encoded record durably. A refused publish may leave the record committed or
        /// not; both are safe, because its blob was durable before.
        publish: *const fn (ctx: *anyopaque, record: []const u8) ports.PublishError!void,
        replay: *const fn (ctx: *anyopaque, visitor: CatalogVisitor) anyerror!void,
    };

    pub fn publish(self: CatalogPort, record: []const u8) ports.PublishError!void {
        return self.vtable.publish(self.ctx, record);
    }
    pub fn replay(self: CatalogPort, visitor: CatalogVisitor) anyerror!void {
        return self.vtable.replay(self.ctx, visitor);
    }
};

pub const Config = struct {
    /// Metric of the space descriptor (it fixes the row statistics of the table).
    metric: q8.Metric,
    /// Build threads (>= 1); the bytes do not depend on it.
    threads: usize,
    blob: ports.BlobPort,
    catalog: CatalogPort,
};

/// An owned, strictly decoded table; `view` borrows `bytes`.
pub const Table = struct {
    bytes: []u8,
    view: q8.Blob,

    pub fn deinit(self: Table, allocator: Allocator) void {
        allocator.free(self.bytes);
    }
};

/// What became of one build.
pub const Outcome = union(enum) {
    /// Durable, read back and catalogued.
    stored: struct { table: Table, record: catalog.Record },
    /// The catalogue already names exactly these bytes, but the blob port could not store them again
    /// (the arena keeps a damaged chunked blob). Usable now, built again after the next open.
    memory_only: Table,
    /// This segment has no table under this metric (for example a zero row under cosine).
    refused: q8.Error,
    /// A failure of memory or a port; a later attempt may succeed.
    failed: (Allocator.Error || ports.BlobError || ports.PublishError),
};

/// True when `view` is a table of exactly this segment under this metric.
pub fn matches(view: q8.Blob, segment: ts.Segment, metric: q8.Metric) bool {
    return std.mem.eql(u8, &view.truth_digest, &segment.digest) and view.metric == metric and
        view.dims == segment.dims and view.row_count == segment.row_count and view.part_count == segment.part_count;
}

/// Build the table of `segment` in memory.
pub fn build(allocator: Allocator, segment: ts.Segment, metric: q8.Metric, threads: usize) (Allocator.Error || q8.Error)!Table {
    const len = try q8.encodedLen(metric, segment.dims, segment.row_count, segment.part_count);
    const bytes = try allocator.alloc(u8, len);
    errdefer allocator.free(bytes);
    _ = q8.buildFromSegmentParallel(segment, metric, bytes, threads) catch |err| switch (err) {
        // The machine has no thread to spare: the same bytes, only later.
        error.ThreadSpawnFailed => try q8.buildFromSegment(segment, metric, bytes),
        else => return err,
    };
    return .{ .bytes = bytes, .view = try q8.decode(bytes) };
}

/// Build, store and catalogue the table of `segment` (order: file comment). `known` is the committed
/// catalogue record of this segment, if there is one; an equal record is not published twice.
pub fn run(allocator: Allocator, config: Config, definition_id: catalog.DefinitionId, segment: ts.Segment, known: ?catalog.Record) Outcome {
    const built = build(allocator, segment, config.metric, config.threads) catch |err| return switch (err) {
        error.OutOfMemory => .{ .failed = error.OutOfMemory },
        else => |e| .{ .refused = e },
    };
    const stored = store(allocator, config.blob, built) catch |err| {
        if (known) |k| if (std.mem.eql(u8, &k.blob_digest, &built.view.digest)) return .{ .memory_only = built };
        built.deinit(allocator);
        return .{ .failed = err };
    };
    built.deinit(allocator);
    const record: catalog.Record = .{ .truth_digest = segment.digest, .definition_id = definition_id, .component = .q8, .blob_addr = stored.addr, .blob_digest = stored.table.view.digest };
    if (known == null or !catalog.eql(known.?, record)) {
        publish(config.catalog, record) catch |err| {
            stored.table.deinit(allocator);
            return .{ .failed = err };
        };
    }
    return .{ .stored = .{ .table = stored.table, .record = record } };
}

const Stored = struct { addr: ports.Addr, table: Table };

/// Steps 2 and 3. The returned table is the copy that was read back.
fn store(allocator: Allocator, blob: ports.BlobPort, built: Table) ports.BlobError!Stored {
    const addr = try blob.put(built.bytes);
    const back = try blob.get(allocator, addr, null);
    errdefer allocator.free(back);
    if (!std.mem.eql(u8, back, built.bytes)) return error.Corrupt;
    const view = q8.decode(back) catch return error.Corrupt;
    return .{ .addr = addr, .table = .{ .bytes = back, .view = view } };
}

fn publish(port: CatalogPort, record: catalog.Record) ports.PublishError!void {
    var buf: [catalog.encoded_bytes]u8 = undefined;
    const bytes = catalog.encode(record, &buf) catch return error.Corrupt;
    return port.publish(bytes);
}

pub const LoadError = error{
    /// The blob is not there.
    Missing,
    /// The blob is there but its bytes are not the catalogued ones, or not a strict C-Q8 table.
    Damaged,
    /// A sound table of something else (another truth digest, metric or shape).
    Foreign,
    /// Memory or the device failed; nothing is known about the blob.
    Unreadable,
};

/// Read the table that `record` names and accept it only if it is the table of `segment`.
pub fn load(allocator: Allocator, blob: ports.BlobPort, record: catalog.Record, segment: ts.Segment, metric: q8.Metric) LoadError!Table {
    const bytes = blob.get(allocator, record.blob_addr, null) catch |err| return switch (err) {
        error.NotFound => error.Missing,
        error.Corrupt, error.InvalidAddress, error.InvalidRange, error.BlobTooLarge, error.Redacted => error.Damaged,
        error.OutOfMemory, error.NoSpaceLeft, error.InputOutput => error.Unreadable,
    };
    errdefer allocator.free(bytes);
    const view = q8.decode(bytes) catch return error.Damaged;
    if (!matches(view, segment, metric)) return error.Foreign;
    if (!std.mem.eql(u8, &view.digest, &record.blob_digest)) return error.Damaged;
    return .{ .bytes = bytes, .view = view };
}
