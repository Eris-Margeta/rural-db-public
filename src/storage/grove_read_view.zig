//! Native retained reads of acknowledged immutable GROVE roots. No C exports.
//! A view is move-only and must be released exactly once; release requires
//! exclusive access. Concurrent operations need distinct caller scratch buffers.
//! Root identity is stable, but redaction is deliberately NOT snapshotted.
const std = @import("std");
pub const arena = @import("arena.zig");
pub const map = @import("grove_map.zig");
pub const Hash = arena.Hash;
pub const Leaf = map.Leaf;
const ReadTree = map.Tree(arena.ReadSource);

pub const Root = struct {
    reader: arena.RetainedReader,
    hash: Hash,

    /// The caller supplies a hash obtained from a completed seal/publication,
    /// never a mutable fork or guessed in-flight address. Preparation pins the
    /// owner before authentication, and unwinds the descriptor/pin on any error.
    /// Root validation is lazy: descendants are authenticated when visited.
    pub fn capture(owner: *arena.Arena, store_id: [16]u8, hash: Hash, scratch: []u8) !Root {
        var result = Root{ .reader = try owner.retainReader(store_id), .hash = hash };
        errdefer result.release();
        _ = try result.len(scratch);
        return result;
    }

    pub fn release(self: *Root) void {
        self.reader.release();
        self.* = undefined;
    }

    fn tree(self: *const Root, source: *arena.ReadSource, allocator: std.mem.Allocator) ReadTree {
        source.* = self.reader.source;
        // Map nodes have a tighter format bound than arbitrary blob payloads.
        source.options.max_blob_bytes = @min(source.options.max_blob_bytes, map.max_node_bytes);
        return .{ .allocator = allocator, .source = source, .root = self.hash };
    }

    /// Returns a value, with no references into scratch or the writer.
    pub fn get(self: *const Root, scratch: []u8, path: []const u8) !?Leaf {
        var buffer = std.heap.FixedBufferAllocator.init(scratch);
        var source: arena.ReadSource = undefined;
        return self.tree(&source, buffer.allocator()).get(path);
    }

    pub fn len(self: *const Root, scratch: []u8) !u64 {
        var buffer = std.heap.FixedBufferAllocator.init(scratch);
        var source: arena.ReadSource = undefined;
        return self.tree(&source, buffer.allocator()).len();
    }

    /// Result entries/names reside in the caller-owned scratch. Reusing scratch
    /// invalidates them; do not call Listing.deinit with another allocator.
    /// OutOfMemory returns no partial listing. This is bounded materialization,
    /// not a streaming relational cursor.
    pub fn list(self: *const Root, scratch: []u8, dir: []const u8) !map.Listing {
        var buffer = std.heap.FixedBufferAllocator.init(scratch);
        var source: arena.ReadSource = undefined;
        return self.tree(&source, buffer.allocator()).list(dir);
    }

    /// Authenticated bytes reside in caller-owned scratch. No bytes escape on
    /// failure. Whole files verify fully; chunk ranges verify each visited group.
    /// A rename to a redaction stub before open refuses Redacted; an already
    /// opened immutable file may finish. Multi-group reads fail as a whole if
    /// any opened group is redacted (no global redaction epoch is promised).
    pub fn blob(self: *const Root, scratch: []u8, hash: Hash, range: ?arena.Range) ![]u8 {
        var buffer = std.heap.FixedBufferAllocator.init(scratch);
        return self.reader.source.get(buffer.allocator(), hash, range);
    }
};

test "flat precedence" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const store_id = [_]u8{7} ** 16;
    var store = try arena.Arena.open(t.allocator, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = store_id });
    defer store.close();

    const empty_root = try store.put(&.{ 0, 0, 0, 0, 0 });
    var scratch: [8192]u8 = undefined;
    var view = try Root.capture(&store, store_id, empty_root, &scratch);
    defer view.release();

    const range = arena.Range{ .start = 1, .end = 4 };
    const control = try store.put("[abc]");
    try t.expect(std.mem.eql(u8, "abc", try view.blob(&scratch, control, range)));

    const payload = "[\n\x1b\"]";
    const hash = try store.putChunked(payload);
    const hex = arena.hexName(hash);
    const flat_path = hex[4..6].* ++ "/".* ++ hex;
    try store.dir.createDirPath(t.io, hex[4..6]);
    // Only the byte outside the selected slice disagrees with the chunk.
    try store.dir.writeFile(t.io, .{ .sub_path = &flat_path, .data = payload[0..4] ++ "!" });
    try t.expectError(error.Corrupt, view.blob(&scratch, hash, range));

    try store.dir.deleteFile(t.io, &flat_path);
    try t.expect(std.mem.eql(u8, payload[1..4], try view.blob(&scratch, hash, range)));
}
