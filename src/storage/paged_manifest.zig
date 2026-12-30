//! Fixed bounded root descriptor codec. native_backend.zig does selection and publication, not this codec.
const std = @import("std");
const cache = @import("paged_cache.zig");
pub const encoded_size = 256;
pub const magic = "RURALPM1";
pub const format_version: u32 = 1;
pub const Limits = struct {
    max_key_bytes: u32 = 256,
    max_value_bytes: u32 = 8192,
    max_records: u64 = 100_000,
    max_file_bytes: u64 = 16 * 1024 * 1024,
    max_read_bytes: u64 = 64 * 1024 * 1024,
    max_write_bytes: u64 = 16 * 1024 * 1024,
    pub fn validate(self: Limits) !void {
        if (self.max_key_bytes == 0 or self.max_key_bytes > cache.payload_size - 16 or self.max_value_bytes == 0 or self.max_value_bytes > 8 * 1024 * 1024 or
            self.max_records == 0 or self.max_file_bytes < cache.page_size or self.max_file_bytes > std.math.maxInt(i64) or self.max_read_bytes < cache.page_size or self.max_write_bytes < cache.page_size) return error.InvalidLimits;
    }
    pub fn admit(self: Limits, trusted: Limits) !void {
        try self.validate();
        try trusted.validate();
        if (self.max_key_bytes > trusted.max_key_bytes or self.max_value_bytes > trusted.max_value_bytes or
            self.max_records > trusted.max_records or self.max_file_bytes > trusted.max_file_bytes or
            self.max_read_bytes > trusted.max_read_bytes or self.max_write_bytes > trusted.max_write_bytes) return error.ProfileLimit;
    }
    pub fn slotPages(self: Limits) !u64 {
        try self.validate();
        const bytes = try std.math.add(u64, 16 + @as(u64, self.max_key_bytes), self.max_value_bytes);
        return (bytes + cache.payload_size - 1) / cache.payload_size;
    }
};
pub const RootId = struct {
    store_id: [16]u8,
    incarnation: [16]u8,
    generation: u64,
    digest: [32]u8,
    branch_id: u64,
    head: u64,
    sequence: u64,
    receipt_epoch: u64,
    receipt_floor: u64,
    receipt_sequence_floor: u64 = 1,
};
pub const Manifest = struct {
    root: RootId,
    records: u64,
    file_bytes: u64,
    limits: Limits,
    pub fn validate(self: Manifest) !void {
        try self.limits.validate();
        if (std.mem.allEqual(u8, &self.root.store_id, 0) or std.mem.allEqual(u8, &self.root.incarnation, 0) or
            self.root.generation == 0 or self.root.branch_id == 0 or self.root.receipt_floor == 0 or
            self.root.receipt_floor > self.root.receipt_epoch or self.root.receipt_sequence_floor == 0 or
            (self.root.receipt_sequence_floor > self.root.sequence and (self.root.sequence == std.math.maxInt(u64) or self.root.receipt_sequence_floor != self.root.sequence + 1)) or self.root.head > self.root.sequence or self.records > self.limits.max_records) return error.InvalidManifest;
        const slots = try std.math.mul(u64, self.records, try self.limits.slotPages());
        const expected = try std.math.mul(u64, try std.math.add(u64, slots, 1), cache.page_size);
        if (expected != self.file_bytes or expected > self.limits.max_file_bytes) return error.InvalidManifest;
    }
};
pub fn encode(m: Manifest) ![encoded_size]u8 {
    try m.validate();
    var b: [encoded_size]u8 = @splat(0);
    @memcpy(b[0..8], magic);
    std.mem.writeInt(u32, b[8..12], format_version, .little);
    std.mem.writeInt(u32, b[12..16], cache.page_size, .little);
    @memcpy(b[16..32], &m.root.store_id);
    @memcpy(b[32..48], &m.root.incarnation);
    const values = [_]u64{ m.root.generation, m.root.branch_id, m.root.head, m.root.sequence, m.root.receipt_epoch, m.root.receipt_floor, m.records, m.file_bytes };
    inline for (0..values.len) |i| std.mem.writeInt(u64, b[48 + i * 8 .. 56 + i * 8], values[i], .little);
    @memcpy(b[112..144], &m.root.digest);
    std.mem.writeInt(u32, b[144..148], m.limits.max_key_bytes, .little);
    std.mem.writeInt(u32, b[148..152], m.limits.max_value_bytes, .little);
    std.mem.writeInt(u64, b[152..160], m.limits.max_records, .little);
    std.mem.writeInt(u64, b[160..168], m.limits.max_file_bytes, .little);
    std.mem.writeInt(u64, b[168..176], m.limits.max_read_bytes, .little);
    std.mem.writeInt(u64, b[176..184], m.limits.max_write_bytes, .little);
    std.mem.writeInt(u64, b[184..192], m.root.receipt_sequence_floor, .little);
    std.crypto.hash.sha2.Sha256.hash(b[0..224], b[224..256], .{});
    return b;
}
pub fn decode(b: *const [encoded_size]u8) !Manifest {
    if (!std.mem.eql(u8, b[0..8], magic) or std.mem.readInt(u32, b[8..12], .little) != format_version or
        std.mem.readInt(u32, b[12..16], .little) != cache.page_size) return error.UnsupportedFormat;
    if (!std.mem.allEqual(u8, b[192..224], 0)) return error.InvalidManifest;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(b[0..224], &digest, .{});
    if (!std.mem.eql(u8, &digest, b[224..256])) return error.InvalidManifest;
    const m: Manifest = .{ .root = .{ .store_id = b[16..32].*, .incarnation = b[32..48].*, .generation = std.mem.readInt(u64, b[48..56], .little), .branch_id = std.mem.readInt(u64, b[56..64], .little), .head = std.mem.readInt(u64, b[64..72], .little), .sequence = std.mem.readInt(u64, b[72..80], .little), .receipt_epoch = std.mem.readInt(u64, b[80..88], .little), .receipt_floor = std.mem.readInt(u64, b[88..96], .little), .digest = b[112..144].*, .receipt_sequence_floor = std.mem.readInt(u64, b[184..192], .little) }, .records = std.mem.readInt(u64, b[96..104], .little), .file_bytes = std.mem.readInt(u64, b[104..112], .little), .limits = .{ .max_key_bytes = std.mem.readInt(u32, b[144..148], .little), .max_value_bytes = std.mem.readInt(u32, b[148..152], .little), .max_records = std.mem.readInt(u64, b[152..160], .little), .max_file_bytes = std.mem.readInt(u64, b[160..168], .little), .max_read_bytes = std.mem.readInt(u64, b[168..176], .little), .max_write_bytes = std.mem.readInt(u64, b[176..184], .little) } };
    try m.validate();
    return m;
}
