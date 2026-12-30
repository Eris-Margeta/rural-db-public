//! Operational scan codec, memory model and bounded storage-backed source.
//! Rows and cursors follow the accepted R-01 format. Callers serialize access
//! and invalidate the handle generation for mutations outside this source.
const std = @import("std");
const A = std.mem.Allocator;
pub const arena = @import("arena.zig");
pub const receipt_log = @import("receipt_log.zig");

pub const Kind = enum(u32) { cas = 1, nodes = 2, blobs = 3, recovery = 4 };
pub const max_limit = 1024;

fn parseKind(kind: u32) !Kind {
    return switch (kind) {
        1...4 => @enumFromInt(kind),
        else => error.InvalidScan,
    };
}

/// Inject the frozen format module so the test root and the storage caller
/// share one codec module, without requiring a build-file dependency change.
pub fn Scan(comptime format: type) type {
    return struct {
        const Self = @This();
        pub const Row = format.ScanRow;
        pub const Rows = struct {
            items: []Row,
            pub fn deinit(self: Rows, a: A) void {
                for (self.items) |row| row.deinit(a);
                a.free(self.items);
            }
        };
        pub const Page = struct {
            records: []u8,
            count: usize,
            more: bool,
            pub fn deinit(self: Page, a: A) void {
                a.free(self.records);
            }
        };

        fn hash(bytes: []const u8) bool {
            return bytes.len == 34 and (bytes[0] == 0x12 or bytes[0] == 0x1e) and bytes[1] == 0x20;
        }

        fn blobHash(bytes: []const u8) bool {
            return bytes.len == 34 and bytes[0] == 0x1e and bytes[1] == 0x20;
        }

        pub fn validateRow(a: A, kind: Kind, row: Row) !void {
            if (row.key.len == 0 or row.key.len > 512 or row.value.len > format.max_payload + 48) return error.Corrupt;
            switch (kind) {
                .cas => if (!std.unicode.utf8ValidateSlice(row.key) or !hash(row.value)) return error.Corrupt,
                .nodes => {
                    try format.validateNode(row.key);
                    if (row.value.len != 0) return error.Corrupt;
                },
                .blobs => {
                    if (!blobHash(row.key) or row.value.len == 0) return error.Corrupt;
                    switch (row.value[0]) {
                        0 => if (row.value.len != 1) return error.Corrupt,
                        1 => if (!blobHash(row.value[1..]) or std.mem.eql(u8, row.key, row.value[1..])) return error.Corrupt,
                        else => return error.Corrupt,
                    }
                },
                .recovery => {
                    if (row.key.len != 8) return error.Corrupt;
                    const seq = std.mem.readInt(u64, row.key[0..8], .big);
                    _ = try format.proofScanKey(seq);
                    const proof = try format.decodeRecoveryProof(a, row.value);
                    defer proof.deinit(a);
                    const receipt = try std.json.parseFromSlice(std.json.Value, a, proof.receipt, .{});
                    defer receipt.deinit();
                    // The format decoder validates the canonical receipt grammar.
                    if (receipt.value.object.get("seq").?.integer != seq) return error.Corrupt;
                },
            }
        }

        fn appendRow(a: A, kind: Kind, bytes: *std.ArrayList(u8), previous: ?[]const u8, row: Row) !void {
            try validateRow(a, kind, row);
            if (previous) |key| {
                if (std.mem.order(u8, key, row.key) != .lt) return error.Corrupt;
            }
            const encoded = try format.encodeScanRow(a, row);
            defer a.free(encoded);
            try bytes.appendSlice(a, encoded);
        }

        /// Owns the returned buffer; input rows are borrowed. Empty is valid.
        pub fn encodeRows(a: A, kind: Kind, rows: []const Row) ![]u8 {
            if (rows.len > max_limit) return error.InvalidScan;
            var bytes: std.ArrayList(u8) = .empty;
            defer bytes.deinit(a);
            for (rows, 0..) |row, i| {
                try appendRow(a, kind, &bytes, if (i == 0) null else rows[i - 1].key, row);
            }
            return bytes.toOwnedSlice(a);
        }

        /// Deep-owned rows, independent of the input. Rejects truncated framing,
        /// oversized lengths, duplicate/unsorted keys and invalid typed values.
        pub fn decodeRows(a: A, kind: Kind, bytes: []const u8) !Rows {
            var rows: std.ArrayList(Row) = .empty;
            errdefer {
                for (rows.items) |row| row.deinit(a);
                rows.deinit(a);
            }
            var pos: usize = 0;
            while (pos < bytes.len) {
                if (rows.items.len == max_limit or bytes.len - pos < 4) return error.Corrupt;
                const key_len = std.mem.readInt(u32, bytes[pos..][0..4], .little);
                if (key_len == 0 or key_len > 512 or key_len > bytes.len - pos - 4) return error.Corrupt;
                const value_pos = pos + 4 + key_len;
                if (bytes.len - value_pos < 4) return error.Corrupt;
                const value_len = std.mem.readInt(u32, bytes[value_pos..][0..4], .little);
                if (value_len > format.max_payload + 48 or value_len > bytes.len - value_pos - 4) return error.Corrupt;
                const end = value_pos + 4 + value_len;
                const row = try format.decodeScanRow(a, bytes[pos..end]);
                errdefer row.deinit(a);
                try validateRow(a, kind, row);
                if (rows.items.len != 0 and std.mem.order(u8, rows.items[rows.items.len - 1].key, row.key) != .lt) return error.Corrupt;
                try rows.append(a, row);
                pos = end;
            }
            return .{ .items = try rows.toOwnedSlice(a) };
        }

        /// Borrowed storage handles. The engine owner serializes calls and
        /// MUST invalidate after each successful arena/log/CAS mutation (also
        /// checkpoint/repair) before another scan. Tokens are handle-local;
        /// reopen supplies generation 0 with the same persistent byte cursor.
        /// No inventory is cached or reconstructed in this source.
        pub const StorageSource = struct {
            blobs: *arena.Arena,
            log: *receipt_log.Format2(format),
            generation: u64 = 1,

            pub fn invalidate(self: *StorageSource) !void {
                self.generation = std.math.add(u64, self.generation, 1) catch return error.GenerationExhausted;
            }
            pub fn scan(self: *const StorageSource, a: A, kind: u32, after: []const u8, limit: u32, inout_generation: *u64) !Page {
                const k = try parseKind(kind);
                if (limit == 0 or limit > max_limit or after.len > 512) return error.InvalidScan;
                if (inout_generation.* != 0 and inout_generation.* != self.generation) return error.ScanChanged;
                const page = try self.readPage(a, k, after, limit);
                inout_generation.* = self.generation;
                return page;
            }
            fn encodePage(a: A, kind: Kind, page: anytype) !Page {
                if (page.rows.len > max_limit) return error.InvalidScan;
                var bytes: std.ArrayList(u8) = .empty;
                defer bytes.deinit(a);
                for (page.rows, 0..) |row, i| {
                    try appendRow(a, kind, &bytes, if (i == 0) null else page.rows[i - 1].key, .{ .key = row.key, .value = row.value });
                }
                return .{ .records = try bytes.toOwnedSlice(a), .count = page.rows.len, .more = page.more };
            }
            fn readPage(self: *const StorageSource, a: A, kind: Kind, after: []const u8, limit: u32) !Page {
                switch (kind) {
                    .cas, .nodes => {
                        const page = if (kind == .cas) try self.log.scanCas(a, after, limit) else try self.log.scanNodes(a, after, limit);
                        defer page.deinit(a);
                        return encodePage(a, kind, page);
                    },
                    .recovery => {
                        // A cursor may be any byte string. Pad short prefixes
                        // with zero, then seek inclusively at that numeric key.
                        // Exact/long cursors exclude their first 8-byte key.
                        var key: [8]u8 = .{0} ** 8;
                        @memcpy(key[0..@min(after.len, 8)], after[0..@min(after.len, 8)]);
                        var seq = std.mem.readInt(u64, &key, .big);
                        if (after.len < 8 and seq != 0) seq -= 1;
                        const page = try self.log.recoveryProofs(a, seq, limit);
                        defer page.deinit(a);
                        return encodePage(a, kind, page);
                    },
                    .blobs => {
                        try self.log.requireServing();
                        const page = try self.blobs.inventory(a, after, limit);
                        defer page.deinit(a);
                        // Encode one borrowed address/link at a time. Retain
                        // only the bounded inventory page and output buffer.
                        var bytes: std.ArrayList(u8) = .empty;
                        defer bytes.deinit(a);
                        // Eight framing bytes, a 34-byte address and at most
                        // 35 value bytes. Reserve once to avoid overlapping
                        // old/new output allocations while growing a page.
                        try bytes.ensureTotalCapacityPrecise(a, page.addresses.len * (8 + 34 + 35));
                        for (page.addresses, 0..) |*address, i| {
                            var value: [35]u8 = undefined;
                            const value_len: usize = if (try self.blobs.redactionLink(address.*)) |target| blk: {
                                value[0] = 1;
                                value[1..].* = target;
                                break :blk 35;
                            } else blk: {
                                value[0] = 0;
                                break :blk 1;
                            };
                            try appendRow(a, kind, &bytes, if (i == 0) null else &page.addresses[i - 1], .{ .key = address, .value = value[0..value_len] });
                        }
                        return .{ .records = try bytes.toOwnedSlice(a), .count = page.addresses.len, .more = page.more };
                    },
                }
            }
        };

        pub const Source = struct {
            allocator: A,
            entries: [4]std.ArrayList(Row) = [_]std.ArrayList(Row){.empty} ** 4,
            generation: u64 = 1,

            pub fn init(a: A) Source {
                return .{ .allocator = a };
            }
            pub fn deinit(self: *Source) void {
                for (&self.entries) |*rows| {
                    for (rows.items) |row| row.deinit(self.allocator);
                    rows.deinit(self.allocator);
                }
                self.* = undefined;
            }
            fn lowerBound(rows: []const Row, key: []const u8) usize {
                var low: usize = 0;
                var high = rows.len;
                while (low < high) {
                    const mid = low + (high - low) / 2;
                    if (std.mem.order(u8, rows[mid].key, key) == .lt) low = mid + 1 else high = mid;
                }
                return low;
            }
            fn nextGeneration(self: *const Source) !u64 {
                return std.math.add(u64, self.generation, 1) catch error.GenerationExhausted;
            }
            /// Call on any successful handle mutation outside these tables.
            /// Never wraps through reserved generation 0 or reuses an old token.
            pub fn invalidate(self: *Source) !void {
                self.generation = try self.nextGeneration();
            }
            /// Copy and validate before publishing; failed writes leave both the
            /// rows and generation unchanged. An identical put is a no-op.
            pub fn put(self: *Source, kind: u32, row: Row) !void {
                const k = try parseKind(kind);
                try Self.validateRow(self.allocator, k, row);
                const rows = &self.entries[kind - 1];
                const i = lowerBound(rows.items, row.key);
                const exists = i < rows.items.len and std.mem.eql(u8, rows.items[i].key, row.key);
                if (exists and std.mem.eql(u8, rows.items[i].value, row.value)) return;
                const next = try self.nextGeneration();
                const key = try self.allocator.dupe(u8, row.key);
                errdefer self.allocator.free(key);
                const value = try self.allocator.dupe(u8, row.value);
                errdefer self.allocator.free(value);
                const owned = Row{ .key = key, .value = value };
                if (exists) {
                    rows.items[i].deinit(self.allocator);
                    rows.items[i] = owned;
                } else try rows.insert(self.allocator, i, owned);
                self.generation = next;
            }
            pub fn remove(self: *Source, kind: u32, key: []const u8) !bool {
                _ = try parseKind(kind);
                const rows = &self.entries[kind - 1];
                const i = lowerBound(rows.items, key);
                if (i == rows.items.len or !std.mem.eql(u8, rows.items[i].key, key)) return false;
                const next = try self.nextGeneration();
                rows.orderedRemove(i).deinit(self.allocator);
                self.generation = next;
                return true;
            }
            /// after is an arbitrary unsigned-byte lower bound (empty starts).
            /// No output or generation update occurs on refusal, including OOM.
            /// Generation is handle-local, shared across kinds, not persistent.
            pub fn scan(self: *const Source, a: A, kind: u32, after: []const u8, limit: u32, inout_generation: *u64) !Page {
                const k = try parseKind(kind);
                if (limit == 0 or limit > max_limit or after.len > 512) return error.InvalidScan;
                if (inout_generation.* != 0 and inout_generation.* != self.generation) return error.ScanChanged;
                const rows = self.entries[kind - 1].items;
                var start = lowerBound(rows, after);
                if (start < rows.len and std.mem.eql(u8, rows[start].key, after)) start += 1;
                const count = @min(@as(usize, limit), rows.len - start);
                const end = start + count;
                const records = try Self.encodeRows(a, k, rows[start..end]);
                inout_generation.* = self.generation;
                return .{ .records = records, .count = count, .more = end < rows.len };
            }
        };
    };
}
