//! Caller-owned scalar index views, audited from one immutable branch root.
//! Durable index bytes alone are not a completeness proof.
const std = @import("std");
const state = @import("../engine/state.zig");
const read = @import("../engine/read_view.zig");
const native = @import("../storage/paged_store.zig");
const document = @import("document.zig");
const schema = @import("schema.zig");
const catalog = @import("catalog.zig");
const wire = @import("../product/wire.zig");

/// Admission-only actual work. Callers keep query/maintenance totals separate.
/// Counters are observations, never permission or a resource reservation.
pub const AuditWork = struct {
    map_visits: usize = 0,
    document_visits: usize = 0,
    document_decodes: usize = 0,
    derived_visits: usize = 0,
    schema_loads: usize = 0,
    input_key_bytes: usize = 0,
    input_value_bytes: usize = 0,
};
/// Logical lookup work; allocator calls/peak bytes require a whole-call counting
/// allocator. Map navigation internals and native page IO are distinct owners.
pub const LookupWork = struct {
    definition_fields_visited: usize = 0,
    index_seeks: usize = 0,
    index_entries: usize = 0,
    document_gets: usize = 0,
    input_key_bytes: usize = 0,
    input_value_bytes: usize = 0,
    key_codec_bytes: usize = 0,
};
fn observeLookupEntry(work: ?*LookupWork, key: []const u8, value: []const u8) void {
    if (work) |w| {
        w.input_key_bytes +|= key.len;
        w.input_value_bytes +|= value.len;
    }
}
fn observeEntry(work: ?*AuditWork, key: []const u8, value: []const u8) void {
    if (work) |w| {
        w.input_key_bytes +|= key.len;
        w.input_value_bytes +|= value.len;
    }
}

fn observeAuditedEntry(work: ?*AuditWork, key: []const u8, value: []const u8, limits: Limits) !void {
    observeEntry(work, key, value);
    if (limits.max_audited_key_bytes) |cap| {
        const actual = work orelse return error.AuditWorkRequired;
        if (actual.input_key_bytes > cap) return error.LimitExceeded;
    }
}
fn mergeAudit(target: ?*AuditWork, source: AuditWork) void {
    if (target) |out| inline for (std.meta.fields(AuditWork)) |field| {
        @field(out.*, field.name) +|= @field(source, field.name);
    };
}

pub const version: u8 = 2;
pub const namespace = "__rural/index-v2/";
pub const generation_namespace = "__rural/index-generation/1/";
pub const Limits = struct {
    max_visited: usize = 100_000,
    /// Total document records in the complete audit, including other collections.
    max_documents: ?usize = null,
    /// Complete observed admission key work, independent of retained key quota.
    max_audited_key_bytes: ?usize = null,
    max_entries: usize = 100_000,
    max_key_bytes: usize = 4 * 1024 * 1024,
};

fn appendComponent(out: *std.array_list.Managed(u8), bytes: []const u8) !void {
    for (bytes) |byte| {
        if (byte == 0) {
            try out.appendSlice(&.{ 0, 255 });
        } else try out.append(byte);
    }
    try out.appendSlice(&.{ 0, 0 });
}

fn componentLen(bytes: []const u8) !usize {
    var size = std.math.add(usize, bytes.len, 2) catch return error.OutOfMemory;
    for (bytes) |byte| if (byte == 0) {
        size = std.math.add(usize, size, 1) catch return error.OutOfMemory;
    };
    return size;
}

fn scalarLen(value: std.json.Value) !usize {
    return switch (value) {
        .null, .bool => 1,
        .integer, .number_string => 9,
        .string => |bytes| std.math.add(usize, 1, try componentLen(bytes)) catch error.OutOfMemory,
        else => error.UnsupportedScalar,
    };
}

fn appendScalar(out: *std.array_list.Managed(u8), value: std.json.Value) !void {
    switch (value) {
        .null => try out.append(0x10),
        .bool => |v| try out.append(if (v) 0x21 else 0x20),
        .integer, .number_string => {
            try out.append(0x30);
            const signed = try schema.integerValue(value);
            const sortable: u64 = @as(u64, @bitCast(signed)) ^ (@as(u64, 1) << 63);
            for (0..8) |i| try out.append(@truncate(sortable >> @as(u6, @intCast((7 - i) * 8))));
        },
        .string => |bytes| {
            try out.append(0x40);
            try appendComponent(out, bytes);
        },
        else => return error.UnsupportedScalar,
    }
}

/// Scalar order is null, false, true, signed integer, byte string.
/// Number strings use the same exact i64 interpretation as schema validation.
pub fn scalarKey(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    errdefer out.deinit();
    try out.ensureTotalCapacityPrecise(try scalarLen(value));
    try appendScalar(&out, value);
    return out.toOwnedSlice();
}

/// A unique-value lookup key. A caller appends an escaped document ID for
/// ordered, non-unique entries; the field/value prefix stays unambiguous.
pub fn uniqueKey(allocator: std.mem.Allocator, collection: []const u8, field: []const u8, value: std.json.Value) ![]u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    errdefer out.deinit();
    const collection_len = try componentLen(collection);
    const field_len = try componentLen(field);
    const total = std.math.add(usize, namespace.len, collection_len) catch return error.OutOfMemory;
    const base = std.math.add(usize, total, field_len) catch return error.OutOfMemory;
    try out.ensureTotalCapacityPrecise(std.math.add(usize, base, try scalarLen(value)) catch return error.OutOfMemory);
    try out.appendSlice(namespace);
    try appendComponent(&out, collection);
    try appendComponent(&out, field);
    try appendScalar(&out, value);
    return out.toOwnedSlice();
}

pub fn entryKey(allocator: std.mem.Allocator, collection: []const u8, field: []const u8, value: std.json.Value, id: []const u8) ![]u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    errdefer out.deinit();
    const a = std.math.add(usize, namespace.len, try componentLen(collection)) catch return error.OutOfMemory;
    const b = std.math.add(usize, a, try componentLen(field)) catch return error.OutOfMemory;
    const c = std.math.add(usize, b, try scalarLen(value)) catch return error.OutOfMemory;
    try out.ensureTotalCapacityPrecise(std.math.add(usize, c, try componentLen(id)) catch return error.OutOfMemory);
    try out.appendSlice(namespace);
    try appendComponent(&out, collection);
    try appendComponent(&out, field);
    try appendScalar(&out, value);
    try appendComponent(&out, id);
    return out.toOwnedSlice();
}

pub fn generationPrefix(allocator: std.mem.Allocator, generation: u64) ![]u8 {
    if (generation == 0) return error.InvalidGeneration;
    const out = try allocator.alloc(u8, generation_namespace.len + 8);
    @memcpy(out[0..generation_namespace.len], generation_namespace);
    std.mem.writeInt(u64, out[generation_namespace.len..][0..8], generation, .big);
    return out;
}

pub fn generationEntryKey(allocator: std.mem.Allocator, generation: u64, collection: []const u8, field: []const u8, value: std.json.Value, id: []const u8) ![]u8 {
    const prefix = try generationPrefix(allocator, generation);
    defer allocator.free(prefix);
    const suffix = try entryKey(allocator, collection, field, value, id);
    defer allocator.free(suffix);
    return std.mem.concat(allocator, u8, &.{ prefix, suffix });
}

fn collectionPrefix(allocator: std.mem.Allocator, generation: u64, collection: []const u8) ![]u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    errdefer out.deinit();
    const prefix = try generationPrefix(allocator, generation);
    defer allocator.free(prefix);
    try out.appendSlice(prefix);
    try out.appendSlice(namespace);
    try appendComponent(&out, collection);
    return out.toOwnedSlice();
}

/// Reconcile one document against the exact overlay predecessor. No absent
/// predecessor entry is deleted; malformed existing values refuse the plan.
pub fn planGenerationDelta(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, definition: schema.Definition, generation: u64, collection: []const u8, id: []const u8, old: ?std.json.Value, new: ?std.json.Value, max_key_bytes: usize) !Delta {
    var unused: [0]u8 = .{};
    return planGenerationDeltaSource(allocator, .{ .ram = snapshot }, definition, generation, collection, id, old, new, max_key_bytes, &unused, null);
}

pub fn planGenerationDeltaSource(allocator: std.mem.Allocator, source: read.Source, definition: schema.Definition, generation: u64, collection: []const u8, id: []const u8, old: ?std.json.Value, new: ?std.json.Value, max_key_bytes: usize, point_buffer: []u8, physical: ?*read.Work) !Delta {
    return planDeltaConfiguredSource(allocator, source, definition, generation, collection, id, old, new, max_key_bytes, point_buffer, physical, &.{});
}

pub fn planEqualityDeltaSource(allocator: std.mem.Allocator, source: read.Source, definition: schema.Definition, generation: u64, collection: []const u8, id: []const u8, old: ?std.json.Value, new: ?std.json.Value, max_key_bytes: usize, point_buffer: []u8, physical: ?*read.Work, fields: []const []const u8) !Delta {
    try validateEqualityFields(definition, fields);
    if (fields.len == 0) return error.InvalidEqualityFields;
    return planDeltaConfiguredSource(allocator, source, definition, generation, collection, id, old, new, max_key_bytes, point_buffer, physical, fields);
}

fn planDeltaConfiguredSource(allocator: std.mem.Allocator, source: read.Source, definition: schema.Definition, generation: u64, collection: []const u8, id: []const u8, old: ?std.json.Value, new: ?std.json.Value, max_key_bytes: usize, point_buffer: []u8, physical: ?*read.Work, fields: []const []const u8) !Delta {
    try schema.validateDefinition(definition);
    try document.validateAddress(collection, id);
    if (old) |body| try schema.validate(definition, body);
    if (new) |body| try schema.validate(definition, body);
    var mutations = std.array_list.Managed(state.Mutation).init(allocator);
    errdefer {
        for (mutations.items) |mutation| switch (mutation) {
            .delete => |key| allocator.free(@constCast(key)),
            .create => |entry| allocator.free(@constCast(entry.key)),
            .put => unreachable,
        };
        mutations.deinit();
    }
    for (definition.fields) |field| {
        if (if (fields.len == 0) !field.unique else !hasEqualityField(fields, field.name)) continue;
        const old_value = if (old) |body| body.object.get(field.name) else null;
        const new_value = if (new) |body| body.object.get(field.name) else null;
        var old_key = if (old_value) |value| try configuredEntryKey(allocator, generation, collection, field.name, value, id, fields.len != 0) else null;
        errdefer if (old_key) |key| allocator.free(key);
        var new_key = if (new_value) |value| try configuredEntryKey(allocator, generation, collection, field.name, value, id, fields.len != 0) else null;
        errdefer if (new_key) |key| allocator.free(key);
        if (old_key) |key| if (key.len > max_key_bytes) return error.KeyTooLarge;
        if (new_key) |key| if (key.len > max_key_bytes) return error.KeyTooLarge;
        const same = old_key != null and new_key != null and std.mem.eql(u8, old_key.?, new_key.?);
        if (old_key) |key| {
            if (try source.getInto(key, point_buffer, physical)) |entry| {
                const bytes = entry.value;
                if (bytes.len != 0) return error.InvalidDerivedEntry;
                if (!same) {
                    try mutations.append(.{ .delete = key });
                    old_key = null;
                }
            }
        }
        if (new_key) |key| {
            if (try source.getInto(key, point_buffer, physical)) |entry| {
                const bytes = entry.value;
                if (bytes.len != 0) return error.InvalidDerivedEntry;
            } else {
                try mutations.append(.{ .create = .{ .key = key, .value = "" } });
                new_key = null;
            }
        }
        if (old_key) |key| allocator.free(key);
        if (new_key) |key| allocator.free(key);
        old_key = null;
        new_key = null;
    }
    return .{ .allocator = allocator, .mutations = try mutations.toOwnedSlice() };
}

/// Owned derived mutations for the same engine batch as the document change.
/// No certificate is emitted: external raw writes can invalidate coverage.
pub const Delta = struct {
    allocator: std.mem.Allocator,
    mutations: []state.Mutation,

    pub fn deinit(self: *Delta) void {
        for (self.mutations) |mutation| switch (mutation) {
            .delete => |key| self.allocator.free(@constCast(key)),
            .create => |entry| self.allocator.free(@constCast(entry.key)),
            .put => unreachable,
        };
        self.allocator.free(self.mutations);
    }
};

pub fn planDelta(allocator: std.mem.Allocator, definition: schema.Definition, collection: []const u8, id: []const u8, old: ?std.json.Value, new: ?std.json.Value, max_key_bytes: usize) !Delta {
    try schema.validateDefinition(definition);
    try document.validateAddress(collection, id);
    if (old) |body| if (body != .object) return error.InvalidBody;
    if (new) |body| if (body != .object) return error.InvalidBody;
    var mutations = std.array_list.Managed(state.Mutation).init(allocator);
    errdefer {
        for (mutations.items) |mutation| switch (mutation) {
            .delete => |key| allocator.free(@constCast(key)),
            .create => |entry| allocator.free(@constCast(entry.key)),
            .put => unreachable,
        };
        mutations.deinit();
    }
    for (definition.fields) |field| {
        if (!field.unique) continue;
        const old_value = if (old) |body| body.object.get(field.name) else null;
        const new_value = if (new) |body| body.object.get(field.name) else null;
        var old_key = if (old_value) |value| try entryKey(allocator, collection, field.name, value, id) else null;
        errdefer if (old_key) |key| allocator.free(key);
        var new_key = if (new_value) |value| try entryKey(allocator, collection, field.name, value, id) else null;
        errdefer if (new_key) |key| allocator.free(key);
        if (old_key != null and new_key != null and std.mem.eql(u8, old_key.?, new_key.?)) {
            allocator.free(old_key.?);
            allocator.free(new_key.?);
            old_key = null;
            new_key = null;
            continue;
        }
        if (old_key) |key| {
            if (key.len > max_key_bytes) return error.KeyTooLarge;
            try mutations.append(.{ .delete = key });
            old_key = null;
        }
        if (new_key) |key| {
            if (key.len > max_key_bytes) return error.KeyTooLarge;
            try mutations.append(.{ .create = .{ .key = key, .value = "" } });
            new_key = null;
        }
    }
    return .{ .allocator = allocator, .mutations = try mutations.toOwnedSlice() };
}

pub const View = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    snapshot: ?state.Snapshot,
    entries: std.StringHashMapUnmanaged([]const u8) = .{},
    unique_fields: []const []const u8,
    collection: []const u8,
    visited: usize = 0,
    key_bytes: usize = 0,
    limits: Limits,

    /// Audits the entire authoritative map once. The retained root prevents
    /// raw writes or recovery in another root from changing this view.
    pub fn init(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, definition: schema.Definition, collection: []const u8, limits: Limits) !View {
        return initObserved(allocator, snapshot, definition, collection, limits, null);
    }

    pub fn initObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, definition: schema.Definition, collection: []const u8, limits: Limits, work: ?*AuditWork) !View {
        return initSourceObserved(allocator, .{ .ram = snapshot }, definition, collection, limits, work, null, null);
    }

    /// One shared safety audit for RAM and fallible native views. The source
    /// remains pinned by its caller; retained uniqueness keys are owned here.
    pub fn initSourceObserved(allocator: std.mem.Allocator, source: read.Source, definition: schema.Definition, collection: []const u8, limits: Limits, work: ?*AuditWork, physical: ?*read.Work, reservation: ?read.BufferReservation) !View {
        try source.validateBuffers();
        try schema.validateDefinition(definition);
        try document.validateAddress(collection, "index");
        var view: View = .{ .allocator = allocator, .arena = std.heap.ArenaAllocator.init(allocator), .snapshot = switch (source) {
            .ram => |snapshot| snapshot.clone(),
            .disk, .overlay => null,
        }, .unique_fields = &.{}, .collection = "", .limits = limits };
        errdefer view.deinit();
        var count: usize = 0;
        for (definition.fields) |field| if (field.unique) {
            count += 1;
        };
        const names = try view.arena.allocator().alloc([]const u8, count);
        count = 0;
        for (definition.fields) |field| if (field.unique) {
            names[count] = try view.arena.allocator().dupe(u8, field.name);
            count += 1;
        };
        view.unique_fields = names;
        view.collection = try view.arena.allocator().dupe(u8, collection);
        // Parsing is temporary. Keep it separate from retained index storage
        // so an allocator without arbitrary free never accumulates one parse
        // arena per historical document.
        const scratch_allocator = if (reservation) |owner| owner.allocator else allocator;
        const parse_buffer = try scratch_allocator.alloc(u8, 128 * 1024);
        defer scratch_allocator.free(parse_buffer);
        var parse_scratch = std.heap.FixedBufferAllocator.init(parse_buffer);
        var it = try source.range(null, null, physical, reservation);
        defer it.deinit();
        var documents_seen: usize = 0;
        while (try it.next()) |entry| {
            if (work) |w| w.map_visits +|= 1;
            try observeAuditedEntry(work, entry.key, entry.value, limits);
            if (view.visited == limits.max_visited) return error.LimitExceeded;
            view.visited += 1;
            if (!std.mem.startsWith(u8, entry.key, document.namespace)) continue;
            if (documents_seen == (limits.max_documents orelse limits.max_visited)) return error.LimitExceeded;
            documents_seen += 1;
            if (work) |w| {
                w.document_visits +|= 1;
                w.document_decodes +|= 1;
            }
            parse_scratch.reset();
            try source.checkJson(parse_scratch.allocator(), entry.value);
            const decoded = document.decode(parse_scratch.allocator(), entry.value) catch |err| switch (err) {
                error.OutOfMemory => return error.ViewScratchLimit,
                else => return error.InvalidDocumentRecord,
            };
            if (!std.mem.eql(u8, decoded.header.collection, collection) or decoded.header.deleted) continue;
            const canonical = document.key(parse_scratch.allocator(), decoded.header.collection, decoded.header.id) catch |err| switch (err) {
                error.OutOfMemory => return error.ViewScratchLimit,
                else => return error.InvalidDocumentRecord,
            };
            if (!std.mem.eql(u8, canonical, entry.key)) return error.InvalidDocumentRecord;
            try view.insert(entry.key, decoded.body);
        }
        return view;
    }

    pub fn deinit(self: *View) void {
        self.entries.deinit(self.arena.allocator());
        if (self.snapshot) |*snapshot| snapshot.deinit();
        self.arena.deinit();
    }

    fn insert(self: *View, doc_key: []const u8, body: std.json.Value) !void {
        if (body != .object) return error.InvalidBody;
        for (self.unique_fields) |field| {
            const value = body.object.get(field) orelse continue;
            const key = try uniqueKey(self.allocator, self.collection, field, value);
            defer self.allocator.free(key);
            if (self.entries.get(key)) |prior| {
                if (!std.mem.eql(u8, prior, doc_key)) return error.UniqueViolation;
                continue;
            }
            if (self.entries.count() == self.limits.max_entries) return error.LimitExceeded;
            const added = std.math.add(usize, key.len, doc_key.len) catch return error.LimitExceeded;
            if (added > self.limits.max_key_bytes -| self.key_bytes) return error.LimitExceeded;
            self.key_bytes += added;
            try self.entries.put(self.arena.allocator(), try self.arena.allocator().dupe(u8, key), try self.arena.allocator().dupe(u8, doc_key));
        }
    }

    pub fn validate(self: *View, doc_key: []const u8, body: std.json.Value) !void {
        if (body != .object) return error.InvalidBody;
        for (self.unique_fields) |field| {
            const value = body.object.get(field) orelse continue;
            const key = try uniqueKey(self.allocator, self.collection, field, value);
            defer self.allocator.free(key);
            if (self.entries.get(key)) |prior| if (!std.mem.eql(u8, prior, doc_key)) return error.UniqueViolation;
        }
    }

    /// Called only for mutations lowered in this same batch, in input order.
    /// A fallible update invalidates the view and aborts the caller's batch.
    pub fn apply(self: *View, doc_key: []const u8, old: ?std.json.Value, new: ?std.json.Value) !void {
        if (old) |body| if (body != .object) return error.InvalidBody;
        if (old) |body| for (self.unique_fields) |field| {
            const value = body.object.get(field) orelse continue;
            const key = try uniqueKey(self.allocator, self.collection, field, value);
            defer self.allocator.free(key);
            if (self.entries.get(key)) |prior| {
                if (std.mem.eql(u8, prior, doc_key)) _ = self.entries.remove(key);
            }
        };
        if (new) |body| {
            try self.validate(doc_key, body);
            try self.insert(doc_key, body);
        }
    }
};

pub const Configuration = struct {
    equality_fields: []const []const u8 = &.{},
    compound_fields: []const []const u8 = &.{},
};
pub fn validateCompoundShape(fields: []const []const u8) !void {
    if (fields.len == 0) return;
    if (fields.len != 2) return error.InvalidCompoundFields;
    validateEqualityShape(fields) catch return error.InvalidCompoundFields;
}
fn validateCompoundFields(definition: schema.Definition, fields: []const []const u8) !void {
    try validateCompoundShape(fields);
    for (fields) |name| {
        var found = false;
        for (definition.fields) |field| if (std.mem.eql(u8, name, field.name)) {
            if (!field.required or field.nullable or (field.primitive != .string and field.primitive != .integer and field.primitive != .boolean)) return error.InvalidCompoundFields;
            found = true;
            break;
        };
        if (!found) return error.InvalidCompoundFields;
    }
}
pub fn compoundValues(definition: schema.Definition, fields: []const []const u8, values: [2]std.json.Value) ![2]std.json.Value {
    try validateCompoundFields(definition, fields);
    if (fields.len != 2) return error.UnsupportedEqualityQuery;
    var normalized = values;
    for (fields, 0..) |name, ordinal| {
        for (definition.fields) |field| if (std.mem.eql(u8, name, field.name)) {
            switch (field.primitive) {
                .integer => switch (values[ordinal]) {
                    .integer, .number_string => normalized[ordinal] = .{ .integer = try schema.integerValue(values[ordinal]) },
                    else => return error.UnsupportedEqualityQuery,
                },
                .string => {
                    if (values[ordinal] != .string) return error.UnsupportedEqualityQuery;
                },
                .boolean => {
                    if (values[ordinal] != .bool) return error.UnsupportedEqualityQuery;
                },
                else => return error.UnsupportedEqualityQuery,
            }
            break;
        };
    }
    return normalized;
}
const compound_namespace = "__rural/index-compound/1/";
fn compoundCollectionPrefix(a: std.mem.Allocator, generation: u64, collection: []const u8) ![]u8 {
    if (generation == 0) return error.InvalidGeneration;
    var out = std.array_list.Managed(u8).init(a);
    errdefer out.deinit();
    try out.appendSlice(compound_namespace);
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, generation, .big);
    try out.appendSlice(&bytes);
    try appendComponent(&out, collection);
    return out.toOwnedSlice();
}
pub fn compoundValuePrefix(a: std.mem.Allocator, generation: u64, collection: []const u8, fields: []const []const u8, values: [2]std.json.Value) ![]u8 {
    try validateCompoundShape(fields);
    if (fields.len == 0) return error.InvalidCompoundFields;
    const prefix = try compoundCollectionPrefix(a, generation, collection);
    defer a.free(prefix);
    var out = std.array_list.Managed(u8).init(a);
    errdefer out.deinit();
    try out.appendSlice(prefix);
    for (fields) |field| try appendComponent(&out, field);
    for (values) |value| {
        if (value == .null) return error.UnsupportedScalar;
        const scalar = try scalarKey(a, value);
        defer a.free(scalar);
        try appendComponent(&out, scalar);
    }
    return out.toOwnedSlice();
}
pub fn compoundEntryKey(a: std.mem.Allocator, generation: u64, collection: []const u8, fields: []const []const u8, values: [2]std.json.Value, id: []const u8) ![]u8 {
    const prefix = try compoundValuePrefix(a, generation, collection, fields, values);
    defer a.free(prefix);
    var out = std.array_list.Managed(u8).init(a);
    errdefer out.deinit();
    try out.appendSlice(prefix);
    try appendComponent(&out, id);
    return out.toOwnedSlice();
}
fn compoundBodyKey(a: std.mem.Allocator, generation: u64, collection: []const u8, fields: []const []const u8, body: std.json.Value, id: []const u8) ![]u8 {
    const values = [2]std.json.Value{ body.object.get(fields[0]) orelse return error.InvalidDocumentRecord, body.object.get(fields[1]) orelse return error.InvalidDocumentRecord };
    return compoundEntryKey(a, generation, collection, fields, values, id);
}
pub fn planCompoundDeltaSource(a: std.mem.Allocator, source: read.Source, definition: schema.Definition, generation: u64, collection: []const u8, id: []const u8, old: ?std.json.Value, new: ?std.json.Value, max_key_bytes: usize, point: []u8, physical: ?*read.Work, fields: []const []const u8) !Delta {
    try validateCompoundFields(definition, fields);
    if (fields.len == 0) return error.InvalidCompoundFields;
    if (old) |body| try schema.validate(definition, body);
    if (new) |body| try schema.validate(definition, body);
    var old_key = if (old) |body| try compoundBodyKey(a, generation, collection, fields, body, id) else null;
    defer if (old_key) |key| a.free(key);
    var new_key = if (new) |body| try compoundBodyKey(a, generation, collection, fields, body, id) else null;
    defer if (new_key) |key| a.free(key);
    if (old_key) |key| if (key.len > max_key_bytes) return error.KeyTooLarge;
    if (new_key) |key| if (key.len > max_key_bytes) return error.KeyTooLarge;
    var mutations = std.array_list.Managed(state.Mutation).init(a);
    errdefer {
        for (mutations.items) |m| switch (m) {
            .delete => |key| a.free(@constCast(key)),
            .create => |entry| a.free(@constCast(entry.key)),
            .put => unreachable,
        };
        mutations.deinit();
    }
    const same = old_key != null and new_key != null and std.mem.eql(u8, old_key.?, new_key.?);
    if (old_key) |key| if (try source.getInto(key, point, physical)) |entry| {
        if (entry.value.len != 0) return error.InvalidDerivedEntry;
        if (!same) {
            try mutations.append(.{ .delete = key });
            old_key = null;
        }
    };
    if (new_key) |key| {
        if (try source.getInto(key, point, physical)) |entry| {
            if (entry.value.len != 0) return error.InvalidDerivedEntry;
        } else {
            try mutations.append(.{ .create = .{ .key = key, .value = "" } });
            new_key = null;
        }
    }
    return .{ .allocator = a, .mutations = try mutations.toOwnedSlice() };
}
fn mergeDeltas(a: std.mem.Allocator, left: Delta, right: Delta) !Delta {
    const mutations = try a.alloc(state.Mutation, try std.math.add(usize, left.mutations.len, right.mutations.len));
    @memcpy(mutations[0..left.mutations.len], left.mutations);
    @memcpy(mutations[left.mutations.len..], right.mutations);
    a.free(left.mutations);
    a.free(right.mutations);
    return .{ .allocator = a, .mutations = mutations };
}

pub const PageLimits = struct {
    max_visited: usize = 1024,
    max_entries: usize = 256,
    max_key_bytes: usize = 1024 * 1024,
};

pub const BackfillPage = struct {
    arena: std.heap.ArenaAllocator,
    branch_id: u64,
    head: u64,
    schema_fingerprint: state.Hash,
    equality_fields: []const []const u8 = &.{},
    compound_fields: []const []const u8 = &.{},
    generation: u64,
    cursor: ?[]const u8,
    complete: bool,
    mutations: []const state.Mutation,

    pub fn deinit(self: *BackfillPage) void {
        self.arena.deinit();
    }
};

const StoredDefinition = struct { definition: schema.Definition, fingerprint: state.Hash, encoded: []const u8 };
fn storedDefinition(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8) !StoredDefinition {
    return storedDefinitionObserved(allocator, snapshot, collection, null);
}
fn storedDefinitionObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8, work: ?*AuditWork) !StoredDefinition {
    if (work) |w| w.schema_loads +|= 1;
    const address = try catalog.key(allocator, collection);
    defer allocator.free(address);
    const raw = snapshot.get(address) orelse return error.SchemaNotFound;
    observeEntry(work, address, raw);
    const definition = try catalog.decode(allocator, raw);
    var fingerprint: state.Hash = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &fingerprint, .{});
    return .{ .definition = definition, .fingerprint = fingerprint, .encoded = raw };
}

fn documentPrefix(allocator: std.mem.Allocator, collection: []const u8) ![]u8 {
    const sample = try document.key(allocator, collection, "x");
    defer allocator.free(sample);
    return allocator.dupe(u8, sample[0 .. sample.len - 1]);
}

pub const CatchUpPlan = struct {
    branch_id: u64,
    from_head: u64,
    to_head: u64,
    schema_fingerprint: state.Hash,
    configuration_binding: state.Hash = @splat(0),
    generation: u64,
    delta: Delta,

    pub fn deinit(self: *CatchUpPlan) void {
        self.delta.deinit();
    }
};

/// One addressed document transition across two captured roots. This does not
/// assert that all intermediate mutations or other documents were covered.
pub fn planCatchUp(allocator: std.mem.Allocator, before: *const state.Snapshot, after: *const state.Snapshot, collection: []const u8, id: []const u8, generation: u64, max_key_bytes: usize) !CatchUpPlan {
    return planCatchUpConfigured(allocator, before, after, collection, id, generation, max_key_bytes, .{});
}

pub fn planCatchUpConfigured(allocator: std.mem.Allocator, before: *const state.Snapshot, after: *const state.Snapshot, collection: []const u8, id: []const u8, generation: u64, max_key_bytes: usize, config: Configuration) !CatchUpPlan {
    const fields = config.equality_fields;
    const compound = config.compound_fields;
    try validateEqualityShape(fields);
    try validateCompoundShape(compound);
    if (before.branch_id != after.branch_id or after.head < before.head) return error.StaleSnapshot;
    const address = try document.key(allocator, collection, id);
    defer allocator.free(address);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const stored = try storedDefinition(a, after, collection);
    const old = if (before.get(address)) |raw| try document.decode(a, raw) else null;
    const new = if (after.get(address)) |raw| try document.decode(a, raw) else null;
    for ([_]?document.Decoded{ old, new }) |maybe| if (maybe) |record| {
        if (!document.matchesAddress(record.header, collection, id)) return error.InvalidDocumentRecord;
        if (!std.mem.eql(u8, record.header.schema_id, stored.definition.id) or record.header.schema_version == 0 or record.header.schema_version > stored.definition.version) return error.SchemaMismatch;
        if (!record.header.deleted) try schema.validate(stored.definition, record.body);
    };
    try validateEqualityFields(stored.definition, fields);
    try validateCompoundFields(stored.definition, compound);
    var delta = try planGenerationDelta(allocator, after, stored.definition, generation, collection, id, if (old) |record| if (record.header.deleted) null else record.body else null, if (new) |record| if (record.header.deleted) null else record.body else null, max_key_bytes);
    errdefer delta.deinit();
    var unused: [0]u8 = .{};
    if (fields.len != 0) {
        var next = try planEqualityDeltaSource(allocator, .{ .ram = after }, stored.definition, generation, collection, id, if (old) |record| if (record.header.deleted) null else record.body else null, if (new) |record| if (record.header.deleted) null else record.body else null, max_key_bytes, &unused, null, fields);
        errdefer next.deinit();
        delta = try mergeDeltas(allocator, delta, next);
    }
    if (compound.len != 0) {
        var next = try planCompoundDeltaSource(allocator, .{ .ram = after }, stored.definition, generation, collection, id, if (old) |record| if (record.header.deleted) null else record.body else null, if (new) |record| if (record.header.deleted) null else record.body else null, max_key_bytes, &unused, null, compound);
        errdefer next.deinit();
        delta = try mergeDeltas(allocator, delta, next);
    }
    return .{ .branch_id = after.branch_id, .from_head = before.head, .to_head = after.head, .schema_fingerprint = stored.fingerprint, .configuration_binding = configuredBinding(stored.fingerprint, collection, generation, config), .generation = generation, .delta = delta };
}

/// A progress hint over a captured immutable root. Applying pages elsewhere
/// requires a separate current-root catch-up and complete verification.
pub fn planBackfillPage(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8, generation: u64, cursor: ?[]const u8, limits: PageLimits, max_key_bytes: usize) !BackfillPage {
    return planBackfillConfiguredPage(allocator, snapshot, collection, generation, cursor, limits, max_key_bytes, .{});
}

pub fn planBackfillConfiguredPage(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8, generation: u64, cursor: ?[]const u8, limits: PageLimits, max_key_bytes: usize, config: Configuration) !BackfillPage {
    const fields = config.equality_fields;
    const compound = config.compound_fields;
    try validateEqualityShape(fields);
    try validateCompoundShape(compound);
    if (generation == 0) return error.InvalidGeneration;
    if (limits.max_visited == 0 or limits.max_entries == 0 or limits.max_key_bytes == 0) return error.LimitExceeded;
    var page: BackfillPage = .{ .arena = std.heap.ArenaAllocator.init(allocator), .branch_id = snapshot.branch_id, .head = snapshot.head, .schema_fingerprint = undefined, .generation = generation, .cursor = null, .complete = false, .mutations = &.{} };
    errdefer page.deinit();
    const a = page.arena.allocator();
    const stored = try storedDefinition(a, snapshot, collection);
    try validateEqualityFields(stored.definition, fields);
    try validateCompoundFields(stored.definition, compound);
    page.equality_fields = try copyEqualityFields(a, fields);
    page.compound_fields = try copyEqualityFields(a, compound);
    page.schema_fingerprint = stored.fingerprint;
    const prefix = try documentPrefix(a, collection);
    if (cursor) |start| if (!std.mem.startsWith(u8, start, prefix)) return error.InvalidCursor;
    var it = snapshot.data.iteratorFrom(cursor orelse prefix);
    defer it.deinit();
    var mutations = std.array_list.Managed(state.Mutation).init(a);
    var visited: usize = 0;
    var key_bytes: usize = 0;
    while (it.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.key, prefix)) {
            page.complete = true;
            break;
        }
        if (cursor) |start| if (std.mem.eql(u8, entry.key, start)) continue;
        if (visited == limits.max_visited or mutations.items.len == limits.max_entries) break;
        var parse_buffer: [128 * 1024]u8 = undefined;
        var parse = std.heap.FixedBufferAllocator.init(&parse_buffer);
        const decoded = document.decode(parse.allocator(), entry.value) catch |err| switch (err) {
            error.OutOfMemory => return error.ViewScratchLimit,
            else => return error.InvalidDocumentRecord,
        };
        if (!document.matchesAddress(decoded.header, collection, decoded.header.id)) return error.InvalidDocumentRecord;
        if (!std.mem.eql(u8, decoded.header.schema_id, stored.definition.id) or decoded.header.schema_version == 0 or decoded.header.schema_version > stored.definition.version) return error.SchemaMismatch;
        const canonical = try document.key(parse.allocator(), collection, decoded.header.id);
        if (!std.mem.eql(u8, canonical, entry.key)) return error.InvalidDocumentRecord;
        var staged = std.array_list.Managed(state.Mutation).init(a);
        var next_bytes = key_bytes;
        if (!decoded.header.deleted) {
            try schema.validate(stored.definition, decoded.body);
            for (0..(if (fields.len == 0) @as(usize, 1) else 2)) |mode| {
                for (stored.definition.fields) |field| {
                    if (if (mode == 0) !field.unique else !hasEqualityField(fields, field.name)) continue;
                    const value = decoded.body.object.get(field.name) orelse continue;
                    const key = try configuredEntryKey(a, generation, collection, field.name, value, decoded.header.id, mode == 1);
                    if (key.len > max_key_bytes) return error.KeyTooLarge;
                    if (snapshot.get(key)) |present| {
                        if (present.len != 0) return error.InvalidDerivedEntry;
                    } else {
                        next_bytes = std.math.add(usize, next_bytes, key.len) catch return error.LimitExceeded;
                        try staged.append(.{ .create = .{ .key = key, .value = "" } });
                    }
                }
            }
            if (compound.len != 0) {
                const key = try compoundBodyKey(a, generation, collection, compound, decoded.body, decoded.header.id);
                if (key.len > max_key_bytes) return error.KeyTooLarge;
                if (snapshot.get(key)) |present| {
                    if (present.len != 0) return error.InvalidDerivedEntry;
                } else {
                    next_bytes = std.math.add(usize, next_bytes, key.len) catch return error.LimitExceeded;
                    try staged.append(.{ .create = .{ .key = key, .value = "" } });
                }
            }
        }
        const next_count = std.math.add(usize, mutations.items.len, staged.items.len) catch return error.LimitExceeded;
        if (next_bytes > limits.max_key_bytes or next_count > limits.max_entries) {
            if (visited == 0) return error.LimitExceeded;
            break;
        }
        try mutations.appendSlice(staged.items);
        key_bytes = next_bytes;
        visited += 1;
        page.cursor = try a.dupe(u8, entry.key);
    } else page.complete = true;
    page.mutations = try mutations.toOwnedSlice();
    return page;
}

/// Proof is scoped to this exact retained root. It is deliberately ephemeral.
pub const VerifiedGeneration = struct {
    arena: std.heap.ArenaAllocator,
    snapshot: state.Snapshot,
    definition: schema.Definition,
    collection: []const u8,
    generation: u64,
    schema_fingerprint: state.Hash,
    equality_fields: []const []const u8 = &.{},
    compound_fields: []const []const u8 = &.{},
    /// Owned canonical schema bytes plus the generation/collection identify the
    /// definition budget. This ephemeral object is not an installation token.
    canonical_definition: []const u8 = &.{},
    definition_binding: state.Hash = @splat(0),

    pub fn definitionBytes(self: *const VerifiedGeneration) usize {
        return self.canonical_definition.len +| self.collection.len +| @sizeOf(u64) +| (2 * @sizeOf(state.Hash)) +| equalityFieldBytes(self.equality_fields) +| equalityFieldBytes(self.compound_fields);
    }

    pub fn deinit(self: *VerifiedGeneration) void {
        self.snapshot.deinit();
        self.arena.deinit();
    }

    /// The capability is borrowed and valid only for the exact retained root.
    pub fn validateSnapshot(self: *const VerifiedGeneration, snapshot: *const state.Snapshot) !void {
        const qualified = &self.snapshot;
        const binding = configuredBinding(self.schema_fingerprint, self.collection, self.generation, .{ .equality_fields = self.equality_fields, .compound_fields = self.compound_fields });
        if (!std.mem.eql(u8, &binding, &self.definition_binding)) return error.InvalidGeneration;
        if (self.generation == 0) return error.InvalidGeneration;
        if (qualified.store != snapshot.store or qualified.data.root != snapshot.data.root or
            qualified.branch_id != snapshot.branch_id or qualified.head != snapshot.head or
            qualified.observed_sequence != snapshot.observed_sequence or
            qualified.catalog_version != snapshot.catalog_version or
            qualified.authorization_epoch != snapshot.authorization_epoch) return error.StaleSnapshot;
    }

    pub const Hit = struct {
        key: []u8,
        value: []const u8,
        pub fn deinit(self: Hit, allocator: std.mem.Allocator) void {
            allocator.free(self.key);
        }
    };

    /// Qualification already checked complete schema/address/unique equivalence
    /// on this immutable root. Lookup owns only its canonical document key.
    pub fn lookup(self: *const VerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, value: std.json.Value, max_key_bytes: usize) !?Hit {
        return self.lookupObserved(allocator, field, value, max_key_bytes, null);
    }

    pub fn lookupObserved(self: *const VerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, value: std.json.Value, max_key_bytes: usize, work: ?*LookupWork) !?Hit {
        if (self.compound_fields.len != 0) return error.UnsupportedEqualityQuery;
        if (self.equality_fields.len != 0) return error.UnsupportedEqualityQuery;
        var unused: [0]u8 = .{};
        return lookupSource(allocator, .{ .ram = &self.snapshot }, self.definition, self.collection, self.generation, field, value, max_key_bytes, &unused, work, null, null);
    }

    pub fn equalityCursor(self: *const VerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, value: std.json.Value, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork) !EqualityCursor {
        try self.validateSnapshot(&self.snapshot);
        return equalityCursorSource(allocator, .{ .ram = &self.snapshot }, self.collection, self.generation, self.equality_fields, field, value, max_key_bytes, max_matches, work, null, null);
    }

    pub fn compoundCursor(self: *const VerifiedGeneration, allocator: std.mem.Allocator, values: [2]std.json.Value, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork) !EqualityCursor {
        try self.validateSnapshot(&self.snapshot);
        const normalized = try compoundValues(self.definition, self.compound_fields, values);
        return compoundCursorSource(allocator, .{ .ram = &self.snapshot }, self.collection, self.generation, self.compound_fields, normalized, max_key_bytes, max_matches, work, null, null);
    }

    pub fn integerRangeCursor(self: *const VerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, bounds: IntegerBounds, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork) !?EqualityCursor {
        try self.validateSnapshot(&self.snapshot);
        try validateIntegerField(self.definition, self.equality_fields, field);
        return integerRangeSource(allocator, .{ .ram = &self.snapshot }, self.collection, self.generation, field, bounds, max_key_bytes, max_matches, work, null, null);
    }

    pub fn contains(self: *const VerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, value: std.json.Value, id: []const u8) !bool {
        if (self.compound_fields.len != 0) return error.UnsupportedEqualityQuery;
        if (self.equality_fields.len != 0) return error.UnsupportedEqualityQuery;
        var allowed = false;
        for (self.definition.fields) |defined| if (defined.unique and std.mem.eql(u8, defined.name, field)) {
            allowed = true;
            break;
        };
        if (!allowed) return error.UnknownIndexField;
        const key = try generationEntryKey(allocator, self.generation, self.collection, field, value, id);
        defer allocator.free(key);
        return self.snapshot.get(key) != null;
    }
};

/// Borrowed exact-root proof; owns its range and canonical prefix until drain.
pub const EqualityCursor = struct {
    allocator: std.mem.Allocator,
    source: read.Source,
    collection: []const u8,
    prefix: []u8,
    iterator: read.Cursor,
    lower_storage: ?[]u8 = null,
    upper_storage: ?[]u8 = null,
    integer_bounds: ?IntegerBounds = null,
    max_key_bytes: usize,
    max_matches: usize,
    matches: usize = 0,
    done: bool = false,
    work: ?*LookupWork,
    physical: ?*read.Work,

    pub fn deinit(self: *EqualityCursor) void {
        self.iterator.deinit();
        self.allocator.free(self.prefix);
        if (self.lower_storage) |bytes| self.allocator.free(bytes);
        if (self.upper_storage) |bytes| self.allocator.free(bytes);
        self.* = undefined;
    }
    pub fn nextInto(self: *EqualityCursor, point_buffer: []u8) !?VerifiedGeneration.Hit {
        if (self.done) return null;
        const entry = try self.iterator.next() orelse {
            self.done = true;
            return null;
        };
        if (self.work) |w| w.index_entries +|= 1;
        observeLookupEntry(self.work, entry.key, entry.value);
        if (!std.mem.startsWith(u8, entry.key, self.prefix)) {
            self.done = true;
            return null;
        }
        if (entry.value.len != 0) return error.InvalidDerivedEntry;
        if (entry.key.len > self.max_key_bytes or self.matches == self.max_matches) return error.LimitExceeded;
        // Parse/copy before the addressed read can invalidate native iterator bytes.
        var id = std.array_list.Managed(u8).init(self.allocator);
        defer id.deinit();
        const suffix = entry.key[self.prefix.len..];
        var offset: usize = 0;
        if (self.integer_bounds) |bounds| {
            var scalar: [9]u8 = undefined;
            var count: usize = 0;
            while (offset < suffix.len) {
                var byte = suffix[offset];
                offset += 1;
                if (byte == 0) {
                    if (offset == suffix.len) return error.InvalidDerivedEntry;
                    const escape = suffix[offset];
                    offset += 1;
                    if (escape == 0) break;
                    if (escape != 255) return error.InvalidDerivedEntry;
                    byte = 0;
                }
                if (count == scalar.len) return error.InvalidDerivedEntry;
                scalar[count] = byte;
                count += 1;
            }
            if (count != 9 or scalar[0] != 0x30 or offset == suffix.len) return error.InvalidDerivedEntry;
            const sortable = std.mem.readInt(u64, scalar[1..9], .big);
            const value: i64 = @bitCast(sortable ^ (@as(u64, 1) << 63));
            if (!bounds.contains(value)) return error.InvalidDerivedEntry;
        }
        var terminated = false;
        while (offset < suffix.len) {
            const byte = suffix[offset];
            offset += 1;
            if (byte != 0) {
                try id.append(byte);
                continue;
            }
            if (offset == suffix.len) return error.InvalidDerivedEntry;
            const escape = suffix[offset];
            offset += 1;
            if (escape == 255) {
                try id.append(0);
                continue;
            }
            if (escape != 0 or offset != suffix.len) return error.InvalidDerivedEntry;
            terminated = true;
            break;
        }
        if (!terminated) return error.InvalidDerivedEntry;
        const key = try document.key(self.allocator, self.collection, id.items);
        errdefer self.allocator.free(key);
        if (key.len > self.max_key_bytes) return error.LimitExceeded;
        if (self.work) |w| {
            w.key_codec_bytes +|= id.items.len +| key.len;
            w.document_gets +|= 1;
        }
        const value = try self.source.getInto(key, point_buffer, self.physical) orelse return error.MissingDerivedDocument;
        observeLookupEntry(self.work, key, value.value);
        self.matches += 1;
        return .{ .key = key, .value = value.value };
    }
};
pub const IntegerBound = struct { value: i64, inclusive: bool = true };
pub const IntegerBounds = struct {
    lower: ?IntegerBound = null,
    upper: ?IntegerBound = null,
    pub fn empty(self: IntegerBounds) bool {
        if (self.lower) |lo| if (self.upper) |hi|
            return lo.value > hi.value or (lo.value == hi.value and (!lo.inclusive or !hi.inclusive));
        return false;
    }
    fn contains(self: IntegerBounds, value: i64) bool {
        if (self.lower) |lo| if (value < lo.value or (value == lo.value and !lo.inclusive)) return false;
        if (self.upper) |hi| if (value > hi.value or (value == hi.value and !hi.inclusive)) return false;
        return true;
    }
};
pub fn validateIntegerField(definition: schema.Definition, fields: []const []const u8, name: []const u8) !void {
    var configured = false;
    for (fields) |field| if (std.mem.eql(u8, field, name)) {
        configured = true;
        break;
    };
    if (!configured) return error.UnsupportedEqualityQuery;
    for (definition.fields) |field| if (std.mem.eql(u8, field.name, name)) {
        if (field.primitive != .integer or !field.required or field.nullable) return error.UnsupportedEqualityQuery;
        return;
    };
    return error.UnsupportedEqualityQuery;
}
fn prefixSuccessor(bytes: []u8) ![]u8 {
    var length = bytes.len;
    while (length != 0) {
        length -= 1;
        if (bytes[length] != 255) {
            bytes[length] += 1;
            return bytes[0 .. length + 1];
        }
    }
    return error.InvalidDerivedEntry;
}
fn integerRangeSource(allocator: std.mem.Allocator, source: read.Source, collection: []const u8, generation: u64, field: []const u8, bounds: IntegerBounds, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork, physical: ?*read.Work, reservation: ?read.BufferReservation) !?EqualityCursor {
    if (bounds.lower == null and bounds.upper == null) return error.UnsupportedEqualityQuery;
    if (bounds.empty()) return null;
    if (collection.len > max_key_bytes or field.len > max_key_bytes) return error.LimitExceeded;
    const collection_prefix = try configuredCollectionPrefix(allocator, generation, collection, true);
    defer allocator.free(collection_prefix);
    var builder = std.array_list.Managed(u8).init(allocator);
    defer builder.deinit();
    try builder.appendSlice(collection_prefix);
    try appendComponent(&builder, field);
    const prefix = try builder.toOwnedSlice();
    errdefer allocator.free(prefix);
    const lower = if (bounds.lower) |lo| try equalityValuePrefix(allocator, generation, collection, field, .{ .integer = lo.value }) else try allocator.dupe(u8, prefix);
    errdefer allocator.free(lower);
    const lower_bound = if (bounds.lower != null and !bounds.lower.?.inclusive) try prefixSuccessor(lower) else lower;
    const upper = if (bounds.upper) |hi| try equalityValuePrefix(allocator, generation, collection, field, .{ .integer = hi.value }) else try allocator.dupe(u8, prefix);
    errdefer allocator.free(upper);
    const upper_bound = if (bounds.upper == null or bounds.upper.?.inclusive) try prefixSuccessor(upper) else upper;
    if (prefix.len > max_key_bytes or lower.len > max_key_bytes or upper.len > max_key_bytes) return error.LimitExceeded;
    var iterator = try source.range(lower_bound, upper_bound, physical, reservation);
    errdefer iterator.deinit();
    if (work) |w| {
        w.index_seeks +|= 1;
        w.key_codec_bytes +|= prefix.len +| lower.len +| upper.len;
    }
    return .{ .allocator = allocator, .source = source, .collection = collection, .prefix = prefix, .iterator = iterator, .lower_storage = lower, .upper_storage = upper, .integer_bounds = bounds, .max_key_bytes = max_key_bytes, .max_matches = max_matches, .work = work, .physical = physical };
}

fn compoundCursorSource(allocator: std.mem.Allocator, source: read.Source, collection: []const u8, generation: u64, fields: []const []const u8, values: [2]std.json.Value, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork, physical: ?*read.Work, reservation: ?read.BufferReservation) !EqualityCursor {
    if (collection.len > max_key_bytes) return error.LimitExceeded;
    for (fields) |field| if (field.len > max_key_bytes) return error.LimitExceeded;
    for (values) |value| if (value == .string and value.string.len > max_key_bytes) return error.LimitExceeded;
    const prefix = try compoundValuePrefix(allocator, generation, collection, fields, values);
    errdefer allocator.free(prefix);
    if (prefix.len > max_key_bytes) return error.LimitExceeded;
    var iterator = try source.range(prefix, null, physical, reservation);
    errdefer iterator.deinit();
    if (work) |w| {
        w.key_codec_bytes +|= prefix.len;
        w.index_seeks +|= 1;
    }
    return .{ .allocator = allocator, .source = source, .collection = collection, .prefix = prefix, .iterator = iterator, .max_key_bytes = max_key_bytes, .max_matches = max_matches, .work = work, .physical = physical };
}

fn equalityCursorSource(allocator: std.mem.Allocator, source: read.Source, collection: []const u8, generation: u64, fields: []const []const u8, field: []const u8, value: std.json.Value, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork, physical: ?*read.Work, reservation: ?read.BufferReservation) !EqualityCursor {
    var allowed = false;
    for (fields) |configured| {
        if (work) |w| w.definition_fields_visited +|= 1;
        if (std.mem.eql(u8, configured, field)) {
            allowed = true;
            break;
        }
    }
    if (!allowed) return error.UnsupportedEqualityQuery;
    if (collection.len > max_key_bytes or field.len > max_key_bytes or
        (value == .string and value.string.len > max_key_bytes)) return error.LimitExceeded;
    const prefix = try equalityValuePrefix(allocator, generation, collection, field, value);
    errdefer allocator.free(prefix);
    if (prefix.len > max_key_bytes) return error.LimitExceeded;
    var iterator = try source.range(prefix, null, physical, reservation);
    errdefer iterator.deinit();
    if (work) |w| {
        w.key_codec_bytes +|= prefix.len;
        w.index_seeks +|= 1;
    }
    return .{ .allocator = allocator, .source = source, .collection = collection, .prefix = prefix, .iterator = iterator, .max_key_bytes = max_key_bytes, .max_matches = max_matches, .work = work, .physical = physical };
}

/// Same index codec, duplicate guard and addressed document lookup for both profiles.
fn lookupSource(allocator: std.mem.Allocator, source: read.Source, definition: schema.Definition, collection: []const u8, generation: u64, field: []const u8, value: std.json.Value, max_key_bytes: usize, point_buffer: []u8, work: ?*LookupWork, physical: ?*read.Work, reservation: ?read.BufferReservation) !?VerifiedGeneration.Hit {
    var allowed = false;
    for (definition.fields) |defined| {
        if (work) |w| w.definition_fields_visited +|= 1;
        if (defined.unique and std.mem.eql(u8, defined.name, field)) {
            allowed = true;
            break;
        }
    }
    if (!allowed) return error.UnknownIndexField;
    // Refuse before escaping/allocating a caller-owned large literal.
    if (collection.len > max_key_bytes or field.len > max_key_bytes or
        (value == .string and value.string.len > max_key_bytes)) return error.LimitExceeded;
    const fixed = generation_namespace.len + 8 + namespace.len;
    const collection_bytes = componentLen(collection) catch return error.LimitExceeded;
    const field_bytes = componentLen(field) catch return error.LimitExceeded;
    const scalar_bytes = scalarLen(value) catch |err| switch (err) {
        error.OutOfMemory => return error.LimitExceeded,
        else => return err,
    };
    const components = std.math.add(usize, collection_bytes, field_bytes) catch return error.LimitExceeded;
    const scalar_total = std.math.add(usize, components, scalar_bytes) catch return error.LimitExceeded;
    const prefix_bytes = std.math.add(usize, fixed, scalar_total) catch return error.LimitExceeded;
    if (prefix_bytes > max_key_bytes) return error.LimitExceeded;
    const generation_prefix = try generationPrefix(allocator, generation);
    defer allocator.free(generation_prefix);
    if (work) |w| w.key_codec_bytes +|= generation_prefix.len;
    const unique = try uniqueKey(allocator, collection, field, value);
    defer allocator.free(unique);
    if (work) |w| w.key_codec_bytes +|= unique.len;
    const prefix = try std.mem.concat(allocator, u8, &.{ generation_prefix, unique });
    defer allocator.free(prefix);
    if (work) |w| {
        w.key_codec_bytes +|= prefix.len;
        w.index_seeks +|= 1;
    }
    var iterator = try source.range(prefix, null, physical, reservation);
    defer iterator.deinit();
    const entry = try iterator.next() orelse return null;
    if (work) |w| w.index_entries +|= 1;
    observeLookupEntry(work, entry.key, entry.value);
    if (!std.mem.startsWith(u8, entry.key, prefix)) return null;
    if (entry.value.len != 0) return error.InvalidDerivedEntry;
    if (entry.key.len > max_key_bytes) return error.LimitExceeded;
    var id = std.array_list.Managed(u8).init(allocator);
    defer id.deinit();
    const suffix = entry.key[prefix.len..];
    var offset: usize = 0;
    var terminated = false;
    while (offset < suffix.len) {
        const byte = suffix[offset];
        offset += 1;
        if (byte != 0) {
            try id.append(byte);
            continue;
        }
        if (offset == suffix.len) return error.InvalidDerivedEntry;
        const escape = suffix[offset];
        offset += 1;
        if (escape == 255) {
            try id.append(0);
            continue;
        }
        if (escape != 0 or offset != suffix.len) return error.InvalidDerivedEntry;
        terminated = true;
        break;
    }
    if (!terminated) return error.InvalidDerivedEntry;
    if (try iterator.next()) |next| {
        if (work) |w| w.index_entries +|= 1;
        observeLookupEntry(work, next.key, next.value);
        if (std.mem.startsWith(u8, next.key, prefix)) return error.DuplicateUniqueValue;
    }
    const key = try document.key(allocator, collection, id.items);
    errdefer allocator.free(key);
    if (work) |w| {
        w.key_codec_bytes +|= id.items.len +| key.len;
        w.document_gets +|= 1;
    }
    const encoded = try source.getInto(key, point_buffer, physical) orelse return error.MissingDerivedDocument;
    observeLookupEntry(work, key, encoded.value);
    return .{ .key = key, .value = encoded.value };
}

pub fn verifyGeneration(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8, generation: u64, limits: Limits) !VerifiedGeneration {
    return verifyGenerationObserved(allocator, snapshot, collection, generation, limits, null);
}

pub fn verifyGenerationObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8, generation: u64, limits: Limits, work: ?*AuditWork) !VerifiedGeneration {
    return verifyGenerationConfiguredObserved(allocator, snapshot, collection, generation, limits, work, .{});
}

pub fn verifyGenerationConfiguredObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8, generation: u64, limits: Limits, work: ?*AuditWork, config: Configuration) !VerifiedGeneration {
    const fields = config.equality_fields;
    const compound = config.compound_fields;
    try validateEqualityShape(fields);
    try validateCompoundShape(compound);
    if (generation == 0) return error.InvalidGeneration;
    var result: VerifiedGeneration = .{ .arena = std.heap.ArenaAllocator.init(allocator), .snapshot = snapshot.clone(), .definition = undefined, .collection = "", .generation = generation, .schema_fingerprint = undefined };
    errdefer result.deinit();
    const a = result.arena.allocator();
    const stored = try storedDefinitionObserved(a, snapshot, collection, work);
    result.definition = stored.definition;
    result.schema_fingerprint = stored.fingerprint;
    result.canonical_definition = try a.dupe(u8, stored.encoded);
    result.collection = try a.dupe(u8, collection);
    try validateEqualityFields(stored.definition, fields);
    try validateCompoundFields(stored.definition, compound);
    result.equality_fields = try copyEqualityFields(a, fields);
    result.compound_fields = try copyEqualityFields(a, compound);
    result.definition_binding = configuredBinding(stored.fingerprint, collection, generation, config);
    try auditGeneration(allocator, a, .{ .ram = snapshot }, stored.definition, collection, generation, limits, work, null, null, config);
    return result;
}

/// All schema/address/uniqueness/derived decisions share this implementation.
fn auditGeneration(allocator: std.mem.Allocator, a: std.mem.Allocator, source: read.Source, definition: schema.Definition, collection: []const u8, generation: u64, limits: Limits, work: ?*AuditWork, physical: ?*read.Work, reservation: ?read.BufferReservation, config: Configuration) !void {
    const fields = config.equality_fields;
    const compound = config.compound_fields;
    try validateEqualityShape(fields);
    try validateCompoundShape(compound);
    try validateEqualityFields(definition, fields);
    try validateCompoundFields(definition, compound);
    var unique = try View.initSourceObserved(allocator, source, definition, collection, limits, work, physical, reservation);
    defer unique.deinit();
    var expected: std.StringHashMapUnmanaged(void) = .{};
    defer expected.deinit(a);
    const doc_prefix = try documentPrefix(a, collection);
    var documents = try source.range(doc_prefix, null, physical, reservation);
    defer documents.deinit();
    var visited: usize = 0;
    var bytes: usize = 0;
    if (reservation) |owner| try owner.reserve(owner.context, read.value_capacity);
    defer if (reservation) |owner| owner.release(owner.context, read.value_capacity);
    var point_buffer: [read.value_capacity]u8 = undefined;
    const scratch_allocator = if (reservation) |owner| owner.allocator else allocator;
    const parse_buffer = try scratch_allocator.alloc(u8, 128 * 1024);
    defer scratch_allocator.free(parse_buffer);
    var parse = std.heap.FixedBufferAllocator.init(parse_buffer);
    while (try documents.next()) |entry| {
        try observeAuditedEntry(work, entry.key, entry.value, limits);
        if (!std.mem.startsWith(u8, entry.key, doc_prefix)) break;
        if (work) |w| w.document_visits +|= 1;
        if (visited == limits.max_visited) return error.LimitExceeded;
        visited += 1;
        if (work) |w| w.document_decodes +|= 1;
        parse.reset();
        try source.checkJson(parse.allocator(), entry.value);
        const decoded = document.decode(parse.allocator(), entry.value) catch |err| switch (err) {
            error.OutOfMemory => return error.ViewScratchLimit,
            else => return error.InvalidDocumentRecord,
        };
        if (!document.matchesAddress(decoded.header, collection, decoded.header.id)) return error.InvalidDocumentRecord;
        if (!std.mem.eql(u8, decoded.header.schema_id, definition.id) or decoded.header.schema_version == 0 or decoded.header.schema_version > definition.version) return error.SchemaMismatch;
        const canonical = try document.key(parse.allocator(), collection, decoded.header.id);
        if (!std.mem.eql(u8, canonical, entry.key)) return error.InvalidDocumentRecord;
        if (decoded.header.deleted) continue;
        try schema.validate(definition, decoded.body);
        for (0..(if (fields.len == 0) @as(usize, 1) else 2)) |mode| {
            for (definition.fields) |field| {
                if (if (mode == 0) !field.unique else !hasEqualityField(fields, field.name)) continue;
                const value = decoded.body.object.get(field.name) orelse continue;
                const key = try configuredEntryKey(a, generation, collection, field.name, value, decoded.header.id, mode == 1);
                bytes = std.math.add(usize, bytes, key.len) catch return error.LimitExceeded;
                if (expected.count() == limits.max_entries or bytes > limits.max_key_bytes) return error.LimitExceeded;
                const existing = try source.getInto(key, &point_buffer, physical) orelse return error.MissingDerivedEntry;
                try observeAuditedEntry(work, key, existing.value, limits);
                if (existing.value.len != 0) return error.InvalidDerivedEntry;
                try expected.put(a, key, {});
            }
        }
        if (compound.len != 0) {
            const key = try compoundBodyKey(a, generation, collection, compound, decoded.body, decoded.header.id);
            bytes = std.math.add(usize, bytes, key.len) catch return error.LimitExceeded;
            if (expected.count() == limits.max_entries or bytes > limits.max_key_bytes) return error.LimitExceeded;
            const existing = try source.getInto(key, &point_buffer, physical) orelse return error.MissingDerivedEntry;
            try observeAuditedEntry(work, key, existing.value, limits);
            if (existing.value.len != 0) return error.InvalidDerivedEntry;
            try expected.put(a, key, {});
        }
    }
    var count: usize = 0;
    for (0..3) |mode| {
        if (mode == 1 and fields.len == 0) continue;
        const prefix = if (mode == 2) try compoundCollectionPrefix(a, generation, collection) else try configuredCollectionPrefix(a, generation, collection, mode == 1);
        var derived = try source.range(prefix, null, physical, reservation);
        defer derived.deinit();
        while (try derived.next()) |entry| {
            try observeAuditedEntry(work, entry.key, entry.value, limits);
            if (!std.mem.startsWith(u8, entry.key, prefix)) break;
            if (work) |w| w.derived_visits +|= 1;
            if (count == limits.max_entries) return error.LimitExceeded;
            count += 1;
            if (entry.value.len != 0 or !expected.contains(entry.key)) return error.ExtraDerivedEntry;
        }
    }
    if (count != expected.count()) return error.MissingDerivedEntry;
}

/// Explicit native admission profile; global RAM/default limits are unchanged.
pub const native_admission_limits: Limits = .{ .max_visited = 2048, .max_documents = 16, .max_audited_key_bytes = 64 * 1024, .max_entries = 128, .max_key_bytes = 64 * 1024 };

pub const NativeVerifiedGeneration = struct {
    arena: std.heap.ArenaAllocator,
    pin: native.NativeReadView,
    definition: schema.Definition,
    collection: []const u8,
    generation: u64,
    schema_fingerprint: state.Hash,
    equality_fields: []const []const u8 = &.{},
    compound_fields: []const []const u8 = &.{},
    canonical_definition: []const u8,
    definition_binding: state.Hash,

    pub fn deinit(self: *NativeVerifiedGeneration) void {
        self.pin.deinit();
        self.arena.deinit();
    }
    pub fn definitionBytes(self: *const NativeVerifiedGeneration) usize {
        return self.canonical_definition.len +| self.collection.len +| @sizeOf(u64) +| (2 * @sizeOf(state.Hash)) +| equalityFieldBytes(self.equality_fields) +| equalityFieldBytes(self.compound_fields);
    }
    /// Value borrows caller buffer; key is owned by the returned Hit. The
    /// caller reserves that buffer through the same working owner before IO.
    pub fn lookupIntoObserved(self: *const NativeVerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, value: std.json.Value, max_key_bytes: usize, point_buffer: []u8, work: ?*LookupWork, physical: ?*read.Work, reservation: read.BufferReservation) !?VerifiedGeneration.Hit {
        if (self.compound_fields.len != 0) return error.UnsupportedEqualityQuery;
        if (self.equality_fields.len != 0) return error.UnsupportedEqualityQuery;
        try self.validateRoot(&self.pin);
        return lookupSource(allocator, .{ .disk = &self.pin }, self.definition, self.collection, self.generation, field, value, max_key_bytes, point_buffer, work, physical, reservation);
    }
    pub fn equalityCursorInto(self: *const NativeVerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, value: std.json.Value, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork, physical: ?*read.Work, reservation: read.BufferReservation) !EqualityCursor {
        try self.validateRoot(&self.pin);
        return equalityCursorSource(allocator, .{ .disk = &self.pin }, self.collection, self.generation, self.equality_fields, field, value, max_key_bytes, max_matches, work, physical, reservation);
    }
    pub fn compoundCursorInto(self: *const NativeVerifiedGeneration, allocator: std.mem.Allocator, values: [2]std.json.Value, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork, physical: ?*read.Work, reservation: read.BufferReservation) !EqualityCursor {
        try self.validateRoot(&self.pin);
        const normalized = try compoundValues(self.definition, self.compound_fields, values);
        return compoundCursorSource(allocator, .{ .disk = &self.pin }, self.collection, self.generation, self.compound_fields, normalized, max_key_bytes, max_matches, work, physical, reservation);
    }
    /// Process-open identity supplements every durable logical root field.
    /// Current authorization and installation authority belong to App custody.
    pub fn integerRangeCursorInto(self: *const NativeVerifiedGeneration, allocator: std.mem.Allocator, field: []const u8, bounds: IntegerBounds, max_key_bytes: usize, max_matches: usize, work: ?*LookupWork, physical: ?*read.Work, reservation: read.BufferReservation) !?EqualityCursor {
        try self.validateRoot(&self.pin);
        try validateIntegerField(self.definition, self.equality_fields, field);
        return integerRangeSource(allocator, .{ .disk = &self.pin }, self.collection, self.generation, field, bounds, max_key_bytes, max_matches, work, physical, reservation);
    }

    pub fn validateRoot(self: *const NativeVerifiedGeneration, view: *const native.NativeReadView) !void {
        if (self.generation == 0) return error.InvalidGeneration;
        if (self.pin.custodyNonce() != view.custodyNonce() or !std.meta.eql(self.pin.identity(), view.identity())) return error.StaleSnapshot;
        const binding = configuredBinding(self.schema_fingerprint, self.collection, self.generation, .{ .equality_fields = self.equality_fields, .compound_fields = self.compound_fields });
        if (!std.mem.eql(u8, &binding, &self.definition_binding)) return error.InvalidGeneration;
    }
};

pub fn verifyNativeGenerationObserved(allocator: std.mem.Allocator, view: *const native.NativeReadView, collection: []const u8, generation: u64, work: ?*AuditWork, physical: ?*read.Work, reservation: read.BufferReservation) !NativeVerifiedGeneration {
    return verifyNativeGenerationBudgetedObserved(allocator, view, collection, generation, 0, work, physical, reservation);
}

/// Includes a caller's counted schema-capacity preflight in the same key-work
/// quota. The offset can only reduce the frozen admission allowance.
pub fn verifyNativeGenerationBudgetedObserved(allocator: std.mem.Allocator, view: *const native.NativeReadView, collection: []const u8, generation: u64, prior_audited_key_bytes: usize, work: ?*AuditWork, physical: ?*read.Work, reservation: read.BufferReservation) !NativeVerifiedGeneration {
    return verifyNativeGenerationConfiguredBudgetedObserved(allocator, view, collection, generation, prior_audited_key_bytes, work, physical, reservation, .{});
}

pub fn verifyNativeGenerationConfiguredBudgetedObserved(allocator: std.mem.Allocator, view: *const native.NativeReadView, collection: []const u8, generation: u64, prior_audited_key_bytes: usize, work: ?*AuditWork, physical: ?*read.Work, reservation: read.BufferReservation, config: Configuration) !NativeVerifiedGeneration {
    const fields = config.equality_fields;
    const compound = config.compound_fields;
    try validateEqualityShape(fields);
    try validateCompoundShape(compound);
    if (prior_audited_key_bytes > native_admission_limits.max_audited_key_bytes.?) return error.LimitExceeded;
    var audit_limits = native_admission_limits;
    audit_limits.max_audited_key_bytes = native_admission_limits.max_audited_key_bytes.? - prior_audited_key_bytes;
    var actual: AuditWork = .{};
    defer mergeAudit(work, actual);
    if (generation == 0) return error.InvalidGeneration;
    const source: read.Source = .{ .disk = view };
    try source.validateBuffers();
    var result: NativeVerifiedGeneration = .{ .arena = std.heap.ArenaAllocator.init(allocator), .pin = try view.clone(), .definition = undefined, .collection = "", .generation = generation, .schema_fingerprint = undefined, .canonical_definition = "", .definition_binding = undefined };
    errdefer result.deinit();
    const a = result.arena.allocator();
    const address = try catalog.key(a, collection);
    {
        try reservation.reserve(reservation.context, read.value_capacity);
        defer reservation.release(reservation.context, read.value_capacity);
        var buffer: [read.value_capacity]u8 = undefined;
        const raw = try source.getInto(address, &buffer, physical) orelse return error.SchemaNotFound;
        actual.schema_loads +|= 1;
        try observeAuditedEntry(&actual, address, raw.value, audit_limits);
        // Own bytes before another native operation overwrites the point buffer.
        result.canonical_definition = try a.dupe(u8, raw.value);
    }
    try source.checkJson(a, result.canonical_definition);
    result.definition = try catalog.decode(a, result.canonical_definition);
    std.crypto.hash.sha2.Sha256.hash(result.canonical_definition, &result.schema_fingerprint, .{});
    result.collection = try a.dupe(u8, collection);
    try validateEqualityFields(result.definition, fields);
    try validateCompoundFields(result.definition, compound);
    result.equality_fields = try copyEqualityFields(a, fields);
    result.compound_fields = try copyEqualityFields(a, compound);
    result.definition_binding = configuredBinding(result.schema_fingerprint, collection, generation, config);
    try auditGeneration(allocator, a, source, result.definition, collection, generation, audit_limits, &actual, physical, reservation, config);
    return result;
}

/// Prepares an owned successor for the privileged canonical maintained lowerer.
/// The publication owner must bind the exact command hash and old/new root
/// nonces; this helper cannot install custody and cannot prove arbitrary deltas.
/// Schema decoding/ownership is preparation work, never a full collection audit.
pub fn advanceVerified(allocator: std.mem.Allocator, old: *const VerifiedGeneration, before: *const state.Snapshot, after: *const state.Snapshot) !VerifiedGeneration {
    return advanceVerifiedObserved(allocator, old, before, after, null);
}

pub fn advanceVerifiedObserved(allocator: std.mem.Allocator, old: *const VerifiedGeneration, before: *const state.Snapshot, after: *const state.Snapshot, work: ?*AuditWork) !VerifiedGeneration {
    try old.validateSnapshot(before);
    if (before.store != after.store or before.branch_id != after.branch_id or
        after.head <= before.head or after.observed_sequence <= before.observed_sequence or
        before.catalog_version != after.catalog_version or
        before.authorization_epoch != after.authorization_epoch) return error.StaleSnapshot;
    if (old.canonical_definition.len == 0) return error.SchemaMismatch;
    var canonical_hash: state.Hash = undefined;
    std.crypto.hash.sha2.Sha256.hash(old.canonical_definition, &canonical_hash, .{});
    if (!std.mem.eql(u8, &canonical_hash, &old.schema_fingerprint)) return error.SchemaMismatch;
    const expected_binding = configuredBinding(old.schema_fingerprint, old.collection, old.generation, .{ .equality_fields = old.equality_fields, .compound_fields = old.compound_fields });
    if (!std.mem.eql(u8, &expected_binding, &old.definition_binding)) return error.InvalidGeneration;
    var result: VerifiedGeneration = .{ .arena = std.heap.ArenaAllocator.init(allocator), .snapshot = after.clone(), .definition = undefined, .collection = "", .generation = old.generation, .schema_fingerprint = undefined };
    errdefer result.deinit();
    const a = result.arena.allocator();
    const stored = try storedDefinitionObserved(a, after, old.collection, work);
    if (!std.mem.eql(u8, &stored.fingerprint, &old.schema_fingerprint) or
        !std.mem.eql(u8, stored.encoded, old.canonical_definition)) return error.SchemaMismatch;
    result.definition = stored.definition;
    result.schema_fingerprint = stored.fingerprint;
    result.canonical_definition = try a.dupe(u8, stored.encoded);
    result.collection = try a.dupe(u8, old.collection);
    result.equality_fields = try copyEqualityFields(a, old.equality_fields);
    result.compound_fields = try copyEqualityFields(a, old.compound_fields);
    result.definition_binding = old.definition_binding;
    return result;
}

fn definitionBinding(schema_hash: state.Hash, collection: []const u8, generation: u64) state.Hash {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("rural.index-custody-definition/1");
    hasher.update(&schema_hash);
    var encoded: [8]u8 = undefined;
    std.mem.writeInt(u64, &encoded, generation, .little);
    hasher.update(&encoded);
    hasher.update(collection);
    return hasher.finalResult();
}

/// Separate opt-in scalar equality generation; existing unique bytes unchanged.
pub const equality_namespace = "__rural/index-equality/1/";
pub fn hasEqualityField(fields: []const []const u8, name: []const u8) bool {
    for (fields) |field| if (std.mem.eql(u8, field, name)) return true;
    return false;
}
pub fn equalEqualityFields(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| if (!std.mem.eql(u8, left, right)) return false;
    return true;
}
pub fn validateEqualityShape(fields: []const []const u8) !void {
    if (fields.len > 4) return error.InvalidEqualityFields;
    for (fields, 0..) |name, i| {
        try wire.validateIdentifier(name);
        if (i != 0 and std.mem.order(u8, fields[i - 1], name) != .lt) return error.InvalidEqualityFields;
    }
}
pub fn validateEqualityFields(definition: schema.Definition, fields: []const []const u8) !void {
    try validateEqualityShape(fields);
    for (fields) |name| {
        var found = false;
        for (definition.fields) |field| if (std.mem.eql(u8, field.name, name)) {
            if (field.primitive == .array or field.primitive == .object) return error.UnsupportedScalar;
            found = true;
            break;
        };
        if (!found) return error.UnknownIndexField;
    }
}
pub fn copyEqualityFields(a: std.mem.Allocator, fields: []const []const u8) ![]const []const u8 {
    if (fields.len == 0) return &.{};
    const owned = try a.alloc([]const u8, fields.len);
    var initialized: usize = 0;
    errdefer {
        for (owned[0..initialized]) |field| a.free(field);
        a.free(owned);
    }
    for (fields, 0..) |field, i| {
        owned[i] = try a.dupe(u8, field);
        initialized += 1;
    }
    return owned;
}
fn configuredBinding(schema_hash: state.Hash, collection: []const u8, generation: u64, config: Configuration) state.Hash {
    const single = singleConfiguredBinding(schema_hash, collection, generation, config.equality_fields);
    if (config.compound_fields.len == 0) return single;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("rural.index-compound-binding/1");
    hash.update(&single);
    var encoded: [8]u8 = undefined;
    std.mem.writeInt(u64, &encoded, config.compound_fields.len, .little);
    hash.update(&encoded);
    for (config.compound_fields) |field| {
        std.mem.writeInt(u64, &encoded, field.len, .little);
        hash.update(&encoded);
        hash.update(field);
    }
    return hash.finalResult();
}
fn singleConfiguredBinding(schema_hash: state.Hash, collection: []const u8, generation: u64, fields: []const []const u8) state.Hash {
    if (fields.len == 0) return definitionBinding(schema_hash, collection, generation);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("rural.index-equality-binding/1");
    hash.update(&definitionBinding(schema_hash, collection, generation));
    var encoded: [8]u8 = undefined;
    std.mem.writeInt(u64, &encoded, fields.len, .little);
    hash.update(&encoded);
    for (fields) |field| {
        std.mem.writeInt(u64, &encoded, field.len, .little);
        hash.update(&encoded);
        hash.update(field);
    }
    return hash.finalResult();
}
fn configuredCollectionPrefix(a: std.mem.Allocator, generation: u64, collection: []const u8, equality: bool) ![]u8 {
    if (!equality) return collectionPrefix(a, generation, collection);
    if (generation == 0) return error.InvalidGeneration;
    var out = std.array_list.Managed(u8).init(a);
    errdefer out.deinit();
    try out.appendSlice(equality_namespace);
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, generation, .big);
    try out.appendSlice(&bytes);
    try appendComponent(&out, collection);
    return out.toOwnedSlice();
}
pub fn equalityValuePrefix(a: std.mem.Allocator, generation: u64, collection: []const u8, field: []const u8, value: std.json.Value) ![]u8 {
    const prefix = try configuredCollectionPrefix(a, generation, collection, true);
    defer a.free(prefix);
    const scalar = try scalarKey(a, value);
    defer a.free(scalar);
    var out = std.array_list.Managed(u8).init(a);
    errdefer out.deinit();
    try out.appendSlice(prefix);
    try appendComponent(&out, field);
    try appendComponent(&out, scalar);
    return out.toOwnedSlice();
}
pub fn equalityEntryKey(a: std.mem.Allocator, generation: u64, collection: []const u8, field: []const u8, value: std.json.Value, id: []const u8) ![]u8 {
    const prefix = try equalityValuePrefix(a, generation, collection, field, value);
    defer a.free(prefix);
    var out = std.array_list.Managed(u8).init(a);
    errdefer out.deinit();
    try out.appendSlice(prefix);
    try appendComponent(&out, id);
    return out.toOwnedSlice();
}
fn configuredEntryKey(a: std.mem.Allocator, generation: u64, collection: []const u8, field: []const u8, value: std.json.Value, id: []const u8, equality: bool) ![]u8 {
    return if (equality) equalityEntryKey(a, generation, collection, field, value, id) else generationEntryKey(a, generation, collection, field, value, id);
}

pub fn equalityFieldBytes(fields: []const []const u8) usize {
    if (fields.len == 0) return 0;
    var total: usize = 8;
    for (fields) |field| total +|= 8 +| field.len;
    return total;
}
