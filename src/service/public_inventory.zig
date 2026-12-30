//! One bounded public inventory session borrows the existing cursor-root owner.
//! Caller serializes all methods and keeps admission/authorization outside tokens.
const std = @import("std");
const state = @import("../engine/state.zig");
const cursor = @import("../query/cursor.zig");
const inventory = @import("../model/inventory.zig");
const execute = @import("../query/execute.zig");
const document = @import("../model/document.zig");
const catalog = @import("../model/catalog.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
pub const codec = "rural.inventory/1";
pub const ordering = "storage-key-bytewise/1";
pub const max_sessions = 8;
pub const max_response_bytes = 65_536;
pub const max_retained_bytes = 512 * 1024;
pub const ttl_ms = 30_000;
var issued_handle: std.atomic.Value(u64) = .init(0);
fn nextHandle() !u64 {
    var previous = issued_handle.load(.monotonic);
    while (true) {
        if (previous == std.math.maxInt(u64)) return error.InventoryLimit;
        previous = issued_handle.cmpxchgWeak(previous, previous + 1, .monotonic, .monotonic) orelse return previous + 1;
    }
}
pub const Kind = enum { collections, schemas, documents, relations };
pub const Binding = struct {
    store_id: [16]u8,
    open_incarnation: u64,
    branch_id: u64,
    authority_epoch: u64,
    connection_id: u64,
    now_ms: u64,
    principal: []const u8 = "owner",
    can_write: bool = true,
};
pub const Request = struct { handle: u64, kind: Kind, collection: ?[]const u8 = null, continuation: ?u64 = null };
const Stream = struct {
    kind: Kind,
    collection: [160]u8 = undefined,
    collection_len: usize = 0,
    fn name(self: *const Stream) ?[]const u8 {
        return if (self.kind == .schemas or self.kind == .documents) self.collection[0..self.collection_len] else null;
    }
    fn matches(self: *const Stream, request: Request) bool {
        return self.kind == request.kind and sameOptional(self.name(), request.collection);
    }
};
const Session = struct {
    handle: u64,
    root: cursor.Token,
    plan_hash: [32]u8,
    binding: Binding,
    head: u64,
    expires_at_ms: u64,
    stream: ?Stream = null,
    terminal: bool = true,
    after: [970]u8 = undefined,
    after_len: usize = 0,
    continuation: ?u64 = null,
    next_page: u64 = 1,
    last_input: ?u64 = null,
    last_result: ?[]u8 = null,
    deliveries: usize = 0,
    visits: usize = 0,
    delivered_bytes: usize = 0,
};
pub const Store = struct {
    allocator: Allocator,
    roots: cursor.Store,
    sessions: [max_sessions]?Session = .{null} ** max_sessions,
    retained_bytes: usize = 0,
    pub fn init(a: Allocator) Store {
        return .{ .allocator = a, .roots = cursor.Store.init(a, max_sessions) };
    }
    pub fn deinit(self: *Store) void {
        for (&self.sessions) |*slot| if (slot.*) |*session| {
            self.destroy(session);
            slot.* = null;
        };
        self.roots.deinit();
    }
    fn destroy(self: *Store, session: *Session) void {
        _ = self.roots.discard(session.root);
        if (session.last_result) |bytes| {
            self.retained_bytes -= bytes.len;
            self.allocator.free(bytes);
        }
    }
    pub fn expire(self: *Store, now: u64) void {
        for (&self.sessions) |*slot| if (slot.*) |*session| if (now > session.expires_at_ms) {
            self.destroy(session);
            slot.* = null;
        };
    }
    /// Owner cleanup only: cancels an undisclosed open or a drained adapter's
    /// own tracked handle. No token grants admission or selects a different root.
    pub fn discard(self: *Store, handle: u64) bool {
        for (&self.sessions) |*slot| if (slot.*) |*session| if (session.handle == handle) {
            self.destroy(session);
            slot.* = null;
            return true;
        };
        return false;
    }
    /// Reclaim captures invalidated by actual service identity/authority change.
    /// This is owner cleanup, not authorization derived from a supplied token.
    pub fn invalidateContext(self: *Store, binding: Binding) void {
        for (&self.sessions) |*slot| if (slot.*) |*session| {
            if (!std.mem.eql(u8, &session.binding.store_id, &binding.store_id) or session.binding.open_incarnation != binding.open_incarnation or session.binding.authority_epoch != binding.authority_epoch) {
                self.destroy(session);
                slot.* = null;
            }
        };
    }
    pub fn validate(self: *Store, binding: Binding, handle: u64) !void {
        _ = try self.find(binding, handle);
    }
    fn admitted(binding: Binding) !void {
        if (!binding.can_write or !std.mem.eql(u8, binding.principal, "owner")) return error.Forbidden;
        if (!contracts.isDataBranch(binding.branch_id)) return error.Forbidden;
    }
    fn find(self: *Store, binding: Binding, handle: u64) !*Session {
        try admitted(binding);
        self.expire(binding.now_ms);
        for (&self.sessions) |*slot| if (slot.*) |*session| if (session.handle == handle) {
            const expected = session.binding;
            if (!std.mem.eql(u8, &expected.store_id, &binding.store_id) or expected.open_incarnation != binding.open_incarnation or expected.branch_id != binding.branch_id or expected.authority_epoch != binding.authority_epoch) return error.StaleInventory;
            return session;
        };
        return error.StaleInventory;
    }
    pub const Opened = struct { bytes: []u8, handle: u64 };
    /// Compatibility composition call; ownership rules match openCaptured.
    pub fn open(self: *Store, a: Allocator, binding: Binding, snapshot: state.Snapshot, request_id: []const u8) ![]u8 {
        return (try self.openCaptured(a, binding, snapshot, request_id)).bytes;
    }
    /// Snapshot transfers only on success; caller must roll back the returned
    /// handle on any further manager failure before delivery.
    pub fn openCaptured(self: *Store, a: Allocator, binding: Binding, snapshot: state.Snapshot, request_id: []const u8) !Opened {
        try admitted(binding);
        _ = try wire.parseRequestId(request_id);
        self.expire(binding.now_ms);
        if (snapshot.branch_id != binding.branch_id) return error.InventoryLimit;
        var count: usize = 0;
        var available: ?usize = null;
        for (self.sessions, 0..) |slot, index| if (slot) |session| {
            if (session.binding.connection_id == binding.connection_id) count += 1;
        } else if (available == null) {
            available = index;
        };
        if (count >= 2 or available == null) return error.InventoryLimit;
        const expires_at_ms = std.math.add(u64, binding.now_ms, ttl_ms) catch return error.InventoryLimit;
        var retained_binding = binding;
        retained_binding.principal = "owner";
        var session: Session = .{ .handle = try nextHandle(), .root = 0, .plan_hash = undefined, .binding = retained_binding, .head = snapshot.head, .expires_at_ms = expires_at_ms };
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const temp = arena.allocator();
        const result = try object(temp);
        try put(temp, result, "codec", str(codec));
        try put(temp, result, "handle", str(try decimal(temp, session.handle)));
        try put(temp, result, "view", try view(temp, &session));
        try put(temp, result, "order", str(ordering));
        try put(temp, result, "expires_at_ms", str(try decimal(temp, session.expires_at_ms)));
        const bytes = try response(a, request_id, try encode(temp, result.*));
        errdefer a.free(bytes);
        std.crypto.hash.sha2.Sha256.hash(bytes, &session.plan_hash, .{});
        session.root = try self.roots.retain(snapshot, session.plan_hash, "owner", null, binding.authority_epoch, session.expires_at_ms);
        self.sessions[available.?] = session;
        return .{ .bytes = bytes, .handle = session.handle };
    }
    pub fn release(self: *Store, a: Allocator, binding: Binding, handle: u64, request_id: []const u8) ![]u8 {
        _ = try wire.parseRequestId(request_id);
        const session = try self.find(binding, handle);
        const bytes = try std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"request_id\":\"{s}\",\"ok\":true,\"result\":{{\"codec\":\"{s}\",\"handle\":\"{d}\",\"released\":true}}}}", .{ contracts.protocol, request_id, codec, handle });
        self.destroy(session);
        for (&self.sessions) |*slot| if (slot.*) |value| if (value.handle == handle) {
            slot.* = null;
            break;
        };
        return bytes;
    }
    pub fn page(self: *Store, a: Allocator, binding: Binding, request: Request, request_id: []const u8, budget: ?execute.Budget) ![]u8 {
        _ = try wire.parseRequestId(request_id);
        const session = try self.find(binding, request.handle);
        try validateStream(request);
        if (session.stream) |*stream| {
            if (stream.matches(request) and session.last_result != null and request.continuation == session.last_input) {
                try checkpoint(budget);
                const bytes = try response(a, request_id, session.last_result.?);
                errdefer a.free(bytes);
                try charge(session, bytes.len);
                return bytes;
            }
            if (!session.terminal and (!stream.matches(request) or request.continuation != session.continuation)) return error.InvalidInventoryStream;
        }
        if (session.terminal and request.continuation != null) return error.InvalidInventoryStream;
        if (session.next_page == 0 or session.deliveries >= 4096 or session.visits >= 10_000_000) return error.InventoryBudgetExhausted;
        const snapshot = try self.roots.borrow(session.root, session.plan_hash, "owner", null, binding.authority_epoch, binding.now_ms);
        const after: ?[]const u8 = if (!session.terminal and session.after_len != 0) session.after[0..session.after_len] else null;
        var max_rows: usize = 200;
        var work: usize = 0;
        while (true) {
            try checkpoint(budget);
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const temp = arena.allocator();
            const visits_left = @min(100_000 -| work, 10_000_000 -| session.visits);
            if (visits_left == 0) return error.InventoryBudgetExhausted;
            const composed = compose(temp, snapshot, request, after, .{ .max_rows = max_rows, .max_bytes = 64 * 1024, .max_visited = visits_left, .budget = budget }) catch |err| {
                // Failed owner calls cannot report their final visit count.
                // Keep their finite reservation charged; never silently reset.
                session.visits += visits_left;
                return err;
            };
            session.visits += composed.visited;
            work += composed.visited;
            if (composed.continuation) |key| if (key.len > session.after.len) return error.InvalidInventoryStream;
            const next: ?u64 = if (composed.complete) null else session.next_page +% 1;
            if (!composed.complete and next.? == 0) return error.InventoryBudgetExhausted;
            const result = try object(temp);
            try put(temp, result, "codec", str(codec));
            try put(temp, result, "handle", str(try decimal(temp, session.handle)));
            try put(temp, result, "view", try view(temp, session));
            try put(temp, result, "order", str(ordering));
            try put(temp, result, "kind", str(@tagName(request.kind)));
            try put(temp, result, "collection", if (request.collection) |name| str(name) else .null);
            try put(temp, result, "page", str(try decimal(temp, session.next_page)));
            try put(temp, result, "rows", composed.rows);
            try put(temp, result, "complete", .{ .bool = composed.complete });
            try put(temp, result, "continuation", if (next) |n| str(try decimal(temp, n)) else .null);
            try put(temp, result, "visited", str(try decimal(temp, composed.visited)));
            const result_len = try encodedLength(result.*);
            const outer_len = try responseLength(request_id, result_len);
            if (outer_len > max_response_bytes) {
                if (max_rows == 1 or composed.rows.array.items.len <= 1) return error.ResponseTooLarge;
                max_rows = @max(1, composed.rows.array.items.len / 2);
                continue;
            }
            if (result_len > max_retained_bytes -| self.retained_bytes) return error.InventoryLimit;
            if (outer_len > 64 * 1024 * 1024 -| session.delivered_bytes) return error.InventoryBudgetExhausted;
            const encoded = try encode(temp, result.*);
            const bytes = try response(a, request_id, encoded);
            errdefer a.free(bytes);
            const retained = try self.allocator.dupe(u8, encoded);
            errdefer self.allocator.free(retained);
            try checkpoint(budget);
            // Publication is all-or-nothing; every fallible operation precedes it.
            try charge(session, bytes.len);
            if (session.last_result) |old| {
                self.retained_bytes -= old.len;
                self.allocator.free(old);
            }
            self.retained_bytes += retained.len;
            session.last_result = retained;
            var stream: Stream = .{ .kind = request.kind };
            if (request.collection) |name| {
                @memcpy(stream.collection[0..name.len], name);
                stream.collection_len = name.len;
            }
            session.stream = stream;
            session.last_input = request.continuation;
            session.terminal = composed.complete;
            session.continuation = next;
            session.after_len = 0;
            if (composed.continuation) |key| {
                @memcpy(session.after[0..key.len], key);
                session.after_len = key.len;
            }
            session.next_page +%= 1;
            return bytes;
        }
    }
};
fn charge(session: *Session, bytes: usize) !void {
    if (session.deliveries >= 4096 or bytes > 64 * 1024 * 1024 -| session.delivered_bytes) return error.InventoryBudgetExhausted;
    session.deliveries += 1;
    session.delivered_bytes += bytes;
}
fn sameOptional(left: ?[]const u8, right: ?[]const u8) bool {
    if (left == null or right == null) return left == null and right == null;
    return std.mem.eql(u8, left.?, right.?);
}
fn validateStream(request: Request) !void {
    if (request.kind == .documents or request.kind == .schemas) {
        const collection = request.collection orelse return error.InvalidInventoryStream;
        try document.validateAddress(collection, "inventory");
    } else if (request.collection != null) return error.InvalidInventoryStream;
}
const Composed = struct { rows: Value, complete: bool, continuation: ?[]const u8, visited: usize };
fn compose(a: Allocator, snapshot: *const state.Snapshot, request: Request, after: ?[]const u8, limits: execute.DocumentPageLimits) !Composed {
    var rows: Value = .{ .array = .init(a) };
    switch (request.kind) {
        .collections => {
            var page = try inventory.collectionPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .after_key = after }, limits);
            defer page.deinit();
            for (page.rows.items) |row| {
                const value = try object(a);
                try put(a, value, "key_hex", str(try hex(a, row.key)));
                try put(a, value, "collection", str(try a.dupe(u8, row.collection)));
                try put(a, value, "schema_present", .{ .bool = row.schema_present });
                try put(a, value, "documents_present", .{ .bool = row.documents_present });
                try rows.array.append(value.*);
            }
            return .{ .rows = rows, .complete = page.complete, .continuation = if (page.continuation) |key| try a.dupe(u8, key) else null, .visited = page.visited };
        },
        .documents => {
            var page = try execute.documentPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .collection = request.collection.?, .after_key = after }, limits);
            defer page.deinit();
            for (page.rows.items) |row| try rows.array.append(try rawRow(a, row.key, row.encoded));
            return .{ .rows = rows, .complete = page.complete, .continuation = if (page.continuation) |key| try a.dupe(u8, key) else null, .visited = page.visited };
        },
        .relations => {
            var page = try inventory.relationPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .after_key = after }, limits);
            defer page.deinit();
            for (page.rows.items) |row| try rows.array.append(try rawRow(a, row.key, row.encoded));
            return .{ .rows = rows, .complete = page.complete, .continuation = if (page.continuation) |key| try a.dupe(u8, key) else null, .visited = page.visited };
        },
        .schemas => {
            try checkpoint(limits.budget);
            const key = try catalog.key(a, request.collection.?);
            if (snapshot.data.get(key)) |encoded| {
                _ = try catalog.decode(a, encoded);
                try rows.array.append(try rawRow(a, key, encoded));
            }
            return .{ .rows = rows, .complete = true, .continuation = null, .visited = 1 };
        },
    }
}
fn checkpoint(budget: ?execute.Budget) !void {
    if (budget) |b| try b.checkpoint(b.context);
}
fn str(text: []const u8) Value {
    return .{ .string = text };
}
fn decimal(a: Allocator, n: anytype) ![]u8 {
    return std.fmt.allocPrint(a, "{d}", .{n});
}
fn object(a: Allocator) !*Value {
    const value = try a.create(Value);
    value.* = .{ .object = .{} };
    return value;
}
fn put(a: Allocator, value: *Value, name: []const u8, item: Value) !void {
    try value.object.put(a, name, item);
}
fn hex(a: Allocator, bytes: []const u8) ![]u8 {
    const output = try a.alloc(u8, bytes.len * 2);
    const digits = "0123456789abcdef";
    for (bytes, 0..) |byte, index| {
        output[index * 2] = digits[byte >> 4];
        output[index * 2 + 1] = digits[byte & 15];
    }
    return output;
}
fn rawRow(a: Allocator, key: []const u8, bytes: []const u8) !Value {
    const result = try object(a);
    try put(a, result, "key_hex", str(try hex(a, key)));
    const encoded = try a.alloc(u8, std.base64.standard.Encoder.calcSize(bytes.len));
    _ = std.base64.standard.Encoder.encode(encoded, bytes);
    try put(a, result, "encoded_base64", str(encoded));
    try put(a, result, "raw_length", str(try decimal(a, bytes.len)));
    return result.*;
}
fn view(a: Allocator, session: *const Session) !Value {
    const result = try object(a);
    try put(a, result, "store_id", str(try hex(a, &session.binding.store_id)));
    try put(a, result, "open_incarnation", str(try decimal(a, session.binding.open_incarnation)));
    try put(a, result, "branch_id", str(try decimal(a, session.binding.branch_id)));
    try put(a, result, "head", str(try decimal(a, session.head)));
    try put(a, result, "authority_epoch", str(try decimal(a, session.binding.authority_epoch)));
    return result.*;
}
fn encodedLength(value: Value) !usize {
    var buffer: [64]u8 = undefined;
    var count: std.Io.Writer.Discarding = .init(&buffer);
    try std.json.Stringify.value(value, .{}, &count.writer);
    return std.math.cast(usize, count.fullCount()) orelse error.ResponseTooLarge;
}
fn encode(a: Allocator, value: Value) ![]u8 {
    return std.json.Stringify.valueAlloc(a, value, .{});
}
fn responseLength(request_id: []const u8, result_len: usize) !usize {
    const prefix = "{\"protocol\":\"" ++ contracts.protocol ++ "\",\"request_id\":\"";
    return prefix.len + request_id.len + "\",\"ok\":true,\"result\":".len + result_len + 1;
}
fn response(a: Allocator, request_id: []const u8, result: []const u8) ![]u8 {
    _ = try wire.parseRequestId(request_id);
    if (try responseLength(request_id, result.len) > max_response_bytes) return error.ResponseTooLarge;
    return std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"request_id\":\"{s}\",\"ok\":true,\"result\":{s}}}", .{ contracts.protocol, request_id, result });
}
