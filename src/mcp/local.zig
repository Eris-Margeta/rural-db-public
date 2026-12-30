//! Fixed-scope stdio adapter. Only the sole service owns database files.
const std = @import("std");
const Session = @import("../client/session.zig").Session;
const client = @import("../client/client.zig");
const view = @import("../client/view.zig");
const wire = @import("../product/wire.zig");
const document = @import("../model/document.zig");
const query = @import("../query/plan.zig");
const server = @import("server.zig");
const tools = @import("tools.zig");
const framing = @import("framing.zig");
const plans = @import("plans.zig");
const A = std.mem.Allocator;
const Value = std.json.Value;
pub const request_memory_bytes = 16 * 1024 * 1024;
pub const advertised_tools: []const tools.Name = &.{ .catalog, .query, .context, .expand, .changes };

/// Returns an owned wire request. Arguments can never override launch authority.
pub fn buildQuery(a: A, collection: []const u8, identity: [16]u8, arguments: Value) ![]u8 {
    try document.validateAddress(collection, "query");
    if (arguments != .object) return error.InvalidArguments;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const temp = arena.allocator();
    var plan: query.Plan = .{ .branch_id = 1, .collection = collection, .limit = 200 };
    var iter = arguments.object.iterator();
    while (iter.next()) |entry| {
        const key = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        if (std.mem.eql(u8, key, "limit")) {
            plan.limit = std.math.cast(usize, try wire.parseDecimal(try string(value))) orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, key, "predicates")) {
            if (value != .array or value.array.items.len > 32) return error.InvalidArguments;
            const predicates = try temp.alloc(query.Predicate, value.array.items.len);
            for (value.array.items, predicates) |item, *predicate| {
                if (item != .object) return error.InvalidArguments;
                try only(item.object, &.{ "operator", "field", "value" });
                const operator = try string(item.object.get("operator") orelse return error.InvalidArguments);
                const field = try string(item.object.get("field") orelse return error.InvalidArguments);
                if (std.mem.eql(u8, operator, "exists")) {
                    if (item.object.contains("value")) return error.InvalidArguments;
                    predicate.* = .{ .exists = field };
                } else predicate.* = .{ .compare = .{ .operator = std.meta.stringToEnum(query.Comparison, operator) orelse return error.InvalidArguments, .field = field, .value = item.object.get("value") orelse return error.InvalidArguments } };
            }
            plan.predicates = predicates;
        } else if (std.mem.eql(u8, key, "projection")) {
            if (value != .array or value.array.items.len > 64) return error.InvalidArguments;
            const fields = try temp.alloc([]const u8, value.array.items.len);
            for (value.array.items, fields) |item, *field| field.* = try string(item);
            plan.projection = fields;
        } else if (std.mem.eql(u8, key, "sort")) {
            if (value != .object) return error.InvalidArguments;
            try only(value.object, &.{ "field", "descending" });
            const descending = value.object.get("descending") orelse Value{ .bool = false };
            if (descending != .bool) return error.InvalidArguments;
            plan.sort = .{ .field = try string(value.object.get("field") orelse return error.InvalidArguments), .descending = descending.bool };
        } else return error.ScopeOverride;
    }
    try query.validate(plan, .{});
    var bound: std.json.ObjectMap = .{};
    iter = arguments.object.iterator();
    while (iter.next()) |entry| try bound.put(temp, entry.key_ptr.*, entry.value_ptr.*);
    try bound.put(temp, "collection", .{ .string = collection });
    const request_id = std.fmt.bytesToHex(identity, .lower);
    return std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &request_id, .branch_id = "1", .operation = "query", .arguments = Value{ .object = bound } }, .{});
}

/// Returns an owned wire request for `catalog`. Arguments cannot override launch scope.
pub fn buildCatalog(a: A, identity: [16]u8, arguments: Value) ![]u8 {
    if (arguments != .object) return error.InvalidArguments;
    var iter = arguments.object.iterator();
    var has_kind = false;
    while (iter.next()) |entry| {
        const key = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        if (std.mem.eql(u8, key, "kind")) {
            const kind = try string(value);
            if (!std.mem.eql(u8, kind, "schema") and !std.mem.eql(u8, kind, "metric") and !std.mem.eql(u8, kind, "collection"))
                return error.InvalidArguments;
            has_kind = true;
        } else if (std.mem.eql(u8, key, "name_prefix")) {
            const prefix = try string(value);
            if (prefix.len > 64 or !std.unicode.utf8ValidateSlice(prefix)) return error.InvalidArguments;
        } else if (std.mem.eql(u8, key, "limit")) {
            const limit = std.math.cast(usize, try wire.parseDecimal(try string(value))) orelse return error.LimitExceeded;
            if (limit == 0 or limit > 200) return error.LimitExceeded;
        } else return error.ScopeOverride;
    }
    if (!has_kind) return error.InvalidArguments;
    const request_id = std.fmt.bytesToHex(identity, .lower);
    return std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &request_id, .branch_id = "1", .operation = "catalog", .arguments = arguments }, .{});
}

/// Returns an owned wire request for `context`. Launch collection is injected by the adapter.
pub fn buildContext(a: A, collection: []const u8, identity: [16]u8, arguments: Value) ![]u8 {
    try document.validateAddress(collection, "query");
    if (arguments != .object) return error.InvalidArguments;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const temp = arena.allocator();
    var plan: query.Plan = .{ .branch_id = 1, .collection = collection, .limit = 50 };
    var has_purpose = false;
    var iter = arguments.object.iterator();
    while (iter.next()) |entry| {
        const key = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        if (std.mem.eql(u8, key, "purpose")) {
            const purpose = try string(value);
            if (purpose.len == 0 or purpose.len > 256 or !std.unicode.utf8ValidateSlice(purpose)) return error.InvalidArguments;
            has_purpose = true;
        } else if (std.mem.eql(u8, key, "max_facts")) {
            const v = std.math.cast(usize, try wire.parseDecimal(try string(value))) orelse return error.LimitExceeded;
            if (v == 0 or v > 32) return error.LimitExceeded;
        } else if (std.mem.eql(u8, key, "max_handles")) {
            const v = std.math.cast(usize, try wire.parseDecimal(try string(value))) orelse return error.LimitExceeded;
            if (v == 0 or v > 16) return error.LimitExceeded;
        } else if (std.mem.eql(u8, key, "limit")) {
            plan.limit = std.math.cast(usize, try wire.parseDecimal(try string(value))) orelse return error.LimitExceeded;
        } else if (std.mem.eql(u8, key, "predicates")) {
            if (value != .array or value.array.items.len > 32) return error.InvalidArguments;
            const predicates = try temp.alloc(query.Predicate, value.array.items.len);
            for (value.array.items, predicates) |item, *predicate| {
                if (item != .object) return error.InvalidArguments;
                try only(item.object, &.{ "operator", "field", "value" });
                const operator = try string(item.object.get("operator") orelse return error.InvalidArguments);
                const field = try string(item.object.get("field") orelse return error.InvalidArguments);
                if (std.mem.eql(u8, operator, "exists")) {
                    if (item.object.contains("value")) return error.InvalidArguments;
                    predicate.* = .{ .exists = field };
                } else predicate.* = .{ .compare = .{ .operator = std.meta.stringToEnum(query.Comparison, operator) orelse return error.InvalidArguments, .field = field, .value = item.object.get("value") orelse return error.InvalidArguments } };
            }
            plan.predicates = predicates;
        } else if (std.mem.eql(u8, key, "projection")) {
            if (value != .array or value.array.items.len > 64) return error.InvalidArguments;
            const fields = try temp.alloc([]const u8, value.array.items.len);
            for (value.array.items, fields) |item, *field| field.* = try string(item);
            plan.projection = fields;
        } else if (std.mem.eql(u8, key, "sort")) {
            if (value != .object) return error.InvalidArguments;
            try only(value.object, &.{ "field", "descending" });
            const descending = value.object.get("descending") orelse Value{ .bool = false };
            if (descending != .bool) return error.InvalidArguments;
            plan.sort = .{ .field = try string(value.object.get("field") orelse return error.InvalidArguments), .descending = descending.bool };
        } else return error.ScopeOverride;
    }
    if (!has_purpose) return error.InvalidArguments;
    try query.validate(plan, .{});
    var bound: std.json.ObjectMap = .{};
    iter = arguments.object.iterator();
    while (iter.next()) |entry| try bound.put(temp, entry.key_ptr.*, entry.value_ptr.*);
    try bound.put(temp, "collection", .{ .string = collection });
    const request_id = std.fmt.bytesToHex(identity, .lower);
    return std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &request_id, .branch_id = "1", .operation = "context", .arguments = Value{ .object = bound } }, .{});
}

/// Returns an owned wire request for `expand`. Scope comes strictly from the handle.
pub fn buildExpand(a: A, identity: [16]u8, arguments: Value) ![]u8 {
    if (arguments != .object) return error.InvalidArguments;
    var iter = arguments.object.iterator();
    var has_handle = false;
    while (iter.next()) |entry| {
        const key = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        if (std.mem.eql(u8, key, "handle")) {
            const handle = try string(value);
            if (handle.len == 0 or handle.len > 128 or !std.unicode.utf8ValidateSlice(handle)) return error.InvalidArguments;
            has_handle = true;
        } else if (std.mem.eql(u8, key, "limit")) {
            const limit = std.math.cast(usize, try wire.parseDecimal(try string(value))) orelse return error.LimitExceeded;
            if (limit == 0 or limit > 200) return error.LimitExceeded;
        } else return error.ScopeOverride;
    }
    if (!has_handle) return error.InvalidArguments;
    const request_id = std.fmt.bytesToHex(identity, .lower);
    return std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &request_id, .branch_id = "1", .operation = "expand", .arguments = arguments }, .{});
}
fn string(value: Value) ![]const u8 {
    return if (value == .string) value.string else error.InvalidArguments;
}
fn only(object: std.json.ObjectMap, allowed: []const []const u8) !void {
    var iter = object.iterator();
    while (iter.next()) |entry| {
        var found = false;
        for (allowed) |key| if (std.mem.eql(u8, key, entry.key_ptr.*)) {
            found = true;
            break;
        };
        if (!found) return error.InvalidArguments;
    }
}

fn encodeArguments(a: A, arguments: Value) ![]u8 {
    return std.json.Stringify.valueAlloc(a, arguments, .{});
}

fn stableResultBytes(a: A, root: Value) ![]u8 {
    if (root != .object) return error.InvalidArguments;
    const result = root.object.get("result") orelse Value{ .null = {} };
    const view_value = root.object.get("view") orelse Value{ .null = {} };
    return std.json.Stringify.valueAlloc(a, .{ .result = result, .view = view_value }, .{});
}

fn parseChangesArgs(arguments: Value) !struct { plan_id: []const u8, cursor: ?[]const u8, limit: usize } {
    if (arguments != .object) return error.InvalidArguments;
    try only(arguments.object, &.{ "plan_id", "cursor", "limit" });
    const plan_id = try string(arguments.object.get("plan_id") orelse return error.InvalidArguments);
    if (plan_id.len == 0 or plan_id.len > 64) return error.InvalidArguments;
    const cursor = if (arguments.object.get("cursor")) |value| try string(value) else null;
    var limit: usize = 50;
    if (arguments.object.get("limit")) |value| {
        limit = std.math.cast(usize, try wire.parseDecimal(try string(value))) orelse return error.InvalidArguments;
        if (limit < 1 or limit > 200) return error.InvalidArguments;
    }
    return .{ .plan_id = plan_id, .cursor = cursor, .limit = limit };
}

fn encodeCursor(a: A, plan_id_hex: []const u8, coverage: u64, authority: u64, result_hash: [32]u8) ![]u8 {
    const hash_hex = std.fmt.bytesToHex(result_hash, .lower);
    return std.fmt.allocPrint(a, "1:{s}:{d}:{d}:{s}", .{ plan_id_hex, coverage, authority, &hash_hex });
}

fn decodeCursor(cursor: []const u8, plan_id_hex: []const u8) !struct { coverage: u64, authority: u64, result_hash: [32]u8 } {
    var parts = std.mem.splitScalar(u8, cursor, ':');
    const version = parts.next() orelse return error.InvalidArguments;
    const plan = parts.next() orelse return error.InvalidArguments;
    const coverage_s = parts.next() orelse return error.InvalidArguments;
    const authority_s = parts.next() orelse return error.InvalidArguments;
    const hash_s = parts.next() orelse return error.InvalidArguments;
    if (parts.next() != null) return error.InvalidArguments;
    if (!std.mem.eql(u8, version, "1")) return error.InvalidArguments;
    if (!std.mem.eql(u8, plan, plan_id_hex)) return error.InvalidArguments;
    var result_hash: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&result_hash, hash_s);
    return .{
        .coverage = try std.fmt.parseInt(u64, coverage_s, 10),
        .authority = try std.fmt.parseInt(u64, authority_s, 10),
        .result_hash = result_hash,
    };
}

const Context = struct {
    allocator: A,
    durable: A,
    io: std.Io,
    session: Session,
    collection: []const u8,
    plans: *plans.Table,
    fn call(raw: ?*anyopaque, scope: tools.Scope, invocation: tools.Invocation) ![]const u8 {
        const self: *Context = @ptrCast(@alignCast(raw.?));
        if (scope.can_write or scope.branch_id != 1 or scope.collection == null or !std.mem.eql(u8, scope.collection.?, self.collection)) return error.ScopeOverride;
        return switch (invocation.name) {
            .catalog => self.catalog(scope, invocation.arguments),
            .query => self.query(scope, invocation.arguments),
            .context => self.context(scope, invocation.arguments),
            .expand => self.expand(scope, invocation.arguments),
            .changes => self.changes(scope, invocation.arguments),
            else => error.ScopeOverride,
        };
    }

    fn catalog(self: *Context, scope: tools.Scope, arguments: Value) ![]const u8 {
        _ = scope;
        var identity: [16]u8 = undefined;
        try self.io.randomSecure(&identity);
        const body = buildCatalog(self.allocator, identity, arguments) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Invalid catalog arguments."),
        };
        return self.forwardResult(body);
    }

    fn context(self: *Context, scope: tools.Scope, arguments: Value) ![]const u8 {
        _ = scope;
        var identity: [16]u8 = undefined;
        try self.io.randomSecure(&identity);
        const body = buildContext(self.allocator, self.collection, identity, arguments) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Invalid context arguments."),
        };
        return self.forwardResult(body);
    }

    fn expand(self: *Context, scope: tools.Scope, arguments: Value) ![]const u8 {
        _ = scope;
        var identity: [16]u8 = undefined;
        try self.io.randomSecure(&identity);
        const body = buildExpand(self.allocator, identity, arguments) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Invalid expand arguments."),
        };
        return self.forwardResult(body);
    }

    fn forwardResult(self: *Context, body: []const u8) ![]const u8 {
        var response = self.session.send(self.allocator, self.io, .query, body, 10_000) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Service unavailable; restart the adapter after restoring the service."),
        };
        defer response.deinit();
        if (!response.ok) {
            const text = try std.json.Stringify.valueAlloc(self.allocator, response.parsed.value, .{});
            return std.json.Stringify.valueAlloc(self.allocator, .{ .content = .{.{ .type = "text", .text = text }}, .isError = true }, .{});
        }
        const result_value = response.parsed.value.object.get("result") orelse return errorResult(self.allocator, "Invalid service result.");
        const text = try std.json.Stringify.valueAlloc(self.allocator, result_value, .{});
        return std.json.Stringify.valueAlloc(self.allocator, .{
            .content = .{.{ .type = "text", .text = text }},
            .isError = false,
        }, .{});
    }

    fn query(self: *Context, scope: tools.Scope, arguments: Value) ![]const u8 {
        _ = scope;
        var identity: [16]u8 = undefined;
        try self.io.randomSecure(&identity);
        const args_json = try encodeArguments(self.allocator, arguments);
        const body = buildQuery(self.allocator, self.collection, identity, arguments) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Invalid query arguments."),
        };
        var response = self.session.send(self.allocator, self.io, .query, body, 10_000) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Service unavailable; restart the adapter after restoring the service."),
        };
        defer response.deinit();
        const text = try std.json.Stringify.valueAlloc(self.allocator, response.parsed.value, .{});
        if (!response.ok) {
            return std.json.Stringify.valueAlloc(self.allocator, .{ .content = .{.{ .type = "text", .text = text }}, .isError = true }, .{});
        }
        var snapshot = view.decode(self.allocator, &response, self.session.descriptor.store_id, 1, self.collection) catch {
            return errorResult(self.allocator, "Invalid query view.");
        };
        defer snapshot.deinit(self.allocator);
        const stable = try stableResultBytes(self.allocator, response.parsed.value);
        const result_hash = plans.hashResult(stable);
        const plan_id = self.plans.save(args_json, result_hash, snapshot.stamp.coverage_position, snapshot.stamp.authority_epoch, self.io) catch |err| switch (err) {
            error.OutOfMemory => return err,
            error.LimitExceeded => return errorResult(self.allocator, "Saved plan limit reached; restart the adapter."),
            else => return errorResult(self.allocator, "Invalid query arguments."),
        };
        const plan_hex = std.fmt.bytesToHex(plan_id, .lower);
        const meta = try std.fmt.allocPrint(self.allocator, "{{\"plan_id\":\"{s}\",\"contract\":\"mcp-changes-v1\"}}", .{&plan_hex});
        return std.json.Stringify.valueAlloc(self.allocator, .{
            .content = .{
                .{ .type = "text", .text = text },
                .{ .type = "text", .text = meta },
            },
            .isError = false,
        }, .{});
    }

    fn changes(self: *Context, scope: tools.Scope, arguments: Value) ![]const u8 {
        const parsed = parseChangesArgs(arguments) catch return errorResult(self.allocator, "Invalid changes arguments.");
        const saved = self.plans.get(parsed.plan_id) orelse return errorResult(self.allocator, "Unknown plan.");
        if (saved.authority_epoch != scope.authority_epoch) return errorResult(self.allocator, "Authority changed; resnapshot with query.");
        if (parsed.cursor) |cursor| {
            const decoded = decodeCursor(cursor, parsed.plan_id) catch return errorResult(self.allocator, "Invalid cursor.");
            if (decoded.authority != saved.authority_epoch or decoded.coverage != saved.coverage_position or !std.mem.eql(u8, &decoded.result_hash, &saved.result_hash)) {
                return errorResult(self.allocator, "Stale cursor; resnapshot with query.");
            }
        }
        var args_parsed = std.json.parseFromSlice(Value, self.allocator, saved.arguments_json, .{ .allocate = .alloc_always, .parse_numbers = false }) catch {
            return errorResult(self.allocator, "Invalid saved plan.");
        };
        defer args_parsed.deinit();
        var identity: [16]u8 = undefined;
        try self.io.randomSecure(&identity);
        const body = buildQuery(self.allocator, self.collection, identity, args_parsed.value) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Invalid saved plan."),
        };
        var response = self.session.send(self.allocator, self.io, .query, body, 10_000) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return errorResult(self.allocator, "Service unavailable; restart the adapter after restoring the service."),
        };
        defer response.deinit();
        if (!response.ok) {
            const text = try std.json.Stringify.valueAlloc(self.allocator, response.parsed.value, .{});
            return std.json.Stringify.valueAlloc(self.allocator, .{ .content = .{.{ .type = "text", .text = text }}, .isError = true }, .{});
        }
        var snapshot = view.decode(self.allocator, &response, self.session.descriptor.store_id, 1, self.collection) catch {
            return errorResult(self.allocator, "Invalid query view.");
        };
        defer snapshot.deinit(self.allocator);
        if (snapshot.stamp.authority_epoch != scope.authority_epoch) {
            // Reachable when another writer advanced delivery authority after bind.
            return errorResult(self.allocator, "Authority changed; resnapshot with query.");
        }
        const stable = try stableResultBytes(self.allocator, response.parsed.value);
        const result_hash = plans.hashResult(stable);
        const unchanged = std.mem.eql(u8, &result_hash, &saved.result_hash) and snapshot.stamp.coverage_position == saved.coverage_position;
        if (unchanged) {
            const body_out = try std.json.Stringify.valueAlloc(self.allocator, .{ .status = "unchanged" }, .{});
            return std.json.Stringify.valueAlloc(self.allocator, .{ .content = .{.{ .type = "text", .text = body_out }}, .isError = false }, .{});
        }
        // Complete current matching page only. Not a deletion-aware CDC delta.
        // Overflow must refuse without advancing the poll cursor (freeze: resnapshot).
        const empty_entries: []const Value = &.{};
        const entries = if (response.parsed.value.object.get("result")) |rows|
            if (rows == .array) rows.array.items else empty_entries
        else
            empty_entries;
        if (entries.len > parsed.limit) {
            return errorResult(self.allocator, "Result overflow; resnapshot with query.");
        }
        const next = try encodeCursor(self.allocator, parsed.plan_id, snapshot.stamp.coverage_position, snapshot.stamp.authority_epoch, result_hash);
        self.plans.updatePoll(saved, result_hash, snapshot.stamp.coverage_position, snapshot.stamp.authority_epoch);
        const payload = try std.json.Stringify.valueAlloc(self.allocator, .{
            .status = "changed",
            .entries = entries,
            .next_cursor = next,
            .coverage = .{
                .coverage_position = try std.fmt.allocPrint(self.allocator, "{d}", .{snapshot.stamp.coverage_position}),
                .authority_epoch = try std.fmt.allocPrint(self.allocator, "{d}", .{snapshot.stamp.authority_epoch}),
                .head = try std.fmt.allocPrint(self.allocator, "{d}", .{snapshot.stamp.snapshot}),
            },
        }, .{});
        return std.json.Stringify.valueAlloc(self.allocator, .{ .content = .{.{ .type = "text", .text = payload }}, .isError = false }, .{});
    }
};

fn errorResult(a: A, message: []const u8) ![]u8 {
    return std.json.Stringify.valueAlloc(a, .{ .content = .{.{ .type = "text", .text = message }}, .isError = true }, .{});
}

pub fn run(init: std.process.Init, directory: []const u8, collection: []const u8) !void {
    try document.validateAddress(collection, "query");
    const session = try Session.load(init.gpa, init.io, directory);
    // Prove the pinned session and ordinary read scope before accepting stdin.
    const authority_epoch = preflight: {
        var identity: [16]u8 = undefined;
        try init.io.randomSecure(&identity);
        var arguments: std.json.ObjectMap = .{};
        defer arguments.deinit(init.gpa);
        try arguments.put(init.gpa, "limit", .{ .string = "1" });
        const body = try buildQuery(init.gpa, collection, identity, .{ .object = arguments });
        defer init.gpa.free(body);
        var response = try session.send(init.gpa, init.io, .query, body, 10_000);
        defer response.deinit();
        var snapshot = try view.decode(init.gpa, &response, session.descriptor.store_id, 1, collection);
        defer snapshot.deinit(init.gpa);
        break :preflight snapshot.stamp.authority_epoch;
    };
    const memory = try init.gpa.alloc(u8, request_memory_bytes);
    defer init.gpa.free(memory);
    var plan_table: plans.Table = .{ .allocator = init.gpa };
    defer plan_table.deinit();
    var context: Context = .{ .allocator = undefined, .durable = init.gpa, .io = init.io, .session = session, .collection = collection, .plans = &plan_table };
    var gateway: server.Gateway = .{ .allocator = undefined, .scope = .{ .branch_id = 1, .collection = collection, .authority_epoch = authority_epoch }, .dispatcher = .{ .context = &context, .call = Context.call }, .available_tools = advertised_tools };
    var framer = try framing.Framer.init(init.gpa, .{});
    defer framer.deinit();
    var buffer: [4096]u8 = undefined;
    while (true) {
        const count = std.Io.File.stdin().readStreaming(init.io, &.{&buffer}) catch |err| switch (err) {
            error.EndOfStream => {
                try framer.finish();
                return;
            },
            else => return err,
        };
        if (count == 0) {
            try framer.finish();
            return;
        }
        try framer.feed(buffer[0..count]);
        while (try framer.next()) |frame| {
            var fixed = std.heap.FixedBufferAllocator.init(memory);
            var arena = std.heap.ArenaAllocator.init(fixed.allocator());
            defer arena.deinit();
            context.allocator = arena.allocator();
            gateway.allocator = arena.allocator();
            if (try gateway.handle(frame)) |output| {
                try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, output));
                try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, "\n"));
            }
        }
    }
}

/// A closed output pipe ends the adapter successfully, as in the service entry.
fn stdoutResult(result: std.Io.File.Writer.Error!void) std.Io.File.Writer.Error!void {
    result catch |err| switch (err) {
        error.BrokenPipe => std.process.exit(0),
        else => return err,
    };
}

test "stdoutResult preserves success and other errors" {
    try stdoutResult({});
    try std.testing.expectError(error.InputOutput, stdoutResult(error.InputOutput));
    try std.testing.expectError(error.Canceled, stdoutResult(error.Canceled));
}

test "stdoutResult exits successfully on BrokenPipe" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const pid = linux.fork();
    try std.testing.expectEqual(.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        stdoutResult(error.BrokenPipe) catch std.process.exit(1);
        std.process.exit(2);
    }
    var status: u32 = undefined;
    while (true) {
        const waited = linux.waitpid(@intCast(pid), &status, 0);
        if (linux.errno(waited) == .INTR) continue;
        try std.testing.expectEqual(pid, waited);
        break;
    }
    try std.testing.expectEqual(@as(u32, 0), status);
}
