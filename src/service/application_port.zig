//! Application-backed ServicePort adapter (typed product boundary).
//!
//! Supported: trusted-owner create, replace and revision-checked patch/delete; explicit
//! envelope-ID get; bounded unfiltered list. Unsupported operations, predicates,
//! cursors and scopes refuse explicitly. Query result bytes are adapter-owned until
//! `release`. Product wiring is `wiring.ApplicationServicePort`.
const std = @import("std");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const application = @import("application.zig");
const framing = @import("../mcp/framing.zig");

pub const Error = error{
    Unauthorized,
    Forbidden,
    InvalidCommand,
    InvalidBody,
    InvalidResponse,
    PortClosed,
    OutOfMemory,
    StaleHead,
    Conflict,
    LimitExceeded,
    OutcomeUnknown,
    Unsupported,
    SchemaViolation,
    Expired,
};

/// Engineering limits for adapter-owned immutable record buffers. Scratch,
/// parser and upstream Application allocations are outside this accounting.
pub const ResultLimits = struct {
    max_packets: usize = 8,
    max_owned_record_bytes: usize = 8 * 1024 * 1024,
    max_projection_bytes: usize = 1024 * 1024,
    max_response_bytes: usize = 65_536,
    max_rows: usize = 200,
};
const default_result_limits: ResultLimits = .{};

const OwnedPacket = struct {
    records: [][]u8,
    generation: u64,
    owned_bytes: usize,
    next: ?*OwnedPacket = null,
    is_inventory: bool = false,
};

// Process-local packet identities never repeat across adapters/reinitialization.
// Exhaustion refuses publication rather than wrapping into a stale identity.
var packet_generation: std.atomic.Value(u64) = .init(0);
fn nextGeneration(counter: *std.atomic.Value(u64)) Error!u64 {
    var previous = counter.load(.monotonic);
    while (true) {
        if (previous == std.math.maxInt(u64)) return error.LimitExceeded;
        previous = counter.cmpxchgWeak(previous, previous + 1, .monotonic, .monotonic) orelse return previous + 1;
    }
}

pub const Adapter = struct {
    app: *application.Application,
    allocator: std.mem.Allocator,
    io: std.Io,
    lifecycle: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    packets: ?*OwnedPacket = null,
    closed: bool = false,
    finalized: bool = false,
    active_calls: usize = 0,
    active_releases: usize = 0,
    result_limits: ResultLimits = .{},
    retained_packets: usize = 0,
    owned_record_bytes: usize = 0,
    /// Only successfully opened inventory handles owned by this adapter.
    inventory_handles: [8]?struct { handle: u64, branch: u64 } = .{null} ** 8,

    pub fn init(app: *application.Application) Adapter {
        return .{ .app = app, .allocator = app.database.allocator, .io = app.database.io };
    }

    pub fn initWithResultLimits(app: *application.Application, limits: ResultLimits) error{InvalidLimits}!Adapter {
        inline for (std.meta.fields(ResultLimits)) |field| {
            const value = @field(limits, field.name);
            if (value == 0 or value > @field(default_result_limits, field.name)) return error.InvalidLimits;
        }
        var adapter = init(app);
        adapter.result_limits = limits;
        return adapter;
    }

    fn reservePacket(self: *Adapter) Error!void {
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        if (self.retained_packets >= self.result_limits.max_packets) return error.LimitExceeded;
        self.retained_packets += 1;
    }

    fn reserveBytes(self: *Adapter, bytes: usize) Error!void {
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        if (bytes > self.result_limits.max_owned_record_bytes - self.owned_record_bytes) return error.LimitExceeded;
        self.owned_record_bytes += bytes;
    }

    // Call only after all owned allocation rollback/free callbacks have finished.
    fn dropReservation(self: *Adapter, bytes: usize) void {
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        self.retained_packets -= 1;
        self.owned_record_bytes -= bytes;
        self.changed.broadcast(self.io);
    }

    pub fn isClosed(self: *Adapter) bool {
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        return self.closed;
    }

    /// Stops admission and joins admitted calls/releases, preserving held views.
    pub fn close(self: *Adapter) void {
        self.lifecycle.lockUncancelable(self.io);
        self.closed = true;
        self.changed.broadcast(self.io);
        while (self.active_calls != 0 or self.active_releases != 0) self.changed.waitUncancelable(self.io, &self.lifecycle);
        const handles = self.inventory_handles;
        self.inventory_handles = .{null} ** 8;
        var have_handles = false;
        for (handles) |entry| if (entry != null) {
            have_handles = true;
        };
        if (!have_handles) {
            self.lifecycle.unlock(self.io);
            return;
        }
        // Existing release/drain counter protects cleanup after dropping the
        // lifecycle gate. Never nest that gate inside Application's gate.
        self.active_releases += 1;
        self.lifecycle.unlock(self.io);
        self.app.gate.lockUncancelable(self.io);
        if (self.app.inventories) |*store| for (handles) |entry| if (entry) |owned| {
            _ = store.discard(owned.handle);
        };
        self.app.gate.unlock(self.io);
        self.lifecycle.lockUncancelable(self.io);
        self.active_releases -= 1;
        self.changed.broadcast(self.io);
        self.lifecycle.unlock(self.io);
    }

    /// Owner/allocator/IO remain alive on refusal so clients can release and retry.
    pub fn tryDeinit(self: *Adapter) error{ResultsOutstanding}!void {
        self.close();
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        if (self.finalized) return;
        while (self.active_releases != 0) self.changed.waitUncancelable(self.io, &self.lifecycle);
        if (self.packets != null) return error.ResultsOutstanding;
        self.finalized = true;
    }

    /// Compatibility precondition: all held results have been explicitly released.
    pub fn deinit(self: *Adapter) void {
        self.tryDeinit() catch @panic("Application ServicePort results must be released before final deinit");
    }

    fn begin(self: *Adapter) !void {
        try self.lifecycle.lock(self.io);
        defer self.lifecycle.unlock(self.io);
        if (self.closed or self.finalized) return error.PortClosed;
        // One synchronous Application dispatch; no hidden unbounded queue.
        if (self.active_calls != 0) return error.LimitExceeded;
        self.active_calls = 1;
    }

    fn finish(self: *Adapter) void {
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        self.active_calls -= 1;
        self.changed.broadcast(self.io);
    }

    pub fn inventoryPort(self: *Adapter) contracts.InventoryPort {
        return .{ .context = self, .execute = inventoryExecute, .releaseBuffer = releaseInventoryBuffer };
    }

    pub fn detailedPort(self: *Adapter) contracts.DetailedServicePort {
        return .{ .context = self, .submit = detailedSubmit, .query = detailedQuery, .release = releaseFn };
    }
};

fn freePacket(a: std.mem.Allocator, packet: *OwnedPacket) void {
    for (packet.records) |rec| a.free(rec);
    a.free(packet.records);
    a.destroy(packet);
}

fn asAdapter(context: ?*anyopaque) Error!*Adapter {
    if (context == null) return error.PortClosed;
    return @ptrCast(@alignCast(context.?));
}

fn nowUnixMs(app: *application.Application) Error!u64 {
    return std.math.cast(u64, std.Io.Clock.Timestamp.now(app.database.io, .real).raw.toMilliseconds()) orelse error.InvalidResponse;
}

fn authorize(
    app: *application.Application,
    scope: contracts.CredentialScope,
    branch_id: u64,
    collection: ?[]const u8,
) Error!void {
    if (!std.mem.eql(u8, scope.principal.id, "owner")) return error.Forbidden;
    if (!scope.principal.can_write) return error.Forbidden;
    if (scope.principal.capability_epoch == 0) return error.Unsupported;
    if (scope.branch_id) |scoped| {
        if (scoped != branch_id) return error.Forbidden;
    }
    if (scope.collection) |scoped_collection| {
        const actual = collection orelse return error.Forbidden;
        if (!std.mem.eql(u8, scoped_collection, actual)) return error.Forbidden;
    }
    if (scope.expires_at_unix_ms) |expires| {
        const now = try nowUnixMs(app);
        if (now >= expires) return error.Expired;
    }
}

fn supportedDocumentOp(op: contracts.Operation) Error![]const u8 {
    return switch (op) {
        .create => "create",
        .replace => "replace",
        .merge_patch => "merge_patch",
        .delete => "delete",
        .get, .list, .upsert, .batch, .fork, .drop, .query, .intake, .changes => error.Unsupported,
    };
}

const drop_arguments = "{}";
const fork_format = "{{\"target_branch_id\":\"{d}\"}}";
const patch_format = "{{\"collection\":{s},\"id\":{s},\"expected_revision\":\"{d}\",{s}}}";
const delete_format = "{{\"collection\":{s},\"id\":{s},\"expected_revision\":\"{d}\"}}";

/// Only extracts an object-shaped borrowed interior; strict validation follows
/// the exact allocation-free envelope cap check and precedes dispatch.
fn patchInterior(body: []const u8) Error![]const u8 {
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    if (trimmed.len < 2 or trimmed[0] != '{' or trimmed[trimmed.len - 1] != '}') return error.InvalidBody;
    return trimmed[1 .. trimmed.len - 1];
}

fn validatePatch(body: []const u8) Error!void {
    // A fixed owner bounds scanner/tree storage independently of input shape.
    var storage: [256 * 1024]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&storage);
    framing.preflight(scratch.allocator(), body, .{ .max_message_bytes = max_encoded_request, .max_depth = 14, .max_fields = 4092, .max_values = 8180, .max_value_bytes = max_encoded_request }) catch |err| return switch (err) {
        error.ParseBudgetExceeded, error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidBody,
    };
    scratch.reset();
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, scratch.allocator(), body, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always, .parse_numbers = false, .max_value_len = max_encoded_request }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidBody;
    if (parsed != .object) return error.InvalidBody;
    for (parsed.object.keys()) |name| if (!std.mem.eql(u8, name, "set") and !std.mem.eql(u8, name, "unset")) return error.InvalidBody;
    const set = parsed.object.get("set") orelse return error.InvalidBody;
    if (set != .object) return error.InvalidBody;
    if (parsed.object.get("unset")) |unset| {
        if (unset != .array or unset.array.items.len > 256) return error.InvalidBody;
        for (unset.array.items) |name| if (name != .string) return error.InvalidBody;
    }
}

const document_revision_format = "{{\"collection\":{s},\"id\":{s},\"expected_revision\":\"{d}\",\"body\":{s}}}";
const document_format = "{{\"collection\":{s},\"id\":{s},\"body\":{s}}}";
const list_format = "{{\"collection\":{s},\"limit\":\"{d}\"}}";
const expected_head_format = ",\"expected_head\":\"{d}\"";
const command_envelope_format = "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}";
const get_format = "{{\"collection\":{s},\"id\":{s}}}";
const query_envelope_format = "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\",\"operation\":\"{s}\",\"arguments\":{s}}}";

const max_encoded_request = 65_536;
const placeholder_hex = "0" ** 32;

fn checkedLength(parts: []const usize) Error!usize {
    var total: usize = 0;
    for (parts) |part| total = std.math.add(usize, total, part) catch return error.LimitExceeded;
    return total;
}

fn formattedLength(comptime format: []const u8, args: anytype) Error!usize {
    var buffer: [64]u8 = undefined;
    var counter: std.Io.Writer.Discarding = .init(&buffer);
    counter.writer.print(format, args) catch return error.LimitExceeded;
    return std.math.cast(usize, counter.fullCount()) orelse error.LimitExceeded;
}

fn jsonStringLength(text: []const u8) Error!usize {
    // Bound the input before the serializer. Its maximum six-byte escaping
    // expansion keeps Discarding's internal counter far below integer overflow.
    if (text.len > max_encoded_request) return error.LimitExceeded;
    var buffer: [64]u8 = undefined;
    var counter: std.Io.Writer.Discarding = .init(&buffer);
    std.json.Stringify.value(text, .{}, &counter.writer) catch return error.LimitExceeded;
    return std.math.cast(usize, counter.fullCount()) orelse error.LimitExceeded;
}

fn checkCommandInput(request: contracts.Request, command: contracts.Command) Error!void {
    if (command == .fork) {
        const fork = command.fork;
        if (request.operation != .fork or request.branch_id != fork.source_branch_id or request.expected_head == null or request.expected_head.? != fork.expected_source_head) return error.InvalidCommand;
        if (!contracts.isDataBranch(fork.source_branch_id) or fork.target_branch_id < contracts.first_user_branch) return error.Forbidden;
        const args_len = try formattedLength(fork_format, .{fork.target_branch_id});
        const expected_len = try formattedLength(expected_head_format, .{fork.expected_source_head});
        const shell = try formattedLength(command_envelope_format, .{ contracts.protocol, placeholder_hex, placeholder_hex, request.receipt_epoch, placeholder_hex, request.branch_id, "", "fork", "" });
        if (try checkedLength(&.{ shell, expected_len, args_len }) > max_encoded_request) return error.LimitExceeded;
        return;
    }
    if (command == .drop) {
        const drop = command.drop;
        if (request.operation != .drop or request.branch_id != drop.branch_id or request.expected_head == null or request.expected_head.? != drop.expected_head) return error.InvalidCommand;
        if (drop.branch_id < contracts.first_user_branch) return error.Forbidden;
        const expected_len = try formattedLength(expected_head_format, .{drop.expected_head});
        const shell = try formattedLength(command_envelope_format, .{ contracts.protocol, placeholder_hex, placeholder_hex, request.receipt_epoch, placeholder_hex, request.branch_id, "", "drop", "" });
        if (try checkedLength(&.{ shell, expected_len, drop_arguments.len }) > max_encoded_request) return error.LimitExceeded;
        return;
    }
    const doc = switch (command) {
        .document => |doc| doc,
        .fork, .drop, .intake => return error.Unsupported,
    };
    if (request.operation != doc.operation) return error.InvalidCommand;
    const operation = try supportedDocumentOp(doc.operation);
    if ((doc.operation == .replace or doc.operation == .merge_patch or doc.operation == .delete) and doc.expected_revision == null) return error.InvalidBody;
    if (doc.operation == .delete and doc.body_json != null) return error.InvalidBody;
    const body = if (doc.operation == .delete) "" else doc.body_json orelse return error.InvalidBody;
    if (body.len > max_encoded_request) return error.LimitExceeded;
    const content = if (doc.operation == .merge_patch) try patchInterior(body) else body;
    const collection_length = try jsonStringLength(doc.collection);
    const id_length = try jsonStringLength(doc.id);
    const argument_shell = if (doc.operation == .delete)
        try formattedLength(delete_format, .{ "", "", doc.expected_revision.? })
    else if (doc.operation == .merge_patch)
        try formattedLength(patch_format, .{ "", "", doc.expected_revision.?, "" })
    else if (doc.expected_revision) |revision|
        try formattedLength(document_revision_format, .{ "", "", revision, "" })
    else
        try formattedLength(document_format, .{ "", "", "" });
    const arguments_length = try checkedLength(&.{ argument_shell, collection_length, id_length, content.len });
    const expected_length = if (request.expected_head) |head| try formattedLength(expected_head_format, .{head}) else 0;
    // The real metadata are fixed-width hexadecimal; values do not affect size.
    const envelope_shell = try formattedLength(command_envelope_format, .{
        contracts.protocol, placeholder_hex,   placeholder_hex, request.receipt_epoch,
        placeholder_hex,    request.branch_id, "",              operation,
        "",
    });
    if (try checkedLength(&.{ envelope_shell, expected_length, arguments_length }) > max_encoded_request) return error.LimitExceeded;
}

fn checkQueryInput(plan: contracts.QueryPlan, get_id: ?[]const u8) Error!void {
    const collection_length = try jsonStringLength(plan.collection);
    const arguments_length = if (get_id) |id|
        try checkedLength(&.{ try formattedLength(get_format, .{ "", "" }), collection_length, try jsonStringLength(id) })
    else
        try checkedLength(&.{ try formattedLength(list_format, .{ "", plan.limit }), collection_length });
    const envelope_shell = try formattedLength(query_envelope_format, .{
        contracts.protocol, placeholder_hex,                        placeholder_hex, placeholder_hex,
        plan.branch_id,     if (get_id != null) "get" else "query", "",
    });
    if (try checkedLength(&.{ envelope_shell, arguments_length }) > max_encoded_request) return error.LimitExceeded;
}

fn jsonString(a: std.mem.Allocator, text: []const u8) Error![]const u8 {
    return std.json.Stringify.valueAlloc(a, text, .{}) catch error.OutOfMemory;
}

fn documentArguments(
    a: std.mem.Allocator,
    doc: @TypeOf(@as(contracts.Command, undefined).document),
) Error![]const u8 {
    _ = try supportedDocumentOp(doc.operation);
    if (doc.operation == .replace and doc.expected_revision == null) return error.InvalidBody;
    if (doc.operation == .delete) return std.fmt.allocPrint(a, delete_format, .{ try jsonString(a, doc.collection), try jsonString(a, doc.id), doc.expected_revision.? }) catch error.OutOfMemory;
    const body = doc.body_json orelse return error.InvalidBody;
    if (doc.operation == .merge_patch) return std.fmt.allocPrint(a, patch_format, .{ try jsonString(a, doc.collection), try jsonString(a, doc.id), doc.expected_revision.?, try patchInterior(body) }) catch error.OutOfMemory;
    if (doc.expected_revision) |rev| {
        return std.fmt.allocPrint(a, document_revision_format, .{
            try jsonString(a, doc.collection),
            try jsonString(a, doc.id),
            rev,
            body,
        }) catch error.OutOfMemory;
    }
    return std.fmt.allocPrint(a, document_format, .{
        try jsonString(a, doc.collection),
        try jsonString(a, doc.id),
        body,
    }) catch error.OutOfMemory;
}

fn listArguments(a: std.mem.Allocator, collection: []const u8, limit: u16) Error![]const u8 {
    return std.fmt.allocPrint(a, list_format, .{
        try jsonString(a, collection),
        limit,
    }) catch error.OutOfMemory;
}

fn buildEnvelope(
    a: std.mem.Allocator,
    app: *application.Application,
    request: contracts.Request,
    command: contracts.Command,
) Error![]const u8 {
    const store_hex = std.fmt.bytesToHex(request.store_id, .lower);
    const session_hex = std.fmt.bytesToHex(app.session_id, .lower);
    const request_hex = std.fmt.bytesToHex(request.request_id, .lower);
    const expected: []const u8 = if (request.expected_head) |head|
        std.fmt.allocPrint(a, expected_head_format, .{head}) catch return error.OutOfMemory
    else
        "";
    const op_name: []const u8, const args: []const u8 = switch (command) {
        .document => |doc| blk: {
            if (request.operation != doc.operation) return error.InvalidCommand;
            break :blk .{
                try supportedDocumentOp(doc.operation),
                try documentArguments(a, doc),
            };
        },
        .fork => |fork| .{ "fork", std.fmt.allocPrint(a, fork_format, .{fork.target_branch_id}) catch return error.OutOfMemory },
        .drop => .{ "drop", drop_arguments },
        .intake => return error.Unsupported,
    };
    return std.fmt.allocPrint(a, command_envelope_format, .{
        contracts.protocol,
        &store_hex,
        &session_hex,
        request.receipt_epoch,
        &request_hex,
        request.branch_id,
        expected,
        op_name,
        args,
    }) catch error.OutOfMemory;
}

fn parseHex16(text: []const u8) Error![16]u8 {
    return wire.parseRequestId(text) catch error.InvalidResponse;
}

fn parseHex32(text: []const u8) Error![32]u8 {
    if (text.len != 64) return error.InvalidResponse;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch return error.InvalidResponse;
    return out;
}

fn localRefusal(err: anyerror) contracts.DetailedRefusal {
    const code: contracts.RefusalCode = switch (err) {
        error.PortClosed => .port_closed,
        error.OutOfMemory => .out_of_memory,
        error.Canceled => .canceled,
        error.Unauthorized => .unauthorized,
        error.Forbidden => .forbidden,
        error.Expired => .credential_expired,
        error.Unsupported => .unsupported_operation,
        error.InvalidBody, error.InvalidCommand => .invalid_request,
        error.LimitExceeded => .limit_exceeded,
        else => .invalid_response,
    };
    return .{ .code = code, .rejection_proven = true, .retry = if (err == error.LimitExceeded or err == error.OutOfMemory or err == error.Canceled) .same_identity else .none, .phase = .before_dispatch };
}

fn unknownFailure(err: anyerror) contracts.DetailedRefusal {
    return .{ .code = if (err == error.OutOfMemory) .out_of_memory else if (err == error.Canceled) .canceled else if (err == error.LimitExceeded) .limit_exceeded else .invalid_response };
}

fn responseObject(value: std.json.Value) Error!std.json.ObjectMap {
    return if (value == .object) value.object else error.InvalidResponse;
}
fn responseString(object: std.json.ObjectMap, key: []const u8) Error![]const u8 {
    const value = object.get(key) orelse return error.InvalidResponse;
    return if (value == .string) value.string else error.InvalidResponse;
}
fn responseDecimal(object: std.json.ObjectMap, key: []const u8) Error!u64 {
    return wire.parseDecimal(try responseString(object, key)) catch error.InvalidResponse;
}
fn responseHeader(value: std.json.Value, request_id: contracts.RequestId) Error!std.json.ObjectMap {
    const root = try responseObject(value);
    if (!std.mem.eql(u8, try responseString(root, "protocol"), contracts.protocol)) return error.InvalidResponse;
    const supplied = try parseHex16(try responseString(root, "request_id"));
    if (!std.mem.eql(u8, &supplied, &request_id)) return error.InvalidResponse;
    const ok = root.get("ok") orelse return error.InvalidResponse;
    if (ok != .bool) return error.InvalidResponse;
    if (ok.bool and root.contains("error")) return error.InvalidResponse;
    if (!ok.bool and (root.contains("receipt") or root.contains("view"))) return error.InvalidResponse;
    return root;
}

fn parsedRefusal(root: std.json.ObjectMap) Error!contracts.DetailedRefusal {
    return parsedRefusalCore(root, false);
}
fn parsedRefusalCore(root: std.json.ObjectMap, inventory_detail: bool) Error!contracts.DetailedRefusal {
    const object = try responseObject(root.get("error") orelse return error.InvalidResponse);
    for (object.keys()) |key| {
        if (!std.mem.eql(u8, key, "code") and !std.mem.eql(u8, key, "rejection_proven") and !std.mem.eql(u8, key, "retry") and !std.mem.eql(u8, key, "retry_after_ms") and !(inventory_detail and std.mem.eql(u8, key, "inventory")) and !std.mem.eql(u8, key, "vector")) return error.InvalidResponse;
    }
    const name = try responseString(object, "code");
    if (name.len == 0 or name.len > contracts.max_refusal_code_bytes) return error.InvalidResponse;
    for (name) |byte| if (!(byte >= 'a' and byte <= 'z') and !(byte >= '0' and byte <= '9') and byte != '_') return error.InvalidResponse;
    const declared = std.meta.stringToEnum(contracts.RefusalCode, name) orelse .unknown_remote;
    const code: contracts.RefusalCode = switch (declared) {
        .port_closed, .out_of_memory, .invalid_response, .canceled, .credential_expired => .unknown_remote,
        else => declared,
    };
    var proof = false;
    if (object.get("rejection_proven")) |value| {
        if (value != .bool) return error.InvalidResponse;
        proof = value.bool;
    }
    const retry: contracts.RetryPolicy = if (object.contains("retry")) std.meta.stringToEnum(contracts.RetryPolicy, try responseString(object, "retry")) orelse return error.InvalidResponse else .unknown;
    const delay: ?u64 = if (object.contains("retry_after_ms")) try responseDecimal(object, "retry_after_ms") else null;
    if (code == .unknown_remote) {
        var refusal: contracts.DetailedRefusal = .{ .code = .unknown_remote, .phase = .response_received };
        @memcpy(refusal.remote_code[0..name.len], name);
        refusal.remote_code_len = @intCast(name.len);
        return refusal;
    }
    if (retry == .same_identity and !proof) return error.InvalidResponse;
    if (delay != null and retry != .same_identity) return error.InvalidResponse;
    if ((code == .outcome_unknown or code == .backup_publication_unknown) and proof) return error.InvalidResponse;
    // Application may also report generic busy without queue retry metadata.
    // Only a complete authoritative queue hint is accepted as a retry hint.
    if (code == .busy and (object.contains("retry") or delay != null) and (!proof or retry != .same_identity or delay == null)) return error.InvalidResponse;
    return .{ .code = code, .rejection_proven = proof, .retry = retry, .retry_after_ms = delay, .phase = .response_received };
}

fn responseHash(object: std.json.ObjectMap, key: []const u8) Error!contracts.Hash {
    const text = try responseString(object, key);
    for (text) |byte| if (!(byte >= '0' and byte <= '9') and !(byte >= 'a' and byte <= 'f')) return error.InvalidResponse;
    return parseHex32(text);
}
fn receiptFields(root: std.json.ObjectMap, request: contracts.Request, store: [16]u8, engine_constraint: ?contracts.Hash) Error!contracts.Receipt {
    const object = try responseObject(root.get("receipt") orelse return error.InvalidResponse);
    const receipt: contracts.Receipt = .{
        .receipt_epoch = try responseDecimal(object, "receipt_epoch"),
        .store_id = try parseHex16(try responseString(object, "store_id")),
        .branch_id = try responseDecimal(object, "branch_id"),
        .request_id = try parseHex16(try responseString(object, "request_id")),
        .logical_request_hash = try responseHash(object, "logical_request_hash"),
        .engine_command_hash = try responseHash(object, "engine_command_hash"),
        .committed_head = try responseDecimal(object, "committed_head"),
        .durable_position = try responseDecimal(object, "durable_position"),
    };
    if (receipt.receipt_epoch != request.receipt_epoch or !std.mem.eql(u8, &receipt.store_id, &store) or receipt.branch_id != request.branch_id or !std.mem.eql(u8, &receipt.request_id, &request.request_id)) return error.InvalidResponse;
    if (engine_constraint) |expected| if (!std.mem.eql(u8, &receipt.engine_command_hash, &expected)) return error.InvalidResponse;
    return receipt;
}

fn parseReceipt(a: std.mem.Allocator, body: []const u8, request: contracts.Request, store: [16]u8, engine_constraint: ?contracts.Hash, failure: *contracts.DetailedRefusal) Error!contracts.Receipt {
    if (body.len > max_encoded_request) return error.InvalidResponse;
    // Decode in the adapter owner, not the request arena: receipt decoding has
    // an explicit Parsed lifetime and must not depend on incidental arena slack.
    const parsed = std.json.parseFromSlice(std.json.Value, a, body, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always }) catch |err| {
        failure.* = unknownFailure(err);
        return error.InvalidResponse;
    };
    defer parsed.deinit();
    const root = try responseHeader(parsed.value, request.request_id);
    if (!root.get("ok").?.bool) {
        failure.* = try parsedRefusal(root);
        return error.InvalidResponse; // Structured refusal is already assigned for the canonical outcome.
    }
    return receiptFields(root, request, store, engine_constraint);
}

fn detailedSubmit(context: ?*anyopaque, scope: contracts.CredentialScope, request: contracts.Request, command: contracts.Command) contracts.SubmitOutcome {
    var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
    const receipt = submitCore(context, scope, request, command, request.engine_command_hash, &failure) catch return .{ .refusal = failure };
    return .{ .receipt = receipt };
}
fn submitCore(context: ?*anyopaque, scope: contracts.CredentialScope, request: contracts.Request, command: contracts.Command, engine_constraint: ?contracts.Hash, failure: *contracts.DetailedRefusal) anyerror!contracts.Receipt {
    failure.* = .{ .code = .invalid_response, .phase = .before_dispatch };
    errdefer |err| if (failure.phase == .before_dispatch) {
        failure.* = localRefusal(err);
    };
    const self = try asAdapter(context);
    try self.begin();
    defer self.finish();
    const collection: ?[]const u8 = switch (command) {
        .document => |doc| doc.collection,
        else => null,
    };
    if (command == .fork and (scope.branch_id != null or scope.collection != null)) return error.Forbidden;
    try authorize(self.app, scope, request.branch_id, collection);
    try checkCommandInput(request, command);
    switch (command) {
        .document => |doc| if (doc.operation == .merge_patch) try validatePatch(doc.body_json.?),
        else => {},
    }
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const envelope = try buildEnvelope(a, self.app, request, command);
    failure.* = .{ .code = .invalid_response };
    const response = application.Application.dispatch(self.app, .{
        .allocator = a,
        .io = self.app.database.io,
        .body = envelope,
        .deadline = std.Io.Clock.Timestamp.now(self.app.database.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = .command,
        .principal_id = scope.principal.id,
        .can_write = scope.principal.can_write,
    }) catch |err| {
        failure.* = unknownFailure(err);
        return @as(anyerror!contracts.Receipt, err);
    };
    // The fork envelope/logical identity stays SOURCE; its receipt belongs to
    // TARGET. Use a separate validation context without altering request bytes.
    var receipt_request = request;
    if (command == .fork) receipt_request.branch_id = command.fork.target_branch_id;
    return parseReceipt(self.allocator, response.body, receipt_request, request.store_id, engine_constraint, failure);
}

fn resolveQueryShape(plan: contracts.QueryPlan) Error!struct { get_id: ?[]const u8 } {
    if (plan.cursor != null) return error.Unsupported;
    if (plan.predicates.len == 0) return .{ .get_id = null };
    if (plan.predicates.len != 1) return error.Unsupported;
    return switch (plan.predicates[0]) {
        .eq => |eq| {
            if (!std.mem.eql(u8, eq.field, "id")) return error.Unsupported;
            return .{ .get_id = eq.value };
        },
        .ne, .exists => error.Unsupported,
    };
}

fn detailedQuery(context: ?*anyopaque, scope: contracts.CredentialScope, request_id: contracts.RequestId, plan: contracts.QueryPlan) contracts.QueryOutcome {
    var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
    const view = queryCore(context, scope, request_id, plan, &failure) catch return .{ .refusal = failure };
    return .{ .view = view };
}
fn queryCore(context: ?*anyopaque, scope: contracts.CredentialScope, request_id: contracts.RequestId, plan: contracts.QueryPlan, failure: *contracts.DetailedRefusal) anyerror!contracts.ViewPacket {
    failure.* = .{ .code = .invalid_response, .phase = .before_dispatch };
    errdefer |err| if (failure.phase == .before_dispatch) {
        failure.* = localRefusal(err);
    };
    const self = try asAdapter(context);
    try self.begin();
    defer self.finish();
    try authorize(self.app, scope, plan.branch_id, plan.collection);
    const shape = try resolveQueryShape(plan);
    try checkQueryInput(plan, shape.get_id);
    try self.reservePacket();
    var reserved_bytes: usize = 0;
    var published = false;
    defer if (!published) self.dropReservation(reserved_bytes);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const status = self.app.database.status() catch return error.InvalidResponse;
    const store_hex = std.fmt.bytesToHex(status.store_id, .lower);
    const session_hex = std.fmt.bytesToHex(self.app.session_id, .lower);
    const request_hex = std.fmt.bytesToHex(request_id, .lower);
    const op_name: []const u8 = if (shape.get_id != null) "get" else "query";
    const args: []const u8 = if (shape.get_id) |doc_id|
        std.fmt.allocPrint(a, get_format, .{
            try jsonString(a, plan.collection),
            try jsonString(a, doc_id),
        }) catch return error.OutOfMemory
    else
        try listArguments(a, plan.collection, plan.limit);
    const envelope = std.fmt.allocPrint(a, query_envelope_format, .{
        contracts.protocol,
        &store_hex,
        &session_hex,
        &request_hex,
        plan.branch_id,
        op_name,
        args,
    }) catch return error.OutOfMemory;
    failure.* = .{ .code = .invalid_response };
    const response = application.Application.dispatch(self.app, .{
        .allocator = a,
        .io = self.app.database.io,
        .body = envelope,
        .deadline = std.Io.Clock.Timestamp.now(self.app.database.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = .query,
        .principal_id = scope.principal.id,
        .can_write = scope.principal.can_write,
    }) catch |err| {
        failure.* = unknownFailure(err);
        return @as(anyerror!contracts.ViewPacket, err);
    };
    const packet = parseViewOwned(self, a, response.body, plan.branch_id, request_id, status.store_id, &reserved_bytes, failure) catch |err| {
        if (failure.phase == .forwarded_unknown) failure.* = unknownFailure(err);
        return @as(anyerror!contracts.ViewPacket, err);
    };
    published = true;
    return packet;
}

fn checkResponseLength(body: []const u8, limits: ResultLimits) Error!void {
    if (body.len > limits.max_response_bytes) return error.LimitExceeded;
}

const ProjectionSize = struct { rows: usize, bytes: usize };
fn sizeProjection(result: ?std.json.Value, limits: ResultLimits, lengths: *[200]usize) Error!ProjectionSize {
    const value = result orelse return .{ .rows = 0, .bytes = 0 };
    const rows: usize = switch (value) {
        .object => 1,
        .array => value.array.items.len,
        .null => 0,
        else => return error.InvalidResponse,
    };
    if (rows > limits.max_rows) return error.LimitExceeded;
    var bytes: usize = 0;
    for (0..rows) |index| {
        const record = if (value == .object) value else value.array.items[index];
        var buffer: [64]u8 = undefined;
        var counter: std.Io.Writer.Discarding = .init(&buffer);
        std.json.Stringify.value(record, .{}, &counter.writer) catch return error.InvalidResponse;
        const length = std.math.cast(usize, counter.fullCount()) orelse return error.LimitExceeded;
        bytes = std.math.add(usize, bytes, length) catch return error.LimitExceeded;
        if (bytes > limits.max_projection_bytes) return error.LimitExceeded;
        lengths[index] = length;
    }
    return .{ .rows = rows, .bytes = bytes };
}

fn parseViewOwned(self: *Adapter, scratch: std.mem.Allocator, body: []const u8, branch_id: u64, request_id: contracts.RequestId, store: [16]u8, reserved_bytes: *usize, failure: *contracts.DetailedRefusal) Error!contracts.ViewPacket {
    try checkResponseLength(body, self.result_limits);
    const root_val = std.json.parseFromSliceLeaky(std.json.Value, scratch, body, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always, .parse_numbers = false }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
    const root = try responseHeader(root_val, request_id);
    if (!root.get("ok").?.bool) {
        failure.* = try parsedRefusal(root);
        return error.InvalidResponse; // Structured refusal is already assigned for the canonical outcome.
    }
    const view = try responseObject(root.get("view") orelse return error.InvalidResponse);
    const store_id = try parseHex16(try responseString(view, "store_id"));
    if (!std.mem.eql(u8, &store_id, &store)) return error.InvalidResponse;
    const view_branch = try responseDecimal(view, "branch_id");
    if (view_branch != branch_id) return error.InvalidResponse;
    const snapshot = try responseDecimal(view, "snapshot");
    const schema_version = try responseDecimal(view, "schema_version");
    if (schema_version == 0) return error.InvalidResponse;
    const metric_version = try responseDecimal(view, "metric_version");
    const authority_epoch = try responseDecimal(view, "authority_epoch");
    const coverage_position = try responseDecimal(view, "coverage_position");

    const result = root.get("result");
    var lengths: [200]usize = undefined;
    const size = try sizeProjection(result, self.result_limits, &lengths);
    try self.reserveBytes(size.bytes);
    reserved_bytes.* = size.bytes;

    const owner = self.allocator;
    const records = try owner.alloc([]u8, size.rows);
    var initialized: usize = 0;
    errdefer {
        for (records[0..initialized]) |rec| owner.free(rec);
        owner.free(records);
    }
    for (records, 0..) |*record, index| {
        record.* = try owner.alloc(u8, lengths[index]);
        initialized += 1;
        var writer: std.Io.Writer = .fixed(record.*);
        const value = if (result.? == .object) result.? else result.?.array.items[index];
        // Count and render use the same serializer/options; no allocating JSON
        // intermediate is retained in scratch before cloning.
        std.json.Stringify.value(value, .{}, &writer) catch return error.InvalidResponse;
        if (writer.end != record.*.len) return error.InvalidResponse;
    }
    const owned = try owner.create(OwnedPacket);
    errdefer owner.destroy(owned);
    const generation = try nextGeneration(&packet_generation);
    owned.* = .{ .records = records, .generation = generation, .owned_bytes = size.bytes };
    // Active admission owns all unpublished bytes. Publish transfers ownership
    // under the gate without any allocator callback while holding it.
    self.lifecycle.lockUncancelable(self.io);
    owned.next = self.packets;
    self.packets = owned;
    self.lifecycle.unlock(self.io);

    const view_records: []const []const u8 = records;
    return .{
        .stamp = .{
            .store_id = store_id,
            .branch_id = view_branch,
            .snapshot = snapshot,
            .schema_version = schema_version,
            .metric_version = metric_version,
            .authority_epoch = authority_epoch,
            .coverage_position = coverage_position,
        },
        .generation = generation,
        .selected_id = null,
        .records = view_records,
        .diagnostics = &.{},
    };
}

fn releaseFn(context: ?*anyopaque, packet: contracts.ViewPacket) void {
    if (context == null) return;
    const self: *Adapter = @ptrCast(@alignCast(context.?));
    self.lifecycle.lockUncancelable(self.io);
    var link = &self.packets;
    while (link.*) |owned| {
        if (!owned.is_inventory and owned.generation == packet.generation and owned.records.ptr == packet.records.ptr and owned.records.len == packet.records.len) {
            link.* = owned.next;
            self.active_releases += 1;
            self.lifecycle.unlock(self.io);
            // Allocator callbacks run outside the lifecycle gate; shutdown must be initiated externally.
            const owned_bytes = owned.owned_bytes;
            freePacket(self.allocator, owned);
            self.lifecycle.lockUncancelable(self.io);
            self.retained_packets -= 1;
            self.owned_record_bytes -= owned_bytes;
            self.active_releases -= 1;
            self.changed.broadcast(self.io);
            self.lifecycle.unlock(self.io);
            return;
        }
        link = &owned.next;
    }
    self.lifecycle.unlock(self.io);
}

test "packet generation exhaustion refuses without wrapping or resetting global identity" {
    var local: std.atomic.Value(u64) = .init(std.math.maxInt(u64) - 1);
    try std.testing.expectEqual(std.math.maxInt(u64), try nextGeneration(&local));
    try std.testing.expectError(error.LimitExceeded, nextGeneration(&local));
    try std.testing.expectEqual(std.math.maxInt(u64), local.load(.monotonic));
}

test "contracts document command accepts optional body_json" {
    const command: contracts.Command = .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"x\"}",
    } };
    try std.testing.expect(command == .document);
    try std.testing.expectEqualStrings("notes", command.document.collection);
}

test "retained projection sizing uses exact pinned serialization and default row edges" {
    const a = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"x\":\"\\u0001\\\"\\\\ž\"}", .{});
    defer parsed.deinit();
    var lengths: [200]usize = undefined;
    const size = try sizeProjection(parsed.value, .{}, &lengths);
    const expected = "{\"x\":\"\\u0001\\\"\\\\ž\"}";
    try std.testing.expectEqual(@as(usize, 1), size.rows);
    try std.testing.expectEqual(expected.len, size.bytes);
    var exact: [expected.len]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&exact);
    try std.json.Stringify.value(parsed.value, .{}, &writer);
    try std.testing.expectEqualStrings(expected, writer.buffered());
    try std.testing.expectError(error.LimitExceeded, sizeProjection(parsed.value, .{ .max_projection_bytes = expected.len - 1 }, &lengths));
    const at_edge = try sizeProjection(parsed.value, .{ .max_projection_bytes = expected.len }, &lengths);
    try std.testing.expectEqual(expected.len, at_edge.bytes);
    var rows: std.json.Array = .init(a);
    defer rows.deinit();
    try rows.appendNTimes(.null, 200);
    const default_edge = try sizeProjection(.{ .array = rows }, .{}, &lengths);
    try std.testing.expectEqual(@as(usize, 200), default_edge.rows);
    try std.testing.expectEqual(@as(usize, 800), default_edge.bytes);
    try rows.append(.null);
    try std.testing.expectError(error.LimitExceeded, sizeProjection(.{ .array = rows }, .{}, &lengths));
}

test "ordinary response containment checks inclusive default and lower edge before parse" {
    var body: [65_537]u8 = undefined;
    try checkResponseLength(body[0..65_536], .{});
    try std.testing.expectError(error.LimitExceeded, checkResponseLength(&body, .{}));
    try checkResponseLength(body[0..7], .{ .max_response_bytes = 7 });
    try std.testing.expectError(error.LimitExceeded, checkResponseLength(body[0..8], .{ .max_response_bytes = 7 }));
}

const test_reply_id = "01" ** 16;
const test_reply_header = "\"protocol\":\"" ++ contracts.protocol ++ "\",\"request_id\":\"" ++ test_reply_id ++ "\",";
const test_receipt_json = "{" ++ test_reply_header ++ "\"ok\":true,\"receipt\":{\"receipt_epoch\":\"1\",\"store_id\":\"" ++ ("02" ** 16) ++ "\",\"branch_id\":\"1\",\"request_id\":\"" ++ test_reply_id ++ "\",\"logical_request_hash\":\"" ++ ("03" ** 32) ++ "\",\"engine_command_hash\":\"" ++ ("04" ** 32) ++ "\",\"committed_head\":\"7\",\"durable_position\":\"9\"}}";
const test_reply_request: contracts.Request = .{ .store_id = .{2} ** 16, .receipt_epoch = 1, .request_id = .{1} ** 16, .branch_id = 1, .expected_head = 999, .operation = .create, .logical_request_hash = .{0} ** 32 };

test "detailed reply receipt binds all identities without substituting current head or zero logical hash" {
    var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
    const receipt = try parseReceipt(std.testing.allocator, test_receipt_json, test_reply_request, .{2} ** 16, .{4} ** 32, &failure);
    try std.testing.expectEqualDeep(contracts.Receipt{
        .receipt_epoch = 1,
        .store_id = .{2} ** 16,
        .branch_id = 1,
        .request_id = .{1} ** 16,
        .logical_request_hash = .{3} ** 32,
        .engine_command_hash = .{4} ** 32,
        .committed_head = 7,
        .durable_position = 9,
    }, receipt);
    for (0..4) |mismatch| {
        var request = test_reply_request;
        var store: [16]u8 = .{2} ** 16;
        var engine: ?contracts.Hash = null;
        switch (mismatch) {
            0 => request.request_id = .{5} ** 16,
            1 => request.branch_id = 2,
            2 => store = .{5} ** 16,
            3 => engine = .{5} ** 32,
            else => unreachable,
        }
        failure = .{ .code = .invalid_response };
        try std.testing.expectError(error.InvalidResponse, parseReceipt(std.testing.allocator, test_receipt_json, request, store, engine, &failure));
        try std.testing.expect(!failure.rejection_proven);
        try std.testing.expectEqual(contracts.RetryPolicy.unknown, failure.retry);
        try std.testing.expectEqual(contracts.DispatchPhase.forwarded_unknown, failure.phase);
    }
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    failure = .{ .code = .invalid_response };
    try std.testing.expectError(error.InvalidResponse, parseReceipt(failing.allocator(), test_receipt_json, test_reply_request, .{2} ** 16, null, &failure));
    try std.testing.expectEqual(contracts.RefusalCode.out_of_memory, failure.code);
    try std.testing.expect(!failure.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.forwarded_unknown, failure.phase);
}

test "detailed parser rejects malformed duplicate identity type and retry metadata conservatively" {
    const negatives = [_][]const u8{
        "[]",
        "{" ++ test_reply_header ++ "\"ok\":\"false\",\"error\":{\"code\":\"busy\"}}",
        "{\"protocol\":\"other\",\"request_id\":\"" ++ test_reply_id ++ "\",\"ok\":false,\"error\":{\"code\":\"busy\"}}",
        "{\"protocol\":\"rural.prototype/1\",\"request_id\":\"" ++ ("00" ** 16) ++ "\",\"ok\":false,\"error\":{\"code\":\"busy\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"ok\":true,\"error\":{\"code\":\"busy\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":[]}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":7}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"code\":\"conflict\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"rejection_proven\":\"true\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"rejection_proven\":false,\"retry\":\"same_identity\",\"retry_after_ms\":\"1\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"rejection_proven\":true,\"retry\":\"same_identity\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"rejection_proven\":true,\"retry\":\"later\",\"retry_after_ms\":\"1\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"rejection_proven\":true,\"retry\":\"same_identity\",\"retry_after_ms\":\"01\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"rejection_proven\":true,\"retry\":\"same_identity\",\"retry_after_ms\":\"18446744073709551616\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"outcome_unknown\",\"rejection_proven\":true}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"BAD_REMOTE\"}}",
        "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"" ++ ("a" ** 65) ++ "\"}}",
        "{" ++ test_reply_header ++ "\"ok\":true,\"receipt\":{\"store_id\":false}}",
    };
    for (negatives) |body| {
        var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
        try std.testing.expectError(error.InvalidResponse, parseReceipt(std.testing.allocator, body, test_reply_request, .{2} ** 16, null, &failure));
        try std.testing.expect(!failure.rejection_proven);
        try std.testing.expectEqual(contracts.RetryPolicy.unknown, failure.retry);
        try std.testing.expectEqual(contracts.DispatchPhase.forwarded_unknown, failure.phase);
    }
}

test "detailed parser preserves supplied busy hints and owns unknown remote identifiers" {
    var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
    const busy = "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\",\"rejection_proven\":true,\"retry\":\"same_identity\",\"retry_after_ms\":\"42\"}}";
    try std.testing.expectError(error.InvalidResponse, parseReceipt(std.testing.allocator, busy, test_reply_request, .{2} ** 16, null, &failure));
    try std.testing.expectEqual(contracts.RefusalCode.busy, failure.code);
    try std.testing.expect(failure.rejection_proven);
    try std.testing.expectEqual(contracts.RetryPolicy.same_identity, failure.retry);
    try std.testing.expectEqual(@as(?u64, 42), failure.retry_after_ms);
    failure = .{ .code = .invalid_response };
    const generic_busy = "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"busy\"}}";
    try std.testing.expectError(error.InvalidResponse, parseReceipt(std.testing.allocator, generic_busy, test_reply_request, .{2} ** 16, null, &failure));
    try std.testing.expectEqual(contracts.RefusalCode.busy, failure.code);
    try std.testing.expect(!failure.rejection_proven);
    try std.testing.expectEqual(contracts.RetryPolicy.unknown, failure.retry);
    try std.testing.expect(failure.retry_after_ms == null);
    failure = .{ .code = .invalid_response };
    const unknown = "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"future_code_7\",\"rejection_proven\":true,\"retry\":\"same_identity\",\"retry_after_ms\":\"1\"}}";
    try std.testing.expectError(error.InvalidResponse, parseReceipt(std.testing.allocator, unknown, test_reply_request, .{2} ** 16, null, &failure));
    try std.testing.expectEqual(contracts.RefusalCode.unknown_remote, failure.code);
    try std.testing.expectEqualStrings("future_code_7", failure.remote_code[0..failure.remote_code_len]);
    try std.testing.expect(!failure.rejection_proven);
    try std.testing.expectEqual(contracts.RetryPolicy.unknown, failure.retry);
    try std.testing.expect(failure.retry_after_ms == null);
}

test "detailed canonical identities reject uppercase even when binary IDs match" {
    const a = std.testing.allocator;
    const request: contracts.Request = .{ .store_id = .{0xcd} ** 16, .receipt_epoch = 1, .request_id = .{0xab} ** 16, .branch_id = 1, .expected_head = null, .operation = .create, .logical_request_hash = .{0} ** 32 };
    for (0..3) |upper| {
        const body = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = if (upper == 0) "AB" ** 16 else "ab" ** 16,
            .ok = true,
            .receipt = .{
                .store_id = if (upper == 1) "CD" ** 16 else "cd" ** 16,
                .branch_id = "1",
                .request_id = if (upper == 2) "AB" ** 16 else "ab" ** 16,
                .logical_request_hash = "03" ** 32,
                .engine_command_hash = "04" ** 32,
                .committed_head = "7",
                .durable_position = "9",
            },
        }, .{});
        defer a.free(body);
        var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
        try std.testing.expectError(error.InvalidResponse, parseReceipt(a, body, request, .{0xcd} ** 16, null, &failure));
        try std.testing.expect(!failure.rejection_proven);
        try std.testing.expectEqual(contracts.RetryPolicy.unknown, failure.retry);
    }
    const view_body = try std.json.Stringify.valueAlloc(a, .{
        .protocol = contracts.protocol,
        .request_id = "ab" ** 16,
        .ok = true,
        .result = .{},
        .view = .{ .store_id = "CD" ** 16, .branch_id = "1", .snapshot = "7", .schema_version = "1", .metric_version = "0", .authority_epoch = "0", .coverage_position = "9" },
    }, .{});
    defer a.free(view_body);
    // Private decoder-only fixture: no Application access or dispatch occurs.
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var adapter: Adapter = .{ .app = undefined, .allocator = a, .io = std.testing.io };
    defer adapter.deinit();
    try adapter.reservePacket();
    var reserved: usize = 0;
    var published = false;
    defer if (!published) adapter.dropReservation(reserved);
    var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
    const refused = if (parseViewOwned(&adapter, arena.allocator(), view_body, 1, request.request_id, .{0xcd} ** 16, &reserved, &failure)) |packet| blk: {
        published = true;
        releaseFn(&adapter, packet);
        break :blk false;
    } else |err| blk: {
        try std.testing.expectEqual(error.InvalidResponse, err);
        break :blk true;
    };
    try std.testing.expect(refused);
    try std.testing.expect(!failure.rejection_proven);
}

test "remote local-only refusal names remain owned unknown diagnostics without proof" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "port_closed", "out_of_memory", "invalid_response", "canceled", "credential_expired" }) |name| {
        const body = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = test_reply_id,
            .ok = false,
            .@"error" = .{ .code = name, .rejection_proven = true, .retry = "same_identity", .retry_after_ms = "42" },
        }, .{});
        defer a.free(body);
        var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
        try std.testing.expectError(error.InvalidResponse, parseReceipt(a, body, test_reply_request, .{2} ** 16, null, &failure));
        try std.testing.expectEqual(contracts.RefusalCode.unknown_remote, failure.code);
        try std.testing.expectEqualStrings(name, failure.remote_code[0..failure.remote_code_len]);
        try std.testing.expect(!failure.rejection_proven);
        try std.testing.expectEqual(contracts.RetryPolicy.unknown, failure.retry);
        try std.testing.expect(failure.retry_after_ms == null);
    }
}

test "authoritative stale head reply preserves structured typed code proof" {
    const body = "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"stale_head\",\"rejection_proven\":true}}";
    var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
    try std.testing.expectError(error.InvalidResponse, parseReceipt(std.testing.allocator, body, test_reply_request, .{2} ** 16, null, &failure));
    try std.testing.expectEqual(contracts.RefusalCode.stale_head, failure.code);
    try std.testing.expect(failure.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.response_received, failure.phase);
    try std.testing.expectEqual(contracts.RetryPolicy.unknown, failure.retry);
}

test "detailed view preserves evolved schema_version and refuses zero; schema_violation maps cleanly" {
    const a = std.testing.allocator;
    const request_id: contracts.RequestId = .{0xab} ** 16;
    const store_id: [16]u8 = .{0xcd} ** 16;
    const ok_body = try std.json.Stringify.valueAlloc(a, .{
        .protocol = contracts.protocol,
        .request_id = "ab" ** 16,
        .ok = true,
        .result = .{ .id = "d1", .schema_version = "1", .body = .{ .title = "hello" } },
        .view = .{ .store_id = "cd" ** 16, .branch_id = "1", .snapshot = "7", .schema_version = "2", .metric_version = "0", .authority_epoch = "1", .coverage_position = "9" },
    }, .{});
    defer a.free(ok_body);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var adapter: Adapter = .{ .app = undefined, .allocator = a, .io = std.testing.io };
    defer adapter.deinit();
    try adapter.reservePacket();
    var reserved: usize = 0;
    var failure: contracts.DetailedRefusal = .{ .code = .invalid_response };
    const packet = try parseViewOwned(&adapter, arena.allocator(), ok_body, 1, request_id, store_id, &reserved, &failure);
    defer releaseFn(&adapter, packet);
    try std.testing.expectEqual(@as(u64, 2), packet.stamp.schema_version);
    try std.testing.expectEqual(@as(usize, 1), packet.records.len);
    try std.testing.expect(std.mem.indexOf(u8, packet.records[0], "\"schema_version\":\"1\"") != null);

    // Zero view schema_version is rejected.
    const zero_body = try std.json.Stringify.valueAlloc(a, .{
        .protocol = contracts.protocol,
        .request_id = "ab" ** 16,
        .ok = true,
        .result = .{},
        .view = .{ .store_id = "cd" ** 16, .branch_id = "1", .snapshot = "7", .schema_version = "0", .metric_version = "0", .authority_epoch = "1", .coverage_position = "9" },
    }, .{});
    defer a.free(zero_body);
    try adapter.reservePacket();
    var reserved2: usize = 0;
    var published2 = false;
    defer if (!published2) adapter.dropReservation(reserved2);
    failure = .{ .code = .invalid_response };
    if (parseViewOwned(&adapter, arena.allocator(), zero_body, 1, request_id, store_id, &reserved2, &failure)) |bad_packet| {
        published2 = true;
        releaseFn(&adapter, bad_packet);
        return error.TestExpectedError;
    } else |err| try std.testing.expectEqual(error.InvalidResponse, err);

    // Schema evolution refusal maps to RefusalCode.schema_violation with rejection_proven.
    const refusal_body = "{" ++ test_reply_header ++ "\"ok\":false,\"error\":{\"code\":\"schema_violation\",\"rejection_proven\":true}}";
    failure = .{ .code = .invalid_response };
    try std.testing.expectError(error.InvalidResponse, parseReceipt(a, refusal_body, test_reply_request, .{2} ** 16, null, &failure));
    try std.testing.expectEqual(contracts.RefusalCode.schema_violation, failure.code);
    try std.testing.expect(failure.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.response_received, failure.phase);
}

fn inventoryExecute(raw: ?*anyopaque, scope: contracts.CredentialScope, request: contracts.InventoryRequest) contracts.InventoryOutcome {
    var failure: contracts.InventoryRefusal = .{ .base = .{ .code = .invalid_response, .phase = .before_dispatch } };
    const buffer = inventoryCore(raw, scope, request, &failure) catch |err| {
        if (err == error.StaleInventory) {
            failure = .{ .base = .{ .code = .stale_cursor, .phase = .response_received, .rejection_proven = true, .retry = .none }, .detail = .stale_inventory };
        } else if (err != error.InventoryRefused) {
            const phase = failure.base.phase;
            failure.base = localRefusal(err);
            failure.base.phase = phase;
            if (phase != .before_dispatch) failure.base.rejection_proven = false;
            failure.detail = null;
        }
        return .{ .refusal = failure };
    };
    return .{ .buffer = buffer };
}
fn inventoryCore(raw: ?*anyopaque, scope: contracts.CredentialScope, request: contracts.InventoryRequest, failure: *contracts.InventoryRefusal) !contracts.InventoryBuffer {
    const self = try asAdapter(raw);
    try self.begin();
    defer self.finish();
    try authorize(self.app, scope, request.branch_id, null);
    if (!contracts.isDataBranch(request.branch_id)) return error.Forbidden;
    if (request.operation == .page) {
        const input = request.operation.page;
        if (input.kind == .documents or input.kind == .schemas) {
            const collection = input.collection orelse return error.InvalidCommand;
            try wire.validateIdentifier(collection);
        } else if (input.collection != null) return error.InvalidCommand;
    }
    try self.reservePacket();
    var reserved_bytes: usize = 0;
    var published = false;
    defer if (!published) self.dropReservation(reserved_bytes);
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const status = try self.app.database.status();
    const args = switch (request.operation) {
        .open => try a.dupe(u8, "{}"),
        .release => |handle| try std.json.Stringify.valueAlloc(a, .{ .handle = try std.fmt.allocPrint(a, "{d}", .{handle}) }, .{}),
        .page => |page| blk: {
            var object: std.json.ObjectMap = .{};
            try object.put(a, "handle", .{ .string = try std.fmt.allocPrint(a, "{d}", .{page.handle}) });
            try object.put(a, "kind", .{ .string = @tagName(page.kind) });
            if (page.collection) |collection| try object.put(a, "collection", .{ .string = collection });
            try object.put(a, "continuation", if (page.continuation) |value| .{ .string = try std.fmt.allocPrint(a, "{d}", .{value}) } else .null);
            break :blk try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = object }, .{});
        },
    };
    const operation = switch (request.operation) {
        .open => "inventory_open",
        .page => "inventory_page",
        .release => "inventory_release",
    };
    const bytes = try std.fmt.allocPrint(a, query_envelope_format, .{ contracts.protocol, &std.fmt.bytesToHex(status.store_id, .lower), &std.fmt.bytesToHex(self.app.session_id, .lower), &std.fmt.bytesToHex(request.request_id, .lower), request.branch_id, operation, args });
    if (bytes.len > max_encoded_request) return error.LimitExceeded;
    var custody: InventoryCustody = .{ .adapter = self };
    if (request.operation == .open) {
        try reclaimInventoryCustody(self, scope);
        self.lifecycle.lockUncancelable(self.io);
        for (&self.inventory_handles, 0..) |*slot, index| if (slot.* == null and custody.slot == null) {
            slot.* = .{ .handle = 0, .branch = request.branch_id };
            custody.slot = index;
        };
        self.lifecycle.unlock(self.io);
        if (custody.slot == null) return error.LimitExceeded;
    }
    errdefer cleanupInventoryOpen(&custody);
    failure.base.phase = .forwarded_unknown;
    const response = try application.Application.dispatchInventory(self.app, .{ .allocator = a, .io = self.io, .body = bytes, .deadline = std.Io.Clock.Timestamp.now(self.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = scope.principal.id, .can_write = scope.principal.can_write }, .{ .context = &custody, .record = recordInventoryOpen });
    try checkResponseLength(response.body, self.result_limits);
    if (response.body.len > self.result_limits.max_projection_bytes) return error.LimitExceeded;
    try framing.preflight(a, response.body, .{ .max_message_bytes = 65_536, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 65_536 });
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, response.body, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always, .parse_numbers = false });
    const root = try responseHeader(parsed, request.request_id);
    failure.base.phase = .response_received;
    if (!root.get("ok").?.bool) {
        const parsed_failure = try parsedRefusalCore(root, true);
        var parsed_detail: ?contracts.InventoryDetailCode = null;
        const error_object = try responseObject(root.get("error") orelse return error.InvalidResponse);
        if (error_object.get("inventory")) |detail| {
            const object = try responseObject(detail);
            if (object.count() != 2 or !std.mem.eql(u8, try responseString(object, "codec"), "rural.inventory/1")) return error.InvalidResponse;
            parsed_detail = std.meta.stringToEnum(contracts.InventoryDetailCode, try responseString(object, "code")) orelse return error.InvalidResponse;
            const expected: contracts.RefusalCode = switch (parsed_detail.?) {
                .inventory_limit, .inventory_budget_exhausted => .limit_exceeded,
                .stale_inventory => .stale_cursor,
                .invalid_inventory_stream => .invalid_request,
            };
            if (parsed_failure.code != expected) return error.InvalidResponse;
        }
        failure.base = parsed_failure;
        failure.detail = parsed_detail;
        return error.InventoryRefused;
    }
    const result = try responseObject(root.get("result") orelse return error.InvalidResponse);
    if (!std.mem.eql(u8, try responseString(result, "codec"), "rural.inventory/1")) return error.InvalidResponse;
    const handle = try responseDecimal(result, "handle");
    if (request.operation == .open) {
        self.lifecycle.lockUncancelable(self.io);
        const captured = self.inventory_handles[custody.slot.?];
        self.lifecycle.unlock(self.io);
        if (captured == null or captured.?.handle != handle or captured.?.branch != request.branch_id) return error.InvalidResponse;
    } else {
        const expected = switch (request.operation) {
            .page => |page| page.handle,
            .release => |token| token,
            else => unreachable,
        };
        if (handle != expected) return error.InvalidResponse;
        if (request.operation == .release) {
            self.lifecycle.lockUncancelable(self.io);
            for (&self.inventory_handles) |*slot| if (slot.*) |entry| if (entry.handle == handle) {
                slot.* = null;
            };
            self.lifecycle.unlock(self.io);
        }
    }
    // Validate captured view scalars without round trips before owned delivery.
    if (request.operation != .release) {
        const view = try responseObject(result.get("view") orelse return error.InvalidResponse);
        const returned_store = try parseHex16(try responseString(view, "store_id"));
        if (!std.mem.eql(u8, &returned_store, &status.store_id) or try responseDecimal(view, "branch_id") != request.branch_id) return error.InvalidResponse;
        _ = try responseDecimal(view, "open_incarnation");
        _ = try responseDecimal(view, "head");
        _ = try responseDecimal(view, "authority_epoch");
        if (!std.mem.eql(u8, try responseString(result, "order"), application.public_inventory.ordering)) return error.InvalidResponse;
    }
    try self.reserveBytes(response.body.len);
    reserved_bytes = response.body.len;
    const records = try self.allocator.alloc([]u8, 1);
    errdefer self.allocator.free(records);
    records[0] = try self.allocator.dupe(u8, response.body);
    errdefer self.allocator.free(records[0]);
    const owned = try self.allocator.create(OwnedPacket);
    errdefer self.allocator.destroy(owned);
    const generation = try nextGeneration(&packet_generation);
    owned.* = .{ .records = records, .generation = generation, .owned_bytes = response.body.len, .is_inventory = true };
    try authorize(self.app, scope, request.branch_id, null);
    self.app.gate.lockUncancelable(self.io);
    defer self.app.gate.unlock(self.io);
    if (request.operation != .release) {
        const current = try self.app.database.status();
        const binding: application.public_inventory.Binding = .{
            .store_id = current.store_id,
            .open_incarnation = self.app.database.open_id,
            .branch_id = request.branch_id,
            .authority_epoch = (try self.app.database.branchInfo(2, current.context)).head,
            .connection_id = 0,
            .now_ms = try self.app.clock_fn(self.io),
            .principal = scope.principal.id,
            .can_write = scope.principal.can_write,
        };
        const store = if (self.app.inventories) |*value| value else return error.StaleInventory;
        store.invalidateContext(binding);
        try store.validate(binding, handle);
    }
    self.lifecycle.lockUncancelable(self.io);
    owned.next = self.packets;
    self.packets = owned;
    self.lifecycle.unlock(self.io);
    published = true;
    return .{ .bytes = records[0], .generation = generation };
}
fn releaseInventoryBuffer(raw: ?*anyopaque, buffer: contracts.InventoryBuffer) void {
    if (raw == null) return;
    const self: *Adapter = @ptrCast(@alignCast(raw.?));
    self.lifecycle.lockUncancelable(self.io);
    var link = &self.packets;
    while (link.*) |owned| {
        if (owned.is_inventory and owned.generation == buffer.generation and owned.records.len == 1 and owned.records[0].ptr == buffer.bytes.ptr and owned.records[0].len == buffer.bytes.len) {
            link.* = owned.next;
            self.active_releases += 1;
            self.lifecycle.unlock(self.io);
            const bytes = owned.owned_bytes;
            freePacket(self.allocator, owned);
            self.lifecycle.lockUncancelable(self.io);
            self.retained_packets -= 1;
            self.owned_record_bytes -= bytes;
            self.active_releases -= 1;
            self.changed.broadcast(self.io);
            self.lifecycle.unlock(self.io);
            return;
        }
        link = &owned.next;
    }
    self.lifecycle.unlock(self.io);
}

const InventoryCustody = struct { adapter: *Adapter, slot: ?usize = null };
fn recordInventoryOpen(raw: ?*anyopaque, handle: u64, branch: u64) void {
    const custody: *InventoryCustody = @ptrCast(@alignCast(raw.?));
    const self = custody.adapter;
    // Manager's gate -> short lifecycle gate. Close drops lifecycle before
    // acquiring manager's gate and waits active_calls, so order never inverts.
    self.lifecycle.lockUncancelable(self.io);
    self.inventory_handles[custody.slot.?] = .{ .handle = handle, .branch = branch };
    self.lifecycle.unlock(self.io);
}
fn cleanupInventoryOpen(custody: *InventoryCustody) void {
    const index = custody.slot orelse return;
    const self = custody.adapter;
    self.lifecycle.lockUncancelable(self.io);
    const opened = self.inventory_handles[index];
    self.inventory_handles[index] = null;
    self.lifecycle.unlock(self.io);
    if (opened) |owned| if (owned.handle != 0) {
        // The admitted call still owns active_calls. Reclaim a failed opening
        // immediately, even if parsing/copying/scope delivery failed afterwards.
        self.app.gate.lockUncancelable(self.io);
        if (self.app.inventories) |*store| {
            _ = store.discard(owned.handle);
        }
        self.app.gate.unlock(self.io);
    };
}

// The admitted call prevents close from consuming custody while the manager
// gate protects capture identity/expiry. Preserve valid handles on other branches.
fn reclaimInventoryCustody(self: *Adapter, scope: contracts.CredentialScope) !void {
    try self.app.gate.lock(self.io);
    defer self.app.gate.unlock(self.io);
    const store = if (self.app.inventories) |*value| value else return;
    const current = try self.app.database.status();
    var binding: application.public_inventory.Binding = .{
        .store_id = current.store_id,
        .open_incarnation = self.app.database.open_id,
        .branch_id = 1,
        .authority_epoch = (try self.app.database.branchInfo(2, current.context)).head,
        .connection_id = 0,
        .now_ms = try self.app.clock_fn(self.io),
        .principal = scope.principal.id,
        .can_write = scope.principal.can_write,
    };
    store.invalidateContext(binding);
    store.expire(binding.now_ms);
    self.lifecycle.lockUncancelable(self.io);
    defer self.lifecycle.unlock(self.io);
    for (&self.inventory_handles) |*slot| if (slot.*) |entry| {
        binding.branch_id = entry.branch;
        store.validate(binding, entry.handle) catch |err| switch (err) {
            error.StaleInventory => {
                slot.* = null;
            },
            else => return err,
        };
    };
}
