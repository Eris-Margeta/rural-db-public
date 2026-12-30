//! Single-resource grant journal for an exclusively owned format-2 stream.
//! A receipt *is* the complete decision, including the host's evidence digest.
//! No second mutable balance file. This is a bounded local profile, not a
//! network endpoint. A trusted host authenticates the binding and authorizes
//! each operation (including returns) before calling. Serialize each Book.
//! Open with the same trusted binding after failure. Never recreate on loss.
const std = @import("std");
const grants = @import("grant_envelope.zig");
const receipts = @import("receipt_log.zig");
pub const Log = receipts.Format2(@import("grove_format.zig"));
const A = std.mem.Allocator;
const Id = grants.Id;
const Scope = grants.Scope;
const Digest = [32]u8;
const max_serial = std.math.maxInt(u64);

/// Local v1 limits. No partial submission or splitting across receipts.
pub const max_changes = 128;
pub const max_decisions = 4096;
pub const max_rows = 4096;
pub const Binding = struct {
    scope: Scope,
    epoch: u64,
    resource: grants.ResourceKey,
    root_id: Id,
    maximum: u64,
    authority_digest: Digest,
};

/// One canonical stream per store-wide root ID. Changing a tenant,
/// resource or grant term must never mint another copy of this root.
pub fn streamName(root_id: Id) [32]u8 {
    return std.fmt.bytesToHex(root_id, .lower);
}

pub const Key = struct { client: Id, serial: u64 };
pub const Request = struct {
    key: Key,
    epoch: u64,
    evidence: Digest,
    changes: []const grants.Allocation,
};
pub const Result = struct { cut: Log.Cut, replayed: bool };

const header_len = 4 + 16 * 3 + 8 + 16 * 2 + 17 + 16 + 8 + 32;
const request_len = 4 + 32 + 16 + 8 + 8 + 32 + 4;
const change_len = 1 + 16 + 17 + 8 + 8;
const max_record = request_len + max_changes * change_len;
const opening = "{\"data\":\"";
const closing = "\"}";
const Body = [opening.len + 2 * max_record + closing.len]u8;
const init_kind = "grant_root_v1";
const apply_kind = "grant_apply_v1";

fn writeNumber(out: []u8, value: u64) void {
    std.mem.writeInt(u64, out[0..8], value, .little);
}

fn readNumber(in: []const u8) u64 {
    return std.mem.readInt(u64, in[0..8], .little);
}

fn header(b: Binding) [header_len]u8 {
    var out: [header_len]u8 = @splat(0);
    out[0..4].* = "RGE1".*;
    out[4..20].* = b.scope.store_id;
    out[20..36].* = b.scope.tenant_id;
    out[36..52].* = b.scope.domain_id;
    writeNumber(out[52..60], b.epoch);
    out[60..76].* = b.resource.account_id;
    out[76..92].* = b.resource.unit_id;
    if (b.resource.location) |location| switch (location) {
        .device => |id| {
            out[92] = 1;
            out[93..109].* = id;
        },
        .provider => |id| {
            out[92] = 2;
            out[93..109].* = id;
        },
    };
    out[109..125].* = b.root_id;
    writeNumber(out[125..133], b.maximum);
    out[133..header_len].* = b.authority_digest;
    return out;
}

fn encodeBody(out: *Body, raw: []const u8) []const u8 {
    const alphabet = "0123456789abcdef";
    @memcpy(out[0..opening.len], opening);
    for (raw, 0..) |byte, i| {
        out[opening.len + 2 * i] = alphabet[byte >> 4];
        out[opening.len + 2 * i + 1] = alphabet[byte & 15];
    }
    const end = opening.len + raw.len * 2;
    @memcpy(out[end..][0..closing.len], closing);
    return out[0 .. end + closing.len];
}

fn unpack(out: *[max_record]u8, body: []const u8) ![]const u8 {
    if (body.len > @sizeOf(Body) or body.len < opening.len + closing.len or
        !std.mem.startsWith(u8, body, opening) or !std.mem.endsWith(u8, body, closing)) return error.InvalidRecord;
    const hex = body[opening.len .. body.len - closing.len];
    for (hex) |c| if (!std.ascii.isDigit(c) and (c < 'a' or c > 'f')) return error.InvalidRecord;
    return std.fmt.hexToBytes(out, hex) catch error.InvalidRecord;
}

fn encode(out: *[max_record]u8, binding: Binding, context: Digest, req: Request) ![]const u8 {
    if (req.epoch != binding.epoch) return error.WrongEpoch;
    if (req.key.serial == 0 or req.changes.len == 0) return error.InvalidRecord;
    if (req.changes.len > max_changes) return error.TooManyAllocations;
    out[0..4].* = "RGA1".*;
    out[4..36].* = context;
    out[36..52].* = req.key.client;
    writeNumber(out[52..60], req.key.serial);
    writeNumber(out[60..68], req.epoch);
    out[68..100].* = req.evidence;
    std.mem.writeInt(u32, out[100..104], @intCast(req.changes.len), .little);
    for (req.changes, 0..) |op, i| {
        if (!binding.scope.eql(op.scope) or !binding.resource.eql(op.resource)) return error.WrongScope;
        const entry = out[request_len + i * change_len ..][0..change_len];
        entry[0] = switch (op.operation) {
            .reserve => 1,
            .subdivide => 2,
            .spend => 3,
            .return_unused => 4,
            .close => 5,
        };
        entry[1..17].* = op.reservation_id;
        entry[17] = @intFromBool(op.parent_reservation_id != null);
        entry[18..34].* = op.parent_reservation_id orelse @as(Id, @splat(0));
        writeNumber(entry[34..42], op.previous_generation);
        writeNumber(entry[42..50], op.quantity);
    }
    return out[0 .. request_len + change_len * req.changes.len];
}

fn decode(changes: *[max_changes]grants.Allocation, binding: Binding, context: Digest, raw: []const u8) !Request {
    if (raw.len < request_len or !std.mem.eql(u8, raw[0..4], "RGA1") or
        !std.mem.eql(u8, raw[4..36], &context)) return error.InvalidRecord;
    const count = std.mem.readInt(u32, raw[100..104], .little);
    if (count == 0 or count > max_changes or raw.len != request_len + count * change_len) return error.InvalidRecord;
    if (readNumber(raw[60..68]) != binding.epoch) return error.WrongEpoch;
    for (changes[0..count], 0..) |*op, i| {
        const entry = raw[request_len + i * change_len ..][0..change_len];
        op.* = .{
            .scope = binding.scope,
            .resource = binding.resource,
            .operation = switch (entry[0]) {
                1 => .reserve,
                2 => .subdivide,
                3 => .spend,
                4 => .return_unused,
                5 => .close,
                else => return error.InvalidRecord,
            },
            .reservation_id = entry[1..17].*,
            .parent_reservation_id = switch (entry[17]) {
                0 => if (std.mem.allEqual(u8, entry[18..34], 0)) null else return error.InvalidRecord,
                1 => entry[18..34].*,
                else => return error.InvalidRecord,
            },
            .previous_generation = readNumber(entry[34..42]),
            .quantity = readNumber(entry[42..50]),
        };
    }
    return .{
        .key = .{ .client = raw[36..52].*, .serial = readNumber(raw[52..60]) },
        .epoch = binding.epoch,
        .evidence = raw[68..100].*,
        .changes = changes[0..count],
    };
}

pub const Book = struct {
    allocator: A,
    log: *Log,
    node: []const u8,
    binding: Binding,
    context: Digest,
    cut: Log.Cut = .{},
    rows: []grants.Row,
    positions: std.AutoHashMapUnmanaged(Key, Log.Cut) = .empty,
    clients: std.AutoHashMapUnmanaged(Id, u64) = .empty,
    fenced: bool = false,

    pub fn deinit(self: *Book) void {
        self.clients.deinit(self.allocator);
        self.positions.deinit(self.allocator);
        self.allocator.free(self.rows);
        self.allocator.free(self.node);
        self.* = undefined;
    }

    fn init(a: A, log: *Log, node: []const u8, binding: Binding) !Book {
        if (log.recovery_only) return error.Immutable;
        if (binding.epoch == 0) return error.WrongEpoch;
        if (!std.mem.eql(u8, &binding.scope.store_id, &log.identity.store_id)) return error.WrongScope;
        try receipts.validateNode(node);
        // Recovery appends audit events to the local FORMAT node. Keep that
        // stream distinct even on a case-insensitive filesystem.
        if (std.ascii.eqlIgnoreCase(node, log.identity.node)) return error.AuditStream;
        if (!std.mem.eql(u8, node, &streamName(binding.root_id))) return error.WrongStream;
        try log.requireServing();
        if (try receipts.followerMarked(log.base.io, log.store, node)) return error.FollowerNode;
        const rows = try grants.issueRoot(a, binding.scope, &.{}, binding.resource, binding.root_id, binding.maximum);
        errdefer a.free(rows);
        var context: Digest = undefined;
        std.crypto.hash.sha2.Sha256.hash(&header(binding), &context, .{});
        return .{ .allocator = a, .log = log, .node = try a.dupe(u8, node), .binding = binding, .context = context, .rows = rows };
    }

    /// The issuer must reserve the entire root externally before creation.
    /// A replay of this call is a stale cut. Recover with open instead.
    pub fn create(a: A, log: *Log, node: []const u8, binding: Binding, at: []const u8) !Book {
        var book = try init(a, log, node, binding);
        errdefer book.deinit();
        var body: Body = undefined;
        const row = try log.appendAt(node, .{}, init_kind, at, encodeBody(&body, &header(binding)));
        defer receipts.freeReceipt(log.base.allocator, row);
        book.cut = .{ .seq = row.seq, .hash = row.hash };
        return book;
    }

    /// Recompute every decision from the authenticated format-2 stream.
    /// An absent stream is never an implicit new allocation. An enclosing
    /// supervisor must additionally verify its independent, current epoch.
    pub fn open(a: A, log: *Log, node: []const u8, binding: Binding) !Book {
        var book = try init(a, log, node, binding);
        errdefer book.deinit();
        const through = try log.head(node);
        if (through == 0) return error.MissingGrant;
        if (through > max_decisions + 1) return error.Capacity;
        var raw: [max_record]u8 = undefined;
        var changes: [max_changes]grants.Allocation = undefined;
        while (book.cut.seq < through) {
            const batch = try log.read(a, node, book.cut.seq + 1, @min(32, through - book.cut.seq));
            defer receipts.freeReceipts(a, batch);
            if (batch.len == 0) return error.InvalidRecord;
            for (batch) |row| {
                if (row.seq != book.cut.seq + 1 or !std.mem.eql(u8, &row.prev, &book.cut.hash)) return error.InvalidRecord;
                const bytes = try unpack(&raw, row.body);
                const cut = Log.Cut{ .seq = row.seq, .hash = row.hash };
                if (row.seq == 1) {
                    if (!std.mem.eql(u8, row.kind, init_kind) or !std.mem.eql(u8, bytes, &header(binding))) return error.BindingMismatch;
                    book.cut = cut;
                } else {
                    if (!std.mem.eql(u8, row.kind, apply_kind)) return error.InvalidRecord;
                    const req = try decode(&changes, binding, book.context, bytes);
                    const next = try book.prepare(req);
                    book.install(req.key, next, cut);
                }
            }
        }
        try grants.validate(a, binding.scope, book.rows);
        try book.requireCurrent();
        return book;
    }

    fn requireCurrent(self: *Book) !void {
        if (self.fenced) return error.ReopenRequired;
        if (try self.log.head(self.node) != self.cut.seq) return error.StaleCut;
    }

    fn prepare(self: *Book, req: Request) ![]grants.Row {
        if (self.positions.count() >= max_decisions) return error.Capacity;
        const previous = self.clients.get(req.key.client) orelse 0;
        if (previous == max_serial or req.key.serial != previous + 1) return error.SerialGap;
        try self.positions.ensureUnusedCapacity(self.allocator, 1);
        try self.clients.ensureUnusedCapacity(self.allocator, 1);
        const next = try grants.reduce(self.allocator, self.binding.scope, self.rows, req.changes);
        errdefer self.allocator.free(next);
        try checkCapacity(next, self.positions.count() + 1);
        return next;
    }

    // Reserve room for settlement *and* return, even if they arrive in
    // separate decisions. The row cap includes tombstones. A close needs no
    // new rows. Actual disk and evidence space are separate host obligations.
    pub fn checkCapacity(rows: []const grants.Row, decisions: usize) !void {
        if (rows.len > max_rows or decisions > max_decisions) return error.Capacity;
        var owed: usize = 0;
        for (rows) |row| switch (row.status) {
            .open => owed += if (row.kind == .direct) @as(usize, 2) else 1,
            .settled => owed += 1,
            .returned, .closed => {},
        };
        if (owed > max_decisions - decisions) return error.Capacity;
    }

    /// All allocation and fallible work precedes the publication point.
    fn install(self: *Book, key: Key, next: []grants.Row, cut: Log.Cut) void {
        self.positions.putAssumeCapacityNoClobber(key, cut);
        self.clients.putAssumeCapacity(key.client, key.serial);
        self.allocator.free(self.rows);
        self.rows = next;
        self.cut = cut;
    }

    pub fn balance(self: *Book, id: Id) !?grants.Row {
        try self.requireCurrent();
        return grants.find(self.binding.scope, self.rows, self.binding.resource, id);
    }

    fn lookup(self: *Book, key: Key, expected: []const u8) !?Log.Cut {
        try self.requireCurrent();
        const cut = self.positions.get(key) orelse return null;
        const batch = try self.log.read(self.allocator, self.node, cut.seq, 1);
        defer receipts.freeReceipts(self.allocator, batch);
        if (batch.len != 1 or !std.mem.eql(u8, &batch[0].hash, &cut.hash)) return error.InvalidRecord;
        if (!std.mem.eql(u8, expected, batch[0].body)) return error.OperationConflict;
        return cut;
    }

    pub fn resolve(self: *Book, req: Request) !?Log.Cut {
        var raw: [max_record]u8 = undefined;
        var body: Body = undefined;
        const encoded = try encode(&raw, self.binding, self.context, req);
        return self.lookup(req.key, encodeBody(&body, encoded));
    }

    /// No direct child release or provider dispatch occurs here. The result
    /// covers only the local accounting and evidence decision in this book.
    pub fn commit(self: *Book, req: Request, at: []const u8) !Result {
        var raw: [max_record]u8 = undefined;
        var body: Body = undefined;
        const encoded = try encode(&raw, self.binding, self.context, req);
        const bytes = encodeBody(&body, encoded);
        if (try self.lookup(req.key, bytes)) |cut| return .{ .cut = cut, .replayed = true };
        const next = try self.prepare(req);
        errdefer self.allocator.free(next);
        const row = self.log.appendAt(self.node, self.cut, apply_kind, at, bytes) catch |err| {
            if (err != error.OutOfMemory and err != error.InvalidRecord) self.fenced = true;
            return err;
        };
        defer receipts.freeReceipt(self.log.base.allocator, row);
        const cut = Log.Cut{ .seq = row.seq, .hash = row.hash };
        self.install(req.key, next, cut);
        return .{ .cut = cut, .replayed = false };
    }
};
