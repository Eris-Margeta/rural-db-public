//! Small SQL syntax frontend. Authority and root qualification belong to the caller.
const std = @import("std");
const query = @import("plan.zig");
const schema = @import("../model/schema.zig");
const wire = @import("../product/wire.zig");
const document = @import("../model/document.zig");

pub const version = "rural.sql-select/1";
pub const join_version = "rural.sql-inner-join/1";
pub const insert_version = "rural.sql-insert/1";
pub const InsertRequest = struct { sql: []const u8, version: []const u8, collection: []const u8, id: []const u8 };
pub const OwnedInsert = struct {
    arena: std.heap.ArenaAllocator,
    collection: []const u8,
    id: []const u8,
    body_json: []const u8,
    pub fn deinit(self: *OwnedInsert) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const update_version = "rural.sql-update-id/1";
pub const UpdateRequest = struct { sql: []const u8, version: []const u8, collection: []const u8, id: []const u8 };
pub const OwnedUpdate = struct {
    arena: std.heap.ArenaAllocator,
    collection: []const u8,
    id: []const u8,
    set_json: []const u8,
    pub fn deinit(self: *OwnedUpdate) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const delete_version = "rural.sql-delete-id/1";
pub const DeleteRequest = struct { sql: []const u8, version: []const u8, collection: []const u8, id: []const u8 };
pub const OwnedDelete = struct {
    arena: std.heap.ArenaAllocator,
    collection: []const u8,
    id: []const u8,
    pub fn deinit(self: *OwnedDelete) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const Request = struct { sql: []const u8, version: []const u8, collection: []const u8, branch_id: u64 };
pub const JoinRequest = struct { sql: []const u8, version: []const u8, left_collection: []const u8, right_collection: []const u8, branch_id: u64 };
pub const Limits = struct {
    max_sql_bytes: usize = 8192,
    max_tokens: usize = 256,
    max_predicates: usize = 32,
    max_projection: usize = 64,
    max_rows: usize = 200,
};
pub const OwnedPlan = struct {
    arena: std.heap.ArenaAllocator,
    plan: query.Plan,
    pub fn deinit(self: *OwnedPlan) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const OwnedJoinPlan = struct {
    arena: std.heap.ArenaAllocator,
    plan: query.JoinPlan,
    pub fn deinit(self: *OwnedJoinPlan) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Supplied schema is borrowed only during lowering; all returned bytes are owned.
pub fn lowerInsert(allocator: std.mem.Allocator, request: InsertRequest, definition: *const schema.Definition, limits: Limits) !OwnedInsert {
    if (!std.mem.eql(u8, request.version, insert_version)) return error.UnsupportedSqlVersion;
    try document.validateAddress(request.collection, request.id);
    if (request.sql.len > @min(limits.max_sql_bytes, 8192)) return error.LimitExceeded;
    if (!std.unicode.utf8ValidateSlice(request.sql)) return error.InvalidSql;
    schema.validateDefinition(definition.*) catch return error.UnsupportedSqlSemantics;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var parser = Parser{ .lexer = .{ .input = request.sql, .maximum = @min(limits.max_tokens, 256) }, .allocator = arena.allocator(), .definition = definition, .limits = limits };
    const body = try parser.insertStatement(request.collection);
    return .{ .arena = arena, .collection = try arena.allocator().dupe(u8, request.collection), .id = try arena.allocator().dupe(u8, request.id), .body_json = body };
}

/// Partial SET is typed here; the existing patch owner validates the merged body.
pub fn lowerUpdate(allocator: std.mem.Allocator, request: UpdateRequest, definition: *const schema.Definition, limits: Limits) !OwnedUpdate {
    if (!std.mem.eql(u8, request.version, update_version)) return error.UnsupportedSqlVersion;
    try document.validateAddress(request.collection, request.id);
    if (request.sql.len > @min(limits.max_sql_bytes, 8192)) return error.LimitExceeded;
    if (!std.unicode.utf8ValidateSlice(request.sql)) return error.InvalidSql;
    schema.validateDefinition(definition.*) catch return error.UnsupportedSqlSemantics;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var parser = Parser{ .lexer = .{ .input = request.sql, .maximum = @min(limits.max_tokens, 256) }, .allocator = arena.allocator(), .definition = definition, .limits = limits };
    const set = try parser.updateStatement(request.collection, request.id);
    return .{ .arena = arena, .collection = try arena.allocator().dupe(u8, request.collection), .id = try arena.allocator().dupe(u8, request.id), .set_json = set };
}

/// Exact metadata selection only; tombstone/revision/relations belong to delete.
pub fn lowerDelete(allocator: std.mem.Allocator, request: DeleteRequest, definition: *const schema.Definition, limits: Limits) !OwnedDelete {
    if (!std.mem.eql(u8, request.version, delete_version)) return error.UnsupportedSqlVersion;
    try document.validateAddress(request.collection, request.id);
    if (request.sql.len > @min(limits.max_sql_bytes, 8192)) return error.LimitExceeded;
    if (!std.unicode.utf8ValidateSlice(request.sql)) return error.InvalidSql;
    schema.validateDefinition(definition.*) catch return error.UnsupportedSqlSemantics;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var parser = Parser{ .lexer = .{ .input = request.sql, .maximum = @min(limits.max_tokens, 256) }, .allocator = arena.allocator(), .definition = definition, .limits = limits };
    try parser.deleteStatement(request.collection, request.id);
    return .{ .arena = arena, .collection = try arena.allocator().dupe(u8, request.collection), .id = try arena.allocator().dupe(u8, request.id) };
}

/// The caller supplies both schemas from one qualified snapshot. Output owns all bytes.
pub fn lowerJoin(allocator: std.mem.Allocator, request: JoinRequest, left: *const schema.Definition, right: *const schema.Definition, limits: Limits) !OwnedJoinPlan {
    if (!std.mem.eql(u8, request.version, join_version)) return error.UnsupportedSqlVersion;
    if (request.sql.len > @min(limits.max_sql_bytes, 8192)) return error.LimitExceeded;
    if (!std.unicode.utf8ValidateSlice(request.sql)) return error.InvalidSql;
    wire.validateIdentifier(request.left_collection) catch return error.InvalidSql;
    wire.validateIdentifier(request.right_collection) catch return error.InvalidSql;
    if (std.mem.eql(u8, request.left_collection, request.right_collection)) return error.UnsupportedSqlSemantics;
    schema.validateDefinition(left.*) catch return error.UnsupportedSqlSemantics;
    schema.validateDefinition(right.*) catch return error.UnsupportedSqlSemantics;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var parser = Parser{ .lexer = .{ .input = request.sql, .maximum = @min(limits.max_tokens, 256), .allow_dot = true }, .allocator = arena.allocator(), .definition = left, .limits = limits };
    const plan = try parser.joinStatement(request, right);
    query.validateJoin(plan, left, right) catch |err| switch (err) {
        error.UnsupportedPathSemantics => return error.UnsupportedSqlSemantics,
        else => return err,
    };
    return .{ .arena = arena, .plan = plan };
}

/// Every output byte is arena-owned; neither Request nor Definition is retained.
pub fn lower(allocator: std.mem.Allocator, request: Request, definition: *const schema.Definition, limits: Limits) !OwnedPlan {
    if (!std.mem.eql(u8, request.version, version)) return error.UnsupportedSqlVersion;
    if (request.sql.len > @min(limits.max_sql_bytes, 8192)) return error.LimitExceeded;
    if (!std.unicode.utf8ValidateSlice(request.sql)) return error.InvalidSql;
    schema.validateDefinition(definition.*) catch return error.UnsupportedSqlSemantics;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var parser = Parser{
        .lexer = .{ .input = request.sql, .maximum = @min(limits.max_tokens, 256) },
        .allocator = arena.allocator(),
        .definition = definition,
        .limits = limits,
    };
    const plan = try parser.statement(request);
    try query.validate(plan, .{
        .max_predicates = @min(limits.max_predicates, 32),
        .max_projection = @min(limits.max_projection, 64),
        .max_limit = @min(limits.max_rows, 200),
    });
    return .{ .arena = arena, .plan = plan };
}

const Kind = enum { word, string, integer, star, comma, dot, left, right, equal, not_equal, less, less_equal, greater, greater_equal, semicolon, end };
const Token = struct { kind: Kind, text: []const u8 = "" };
const Lexer = struct {
    input: []const u8,
    position: usize = 0,
    count: usize = 0,
    maximum: usize,
    allow_dot: bool = false,

    fn next(self: *Lexer) !Token {
        while (self.position < self.input.len and whitespace(self.input[self.position])) self.position += 1;
        if (self.position == self.input.len) return .{ .kind = .end };
        if (self.count == self.maximum) return error.LimitExceeded;
        self.count += 1;
        const start = self.position;
        const byte = self.input[start];
        self.position += 1;
        if (letter(byte)) {
            while (self.position < self.input.len and (letter(self.input[self.position]) or digit(self.input[self.position]))) self.position += 1;
            return .{ .kind = .word, .text = self.input[start..self.position] };
        }
        if (digit(byte) or byte == '-') {
            while (self.position < self.input.len and digit(self.input[self.position])) self.position += 1;
            const text = self.input[start..self.position];
            const digits = if (byte == '-') text[1..] else text;
            if (digits.len == 0 or (digits.len > 1 and digits[0] == '0')) return error.InvalidSql;
            // A number must end at a token boundary, not a decimal/exponent/identifier.
            if (self.position < self.input.len) {
                const following = self.input[self.position];
                if (letter(following) or following == '.') return error.InvalidSql;
            }
            return .{ .kind = .integer, .text = text };
        }
        if (byte == '\'') {
            const content = self.position;
            while (self.position < self.input.len) {
                if (self.input[self.position] == '\'') {
                    if (self.position + 1 < self.input.len and self.input[self.position + 1] == '\'') {
                        self.position += 2;
                        continue;
                    }
                    const end = self.position;
                    self.position += 1;
                    return .{ .kind = .string, .text = self.input[content..end] };
                }
                self.position += 1;
            }
            return error.InvalidSql;
        }
        const kind: Kind = switch (byte) {
            '*' => .star,
            ',' => .comma,
            '.' => if (self.allow_dot) .dot else return error.InvalidSql,
            '(' => .left,
            ')' => .right,
            '=' => .equal,
            ';' => .semicolon,
            '<' => if (self.consume('=')) .less_equal else if (self.consume('>')) .not_equal else .less,
            '>' => if (self.consume('=')) .greater_equal else .greater,
            else => return error.InvalidSql,
        };
        return .{ .kind = kind };
    }
    fn consume(self: *Lexer, byte: u8) bool {
        if (self.position == self.input.len or self.input[self.position] != byte) return false;
        self.position += 1;
        return true;
    }
};

const Parser = struct {
    lexer: Lexer,
    lookahead: ?Token = null,
    allocator: std.mem.Allocator,
    definition: *const schema.Definition,
    limits: Limits,

    fn peek(self: *Parser) !Token {
        if (self.lookahead == null) self.lookahead = try self.lexer.next();
        return self.lookahead.?;
    }
    fn take(self: *Parser) !Token {
        const token = try self.peek();
        self.lookahead = null;
        return token;
    }
    fn accept(self: *Parser, kind: Kind) !bool {
        if ((try self.peek()).kind != kind) return false;
        _ = try self.take();
        return true;
    }
    fn expect(self: *Parser, kind: Kind) !Token {
        const token = try self.take();
        if (token.kind != kind) return error.InvalidSql;
        return token;
    }
    fn keyword(self: *Parser, word: []const u8) !bool {
        const token = try self.peek();
        if (token.kind != .word or !std.ascii.eqlIgnoreCase(token.text, word)) return false;
        _ = try self.take();
        return true;
    }
    fn requireKeyword(self: *Parser, word: []const u8) !void {
        if (!try self.keyword(word)) return error.InvalidSql;
    }
    fn identifier(self: *Parser) ![]const u8 {
        const token = try self.expect(.word);
        if (reserved(token.text)) return error.InvalidSql;
        wire.validateIdentifier(token.text) catch return error.InvalidSql;
        return token.text;
    }
    fn field(self: *Parser, name: []const u8) !schema.Field {
        return fieldIn(self.definition, name);
    }
    fn insertStatement(self: *Parser, collection: []const u8) ![]const u8 {
        try self.requireKeyword("insert");
        try self.requireKeyword("into");
        if (!std.mem.eql(u8, try self.identifier(), collection)) return error.InvalidSql;
        _ = try self.expect(.left);
        var columns: std.ArrayList(schema.Field) = .empty;
        while (true) {
            if (columns.items.len == 32) return error.LimitExceeded;
            const name = try self.identifier();
            for (columns.items) |prior| if (std.mem.eql(u8, prior.name, name)) return error.InvalidSql;
            const column = found: {
                for (self.definition.fields) |candidate| if (std.mem.eql(u8, candidate.name, name)) break :found candidate;
                return error.UnsupportedSqlSemantics;
            };
            if (column.primitive == .array or column.primitive == .object) return error.UnsupportedSqlSemantics;
            try columns.append(self.allocator, column);
            if (!try self.accept(.comma)) break;
        }
        _ = try self.expect(.right);
        try self.requireKeyword("values");
        _ = try self.expect(.left);
        var object: std.json.ObjectMap = .{};
        for (columns.items, 0..) |column, index| {
            if (index != 0) _ = try self.expect(.comma);
            const value: std.json.Value = if (try self.keyword("null")) .null else try self.scalar(column);
            try schema.validateValue(column, value);
            try object.put(self.allocator, try self.allocator.dupe(u8, column.name), value);
        }
        _ = try self.expect(.right);
        _ = try self.accept(.semicolon);
        if ((try self.take()).kind != .end) return error.InvalidSql;
        const value: std.json.Value = .{ .object = object };
        try schema.validate(self.definition.*, value);
        const encoded = try std.json.Stringify.valueAlloc(self.allocator, value, .{});
        if (encoded.len > 16384) return error.LimitExceeded;
        return encoded;
    }
    fn updateStatement(self: *Parser, collection: []const u8, id: []const u8) ![]const u8 {
        try self.requireKeyword("update");
        if (!std.mem.eql(u8, try self.identifier(), collection)) return error.InvalidSql;
        try self.requireKeyword("set");
        var object: std.json.ObjectMap = .{};
        while (true) {
            if (object.count() == 32) return error.LimitExceeded;
            const name = try self.identifier();
            if (object.contains(name)) return error.InvalidSql;
            const column = found: {
                for (self.definition.fields) |candidate| if (std.mem.eql(u8, candidate.name, name)) break :found candidate;
                return error.UnsupportedSqlSemantics;
            };
            if (column.primitive == .array or column.primitive == .object) return error.UnsupportedSqlSemantics;
            _ = try self.expect(.equal);
            const value: std.json.Value = if (try self.keyword("null")) .null else try self.scalar(column);
            try schema.validateValue(column, value);
            try object.put(self.allocator, try self.allocator.dupe(u8, name), value);
            if (!try self.accept(.comma)) break;
        }
        try self.metadataSelector(id);
        const encoded = try std.json.Stringify.valueAlloc(self.allocator, std.json.Value{ .object = object }, .{});
        if (encoded.len > 16384) return error.LimitExceeded;
        return encoded;
    }
    fn metadataSelector(self: *Parser, id: []const u8) !void {
        try self.requireKeyword("where");
        try self.requireKeyword("document_id");
        _ = try self.expect(.left);
        _ = try self.expect(.right);
        _ = try self.expect(.equal);
        const selected = try self.unquote((try self.expect(.string)).text);
        if (!std.mem.eql(u8, selected, id)) return error.InvalidSql;
        _ = try self.accept(.semicolon);
        if ((try self.take()).kind != .end) return error.InvalidSql;
    }
    fn deleteStatement(self: *Parser, collection: []const u8, id: []const u8) !void {
        try self.requireKeyword("delete");
        try self.requireKeyword("from");
        if (!std.mem.eql(u8, try self.identifier(), collection)) return error.InvalidSql;
        try self.metadataSelector(id);
    }
    fn fieldIn(definition: *const schema.Definition, name: []const u8) !schema.Field {
        for (definition.fields) |item| {
            if (!std.mem.eql(u8, name, item.name)) continue;
            if (!item.required or item.nullable or (item.primitive != .string and item.primitive != .integer and item.primitive != .boolean)) return error.UnsupportedSqlSemantics;
            return item;
        }
        return error.UnsupportedSqlSemantics;
    }
    fn comparison(self: *Parser) !query.Comparison {
        return switch ((try self.take()).kind) {
            .equal => .eq,
            .not_equal => .ne,
            .less => .lt,
            .less_equal => .lte,
            .greater => .gt,
            .greater_equal => .gte,
            else => error.InvalidSql,
        };
    }
    const QualifiedField = struct { right: bool, name: []const u8, column: schema.Field };
    fn qualifiedField(self: *Parser, request: JoinRequest, right: *const schema.Definition) !QualifiedField {
        const collection = try self.identifier();
        const is_right = if (std.mem.eql(u8, collection, request.left_collection)) false else if (std.mem.eql(u8, collection, request.right_collection)) true else return error.InvalidSql;
        _ = try self.expect(.dot);
        const name = try self.identifier();
        return .{ .right = is_right, .name = name, .column = try fieldIn(if (is_right) right else self.definition, name) };
    }
    fn joinStatement(self: *Parser, request: JoinRequest, right: *const schema.Definition) !query.JoinPlan {
        try self.requireKeyword("select");
        if (!try self.accept(.star)) return error.UnsupportedSqlSemantics;
        try self.requireKeyword("from");
        if (!std.mem.eql(u8, try self.identifier(), request.left_collection)) return error.InvalidSql;
        if (!try self.keyword("inner")) return error.UnsupportedSqlSemantics;
        try self.requireKeyword("join");
        if (!std.mem.eql(u8, try self.identifier(), request.right_collection)) return error.InvalidSql;
        try self.requireKeyword("on");
        const first = try self.qualifiedField(request, right);
        if (!try self.accept(.equal)) return error.UnsupportedSqlSemantics;
        const second = try self.qualifiedField(request, right);
        if (first.right == second.right) return error.UnsupportedSqlSemantics;
        if (first.column.primitive != second.column.primitive) return error.UnsupportedSqlSemantics;
        var left_predicates: std.ArrayList(query.Predicate) = .empty;
        var right_predicates: std.ArrayList(query.Predicate) = .empty;
        if (try self.keyword("where")) while (true) {
            if (left_predicates.items.len + right_predicates.items.len == @min(self.limits.max_predicates, 32)) return error.LimitExceeded;
            const selected = try self.qualifiedField(request, right);
            const operator = try self.comparison();
            const value = try self.scalar(selected.column);
            const list = if (selected.right) &right_predicates else &left_predicates;
            try list.append(self.allocator, .{ .compare = .{ .operator = operator, .field = try self.allocator.dupe(u8, selected.name), .value = value } });
            if (!try self.keyword("and")) break;
        };
        _ = try self.accept(.semicolon);
        const trailing = try self.take();
        if (trailing.kind != .end) return if (trailing.kind == .word and reserved(trailing.text)) error.UnsupportedSqlSemantics else error.InvalidSql;
        return .{ .branch_id = request.branch_id, .left = .{ .collection = try self.allocator.dupe(u8, request.left_collection), .key = try self.allocator.dupe(u8, if (first.right) second.name else first.name), .predicates = left_predicates.items }, .right = .{ .collection = try self.allocator.dupe(u8, request.right_collection), .key = try self.allocator.dupe(u8, if (first.right) first.name else second.name), .predicates = right_predicates.items } };
    }
    fn appendProjection(self: *Parser, list: *std.ArrayList([]const u8), name: []const u8) !void {
        if (list.items.len == @min(self.limits.max_projection, 64)) return error.LimitExceeded;
        _ = try self.field(name);
        // Projection is a column list, not a duplicate-key JSON object.
        for (list.items) |prior| if (std.mem.eql(u8, name, prior)) return error.InvalidSql;
        try list.append(self.allocator, try self.allocator.dupe(u8, name));
    }
    fn scalar(self: *Parser, column: schema.Field) !std.json.Value {
        const token = try self.take();
        const value: std.json.Value = switch (token.kind) {
            .string => .{ .string = try self.unquote(token.text) },
            .integer => .{ .integer = wire.parseSignedInteger(token.text) catch return error.UnsupportedNumber },
            .word => if (std.ascii.eqlIgnoreCase(token.text, "true")) .{ .bool = true } else if (std.ascii.eqlIgnoreCase(token.text, "false")) .{ .bool = false } else if (std.ascii.eqlIgnoreCase(token.text, "null")) return error.UnsupportedSqlSemantics else return error.InvalidSql,
            else => return error.InvalidSql,
        };
        const matches = switch (column.primitive) {
            .string => value == .string,
            .integer => value == .integer,
            .boolean => value == .bool,
            else => false,
        };
        if (!matches) return error.UnsupportedSqlSemantics;
        return value;
    }
    fn unquote(self: *Parser, text: []const u8) ![]const u8 {
        const result = try self.allocator.alloc(u8, text.len);
        var input: usize = 0;
        var output: usize = 0;
        while (input < text.len) {
            result[output] = text[input];
            output += 1;
            if (text[input] == '\'') input += 1; // Lexer admits only doubled inner quotes.
            input += 1;
        }
        return result[0..output];
    }
    fn statement(self: *Parser, request: Request) !query.Plan {
        try self.requireKeyword("select");
        var projection: std.ArrayList([]const u8) = .empty;
        var predicates: std.ArrayList(query.Predicate) = .empty;
        const counting = try self.keyword("count");
        var summing = false;
        var group_field: ?[]const u8 = null;
        var aggregate_field: ?[]const u8 = null;
        if (!counting) {
            // Speculative token lookahead owns no allocations and is committed
            // only for function syntax; an ordinary column named sum survives.
            var look = self.*;
            if (try look.keyword("sum") and (try look.peek()).kind == .left) {
                self.* = look;
                summing = true;
            }
        }
        if (!counting and !summing) {
            // A copy preserves accepted ordinary projection parsing. Commit only
            // the mixed aggregate prefix; no speculative allocation is retained.
            var look = self.*;
            const first = try look.peek();
            if (first.kind == .word and !reserved(first.text)) {
                const name = try look.identifier();
                if (try look.accept(.comma) and try look.keyword("count")) {
                    _ = try look.expect(.left);
                    _ = try look.expect(.star);
                    _ = try look.expect(.right);
                    self.* = look;
                    _ = try self.field(name);
                    group_field = try self.allocator.dupe(u8, name);
                }
            }
        }
        const grouping = group_field != null;
        if (grouping) {
            // The selected group key is not a row projection.
        } else if (counting) {
            _ = try self.expect(.left);
            _ = try self.expect(.star);
            _ = try self.expect(.right);
        } else if (summing) {
            _ = try self.expect(.left);
            const name = try self.identifier();
            if ((try self.field(name)).primitive != .integer) return error.UnsupportedSqlSemantics;
            aggregate_field = try self.allocator.dupe(u8, name);
            _ = try self.expect(.right);
        } else if (try self.accept(.star)) {
            for (self.definition.fields) |column| try self.appendProjection(&projection, column.name);
        } else {
            while (true) {
                try self.appendProjection(&projection, try self.identifier());
                if (!try self.accept(.comma)) break;
            }
        }
        try self.requireKeyword("from");
        const collection = try self.identifier();
        if (!std.mem.eql(u8, collection, request.collection)) return error.InvalidSql;
        if (try self.keyword("where")) {
            while (true) {
                if (predicates.items.len == @min(self.limits.max_predicates, 32)) return error.LimitExceeded;
                const name = try self.identifier();
                const column = try self.field(name);
                const operator = try self.comparison();
                const value = try self.scalar(column);
                try predicates.append(self.allocator, .{ .compare = .{ .operator = operator, .field = try self.allocator.dupe(u8, name), .value = value } });
                if (!try self.keyword("and")) break;
            }
        }
        if (grouping) {
            try self.requireKeyword("group");
            try self.requireKeyword("by");
            const name = try self.identifier();
            if (!std.mem.eql(u8, name, group_field.?)) return error.InvalidSql;
        }
        var sort: ?query.Sort = null;
        if (try self.keyword("order")) {
            if (counting or summing or grouping) return error.InvalidSql;
            try self.requireKeyword("by");
            const name = try self.identifier();
            _ = try self.field(name);
            const descending = try self.keyword("desc");
            if (!descending) _ = try self.keyword("asc");
            sort = .{ .field = try self.allocator.dupe(u8, name), .descending = descending };
        }
        var row_limit: usize = if (counting or summing or grouping) 0 else 200;
        if (try self.keyword("limit")) {
            if (counting or summing or grouping) return error.InvalidSql;
            const text = (try self.expect(.integer)).text;
            if (text[0] == '-') return error.InvalidSql;
            row_limit = std.fmt.parseInt(usize, text, 10) catch return error.LimitExceeded;
            if (row_limit == 0 or row_limit > @min(self.limits.max_rows, 200)) return error.LimitExceeded;
        }
        _ = try self.accept(.semicolon);
        if ((try self.take()).kind != .end) return error.InvalidSql;
        return .{
            .aggregate = if (grouping) .group_count else if (counting) .count else if (summing) .sum else null,
            .group_field = group_field,
            .aggregate_field = aggregate_field,
            .branch_id = request.branch_id,
            .collection = try self.allocator.dupe(u8, collection),
            .predicates = predicates.items,
            .projection = projection.items,
            .sort = sort,
            .limit = row_limit,
        };
    }
};

fn whitespace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}
fn letter(byte: u8) bool {
    return std.ascii.isAlphabetic(byte) or byte == '_';
}
fn digit(byte: u8) bool {
    return byte >= '0' and byte <= '9';
}
fn reserved(text: []const u8) bool {
    const words = [_][]const u8{ "select", "from", "where", "and", "order", "by", "asc", "desc", "limit", "count", "true", "false", "null", "is", "not", "or", "as", "offset", "group", "having", "distinct", "join", "on", "union", "insert", "update", "delete", "create", "drop", "alter", "begin", "commit", "rollback" };
    for (words) |word| if (std.ascii.eqlIgnoreCase(text, word)) return true;
    return false;
}
