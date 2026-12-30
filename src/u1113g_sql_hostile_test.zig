//! Hostile and property suite for src/query/sql_select.zig, the buyer-facing
//! SQL frontend (SELECT, INNER JOIN, INSERT, UPDATE-by-id, DELETE-by-id).
//! Pure buffers, no IO. Every lowering runs on std.testing.allocator, so a
//! leak on any refusal path fails the test. Does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113g_sql_hostile_test.zig
const std = @import("std");
const testing = std.testing;
const sql = @import("query/sql_select.zig");
const schema = @import("model/schema.zig");

const definition: schema.Definition = .{ .id = "facts", .version = 1, .fields = &.{
    .{ .name = "tag", .primitive = .string, .required = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
    .{ .name = "active", .primitive = .boolean, .required = true },
} };

const select_seeds = [_][]const u8{
    "SELECT * FROM facts",
    "SELECT * FROM facts WHERE rank = 1",
    "SELECT * FROM facts WHERE tag = 'it''s' AND rank >= 2",
    "SELECT * FROM facts ORDER BY rank LIMIT 5",
    "SELECT tag, rank FROM facts WHERE active = true",
};
const join_seeds = [_][]const u8{
    "SELECT * FROM left INNER JOIN right ON left.tag = right.tag",
    "SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE left.tag = 'G' AND right.tag = 'G'",
};
const insert_seeds = [_][]const u8{
    "INSERT INTO facts (tag,rank,active) VALUES ('alpha',2,true)",
    "INSERT INTO facts (tag,rank,active) VALUES ('it''s',-7,false)",
};
const update_seeds = [_][]const u8{
    "UPDATE facts SET rank = 3 WHERE DOCUMENT_ID() = 'first'",
    "UPDATE facts SET tag = 'x', active = false WHERE DOCUMENT_ID() = 'first'",
};
const delete_seeds = [_][]const u8{
    "DELETE FROM facts WHERE DOCUMENT_ID() = 'first'",
};

const dictionary = [_][]const u8{
    " ",     "'",     "''",   "(",     ")",                   ",",                   ".",                    ";",      "*",        "=",     "<>",     "!=",     "<",   "<=",     ">",             ">=",
    "-",     "0",     "00",   "-0",    "9223372036854775807", "9223372036854775808", "-9223372036854775809", "SELECT", "FROM",     "WHERE", "AND",    "OR",     "NOT", "NULL",   "IS",            "IN",
    "ORDER", "BY",    "DESC", "LIMIT", "INNER",               "JOIN",                "ON",                   "AS",     "INSERT",   "INTO",  "VALUES", "UPDATE", "SET", "DELETE", "DOCUMENT_ID()", "true",
    "false", "facts", "left", "right", "tag",                 "rank",                "active",               "\x00",   "\xc3\xa9", "\xff",  "\t",     "\n",     "--",  "/*",     "\\",
};

const Kind = enum { select, join, insert, update, delete };

/// Outcome fingerprint: error name, or a stable digest of the lowered output.
const Outcome = struct {
    err: ?anyerror = null,
    digest: u64 = 0,
    fn eql(a: Outcome, b: Outcome) bool {
        if ((a.err == null) != (b.err == null)) return false;
        if (a.err) |e| if (!std.mem.eql(u8, @errorName(e), @errorName(b.err.?))) return false;
        return a.digest == b.digest;
    }
};

fn hashPlanStrings(h: *std.hash.Wyhash, plan: anytype) void {
    h.update(plan.collection);
    h.update(std.mem.asBytes(&plan.limit));
    h.update(std.mem.asBytes(&plan.predicates.len));
    for (plan.projection) |p| h.update(p);
}

fn run(kind: Kind, text: []const u8, limits: sql.Limits) Outcome {
    const a = testing.allocator;
    var h = std.hash.Wyhash.init(0);
    switch (kind) {
        .select => {
            var owned = sql.lower(a, .{ .sql = text, .version = sql.version, .collection = "facts", .branch_id = 1 }, &definition, limits) catch |e| return .{ .err = e };
            defer owned.deinit();
            hashPlanStrings(&h, owned.plan);
            std.debug.assert(owned.plan.limit <= 200);
            std.debug.assert(owned.plan.predicates.len <= 32);
            std.debug.assert(owned.plan.projection.len <= 64);
        },
        .join => {
            var owned = sql.lowerJoin(a, .{ .sql = text, .version = sql.join_version, .left_collection = "left", .right_collection = "right", .branch_id = 1 }, &definition, &definition, limits) catch |e| return .{ .err = e };
            defer owned.deinit();
            owned.plan.validateStructure() catch |e| std.debug.panic("lowerJoin admitted a structurally invalid plan for {s}: {s}", .{ text, @errorName(e) });
            h.update(owned.plan.left.collection);
            h.update(owned.plan.right.collection);
            h.update(owned.plan.left.key);
            h.update(owned.plan.right.key);
        },
        .insert => {
            var owned = sql.lowerInsert(a, .{ .sql = text, .version = sql.insert_version, .collection = "facts", .id = "first" }, &definition, limits) catch |e| return .{ .err = e };
            defer owned.deinit();
            // The lowered body must be well-formed JSON whose shape the schema admits.
            const parsed = std.json.parseFromSlice(std.json.Value, a, owned.body_json, .{}) catch |e|
                std.debug.panic("lowerInsert produced non-JSON for {s}: {s}", .{ text, @errorName(e) });
            defer parsed.deinit();
            schema.validate(definition, parsed.value) catch |e|
                std.debug.panic("lowerInsert produced a schema-invalid body for {s}: {s} ({s})", .{ text, owned.body_json, @errorName(e) });
            h.update(owned.body_json);
        },
        .update => {
            var owned = sql.lowerUpdate(a, .{ .sql = text, .version = sql.update_version, .collection = "facts", .id = "first" }, &definition, limits) catch |e| return .{ .err = e };
            defer owned.deinit();
            const parsed = std.json.parseFromSlice(std.json.Value, a, owned.set_json, .{}) catch |e|
                std.debug.panic("lowerUpdate produced non-JSON for {s}: {s}", .{ text, @errorName(e) });
            defer parsed.deinit();
            std.debug.assert(parsed.value == .object);
            h.update(owned.set_json);
        },
        .delete => {
            var owned = sql.lowerDelete(a, .{ .sql = text, .version = sql.delete_version, .collection = "facts", .id = "first" }, &definition, limits) catch |e| return .{ .err = e };
            defer owned.deinit();
            h.update(owned.id);
        },
    }
    return .{ .digest = h.final() };
}

fn seedsOf(kind: Kind) []const []const u8 {
    return switch (kind) {
        .select => &select_seeds,
        .join => &join_seeds,
        .insert => &insert_seeds,
        .update => &update_seeds,
        .delete => &delete_seeds,
    };
}

fn mutate(random: std.Random, seed: []const u8, out: []u8) []const u8 {
    var len: usize = @min(seed.len, out.len);
    @memcpy(out[0..len], seed[0..len]);
    const rounds = random.intRangeAtMost(usize, 1, 4);
    for (0..rounds) |_| {
        switch (random.uintLessThan(u8, 6)) {
            0 => if (len > 0) { // flip a byte
                out[random.uintLessThan(usize, len)] = random.int(u8);
            },
            1 => if (len > 0) { // delete a byte
                const at = random.uintLessThan(usize, len);
                std.mem.copyForwards(u8, out[at .. len - 1], out[at + 1 .. len]);
                len -= 1;
            },
            2 => { // insert a dictionary token
                const tok = dictionary[random.uintLessThan(usize, dictionary.len)];
                if (len + tok.len <= out.len) {
                    const at = random.uintAtMost(usize, len);
                    std.mem.copyBackwards(u8, out[at + tok.len .. len + tok.len], out[at..len]);
                    @memcpy(out[at .. at + tok.len], tok);
                    len += tok.len;
                }
            },
            3 => len = random.uintAtMost(usize, len), // truncate
            4 => if (len > 0 and len * 2 <= out.len) { // duplicate the statement
                @memcpy(out[len .. 2 * len], out[0..len]);
                len *= 2;
            },
            else => if (len > 0) { // swap case of a byte
                const at = random.uintLessThan(usize, len);
                out[at] ^= if (std.ascii.isAlphabetic(out[at])) 0x20 else 0;
            },
        }
    }
    return out[0..len];
}

test "every seed statement lowers successfully" {
    inline for (std.meta.fields(Kind)) |field| {
        const kind: Kind = @enumFromInt(field.value);
        for (seedsOf(kind)) |text| {
            const outcome = run(kind, text, .{});
            if (outcome.err) |e| std.debug.print("seed {s} refused: {s}\n", .{ text, @errorName(e) });
            try testing.expect(outcome.err == null);
        }
    }
}

test "mutated statements never panic, never leak, and lower deterministically" {
    var prng = std.Random.DefaultPrng.init(0x5eed_1113_0010);
    const random = prng.random();
    var buf: [1024]u8 = undefined;
    var refused: usize = 0;
    var admitted: usize = 0;
    for (0..6000) |_| {
        const kind: Kind = @enumFromInt(random.uintLessThan(u8, 5));
        const seeds = seedsOf(kind);
        const text = mutate(random, seeds[random.uintLessThan(usize, seeds.len)], &buf);
        const first = run(kind, text, .{});
        const second = run(kind, text, .{});
        if (!first.eql(second)) std.debug.print("nondeterministic {s} [{s}]: {any} vs {any}\n", .{ @tagName(kind), text, first, second });
        try testing.expect(first.eql(second));
        if (first.err == null) admitted += 1 else refused += 1;
    }
    // The mutator must exercise both admission and refusal paths.
    try testing.expect(admitted > 100);
    try testing.expect(refused > 100);
}

test "random byte strings are refused without panic or leak" {
    var prng = std.Random.DefaultPrng.init(0xbad_5e1ec7);
    const random = prng.random();
    var buf: [512]u8 = undefined;
    for (0..4000) |_| {
        const len = random.uintAtMost(usize, buf.len);
        random.bytes(buf[0..len]);
        inline for (std.meta.fields(Kind)) |field| {
            const outcome = run(@enumFromInt(field.value), buf[0..len], .{});
            // A random byte string is never a valid statement for any verb.
            try testing.expect(outcome.err != null);
        }
    }
}

test "invalid utf8 is refused before parsing for every verb" {
    const bad = [_][]const u8{ "SELECT * FROM facts WHERE tag = '\xff'", "SELECT * FROM facts\xc3", "\xed\xa0\x80" };
    inline for (std.meta.fields(Kind)) |field| for (bad) |text| {
        const outcome = run(@enumFromInt(field.value), text, .{});
        try testing.expectEqual(@as(?anyerror, error.InvalidSql), outcome.err);
    };
}

test "byte limit is enforced exactly and capped at 8192 even for generous callers" {
    const base = "SELECT * FROM facts";
    // Exactly at a tight cap: admitted. One byte more: refused.
    try testing.expect(run(.select, base, .{ .max_sql_bytes = base.len }).err == null);
    try testing.expectEqual(@as(?anyerror, error.LimitExceeded), run(.select, base, .{ .max_sql_bytes = base.len - 1 }).err);
    // A caller asking for more than 8192 bytes still gets 8192.
    var big: [8193]u8 = undefined;
    @memcpy(big[0..base.len], base);
    @memset(big[base.len..], ' ');
    try testing.expectEqual(@as(?anyerror, error.LimitExceeded), run(.select, &big, .{ .max_sql_bytes = 1 << 20 }).err);
    try testing.expect(run(.select, big[0..8192], .{ .max_sql_bytes = 1 << 20 }).err == null);
}

test "token limit is enforced and capped at 256" {
    // SELECT * FROM facts = 4 tokens.
    try testing.expect(run(.select, "SELECT * FROM facts", .{ .max_tokens = 4 }).err == null);
    try testing.expectEqual(@as(?anyerror, error.LimitExceeded), run(.select, "SELECT * FROM facts", .{ .max_tokens = 3 }).err);
    // A long projection list beyond 256 tokens is refused even with a huge token budget.
    var list = std.ArrayList(u8).empty;
    defer list.deinit(testing.allocator);
    try list.appendSlice(testing.allocator, "SELECT tag");
    for (0..200) |_| try list.appendSlice(testing.allocator, ", tag");
    try list.appendSlice(testing.allocator, " FROM facts");
    const outcome = run(.select, list.items, .{ .max_tokens = 1 << 20, .max_projection = 1 << 20 });
    try testing.expect(outcome.err != null);
}

test "wrong protocol versions are refused for every verb" {
    const a = testing.allocator;
    try testing.expectError(error.UnsupportedSqlVersion, sql.lower(a, .{ .sql = select_seeds[0], .version = sql.join_version, .collection = "facts", .branch_id = 1 }, &definition, .{}));
    try testing.expectError(error.UnsupportedSqlVersion, sql.lowerJoin(a, .{ .sql = join_seeds[0], .version = sql.version, .left_collection = "left", .right_collection = "right", .branch_id = 1 }, &definition, &definition, .{}));
    try testing.expectError(error.UnsupportedSqlVersion, sql.lowerInsert(a, .{ .sql = insert_seeds[0], .version = sql.update_version, .collection = "facts", .id = "first" }, &definition, .{}));
    try testing.expectError(error.UnsupportedSqlVersion, sql.lowerUpdate(a, .{ .sql = update_seeds[0], .version = sql.delete_version, .collection = "facts", .id = "first" }, &definition, .{}));
    try testing.expectError(error.UnsupportedSqlVersion, sql.lowerDelete(a, .{ .sql = delete_seeds[0], .version = sql.insert_version, .collection = "facts", .id = "first" }, &definition, .{}));
}

test "join refuses identical or malformed collection names" {
    const a = testing.allocator;
    try testing.expectError(error.UnsupportedSqlSemantics, sql.lowerJoin(a, .{ .sql = join_seeds[0], .version = sql.join_version, .left_collection = "left", .right_collection = "left", .branch_id = 1 }, &definition, &definition, .{}));
    try testing.expectError(error.InvalidSql, sql.lowerJoin(a, .{ .sql = join_seeds[0], .version = sql.join_version, .left_collection = "le ft", .right_collection = "right", .branch_id = 1 }, &definition, &definition, .{}));
}

test "statements stacked after a semicolon are refused" {
    inline for (std.meta.fields(Kind)) |field| {
        const kind: Kind = @enumFromInt(field.value);
        for (seedsOf(kind)) |seed| {
            var buf: [512]u8 = undefined;
            const text = try std.fmt.bufPrint(&buf, "{s}; {s}", .{ seed, seed });
            try testing.expect(run(kind, text, .{}).err != null);
        }
    }
}

fn lowerSelectAlloc(allocator: std.mem.Allocator, text: []const u8) !void {
    var owned = try sql.lower(allocator, .{ .sql = text, .version = sql.version, .collection = "facts", .branch_id = 1 }, &definition, .{});
    owned.deinit();
}
fn lowerJoinAlloc(allocator: std.mem.Allocator, text: []const u8) !void {
    var owned = try sql.lowerJoin(allocator, .{ .sql = text, .version = sql.join_version, .left_collection = "left", .right_collection = "right", .branch_id = 1 }, &definition, &definition, .{});
    owned.deinit();
}
fn lowerInsertAlloc(allocator: std.mem.Allocator, text: []const u8) !void {
    var owned = try sql.lowerInsert(allocator, .{ .sql = text, .version = sql.insert_version, .collection = "facts", .id = "first" }, &definition, .{});
    owned.deinit();
}
fn lowerUpdateAlloc(allocator: std.mem.Allocator, text: []const u8) !void {
    var owned = try sql.lowerUpdate(allocator, .{ .sql = text, .version = sql.update_version, .collection = "facts", .id = "first" }, &definition, .{});
    owned.deinit();
}

test "allocation failure at any point leaks nothing" {
    for (select_seeds) |text| try testing.checkAllAllocationFailures(testing.allocator, lowerSelectAlloc, .{text});
    for (join_seeds) |text| try testing.checkAllAllocationFailures(testing.allocator, lowerJoinAlloc, .{text});
    for (insert_seeds) |text| try testing.checkAllAllocationFailures(testing.allocator, lowerInsertAlloc, .{text});
    for (update_seeds) |text| try testing.checkAllAllocationFailures(testing.allocator, lowerUpdateAlloc, .{text});
}
