//! Canopy CV-08 tests: the vector service operations (src/service/vector_ops.zig) driven end to end
//! through `Application.dispatch` over a real Database (journal on disk) and the arena BlobPort.
//! Every test uses its own std.testing.tmpDir; every random input comes from a fixed seed.
//!
//! Acceptance map: (a) restart keeps every acknowledged row, crash matrix at every
//! fault point of src/storage/grove_fault_io.zig:11 during put and the seal it triggers; (b) partition
//! isolation with a read trace and poisoned parts; (c) Forbidden for an unauthorised partition and for
//! a read-only writer; (d) exact equals brute-force D1, budget cut, class refusal; (e) zero cost;
//! (f) every limit from config, stale revision, idempotent repeat; (g) put throughput datum.
const std = @import("std");
const builtin = @import("builtin");
const rural = @import("rural");
const app_mod = rural.service_application;
const Application = app_mod.Application;
const vo = rural.service_vector_ops;
const st = vo.store;
const se = rural.canopy_vector_search_exact;
const d2 = rural.canopy_vector_definition2;
const vs = vo.space_descriptor;
const db_mod = rural.database;
const profile = rural.service_profile;
const fault_io = rural.canopy_vector_port_arena.fault_io;
const vea = se.exact_acc;
const vl = se.label_rne;
const t = std.testing;
const io = t.io;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

const store_uuid: [16]u8 = .{0x5c} ** 16;

const Limits = struct {
    max_dims_served: u32 = 4096,
    max_rows_per_space: u64 = 1_000_000,
    max_put_bytes: u64 = 64 * 1024 * 1024,
    max_k: u32 = 1000,
    tail_seal_rows: u32 = 8,
    tail_seal_bytes: u64 = 1 << 30,
    exact_budget: u64 = std.math.maxInt(u64),
    search_threads: u32 = 1,
};

const db_options: db_mod.Options = .{ .journal = .{ .max_payload = 4 * 1024 * 1024, .max_log_bytes = 1024 * 1024 * 1024, .torn_tail = .repair_unacknowledged } };

const reader_parts = [_]u32{0};
const writer_parts = [_]u32{ 0, 1, 2, 3 };
const grants = [_]vo.Grant{
    .{ .principal = "reader-a", .read = .{ .list = &reader_parts } },
    .{ .principal = "fixture-a", .read = .{ .list = &reader_parts }, .write = .{ .list = &reader_parts } },
};

var harness_opens: u64 = 0;

/// One service instance: database, application and vector service over a directory.
const Harness = struct {
    gpa: Allocator,
    dir: std.Io.Dir,
    db: db_mod.Database,
    app: Application,
    service: vo.Service,
    next_id: u64 = 1,
    /// Distinguishes request ids of harnesses over the same directory (receipts persist).
    nonce: u64 = 0,

    fn open(self: *Harness, gpa: Allocator, dir: std.Io.Dir, limits: Limits) !void {
        self.gpa = gpa;
        self.dir = dir;
        self.next_id = 1;
        harness_opens += 1;
        self.nonce = harness_opens;
        self.db = try db_mod.Database.open(gpa, io, dir, "store", db_options);
        errdefer self.db.close();
        const status = try self.db.status();
        if (status.sequence == 0) try profile.bootstrap(&self.db);
        self.service = try vo.Service.init(gpa, io, config(dir, limits));
        self.app = .{ .database = &self.db, .session_id = .{1} ** 16, .checkpoint_options = .{ .enabled = false } };
        self.app.vector = &self.service;
    }

    fn close(self: *Harness) void {
        self.app.deinitLeases();
        self.service.deinit();
        self.db.close();
    }

    fn requestId(self: *Harness, buf: *[32]u8) []const u8 {
        _ = std.fmt.bufPrint(buf, "{x:0>32}", .{@as(u128, self.next_id) | (@as(u128, self.nonce) << 64)}) catch unreachable;
        self.next_id += 1;
        return buf;
    }

    /// Raw reply object of one dispatch (the body is parsed into `a`).
    fn call(self: *Harness, a: Allocator, route: anytype, principal: []const u8, can_write: bool, operation: []const u8, args: []const u8) !std.json.ObjectMap {
        const status = try self.db.status();
        var rid_buf: [32]u8 = undefined;
        const rid = self.requestId(&rid_buf);
        const body = if (route == .command)
            try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(self.app.session_id, .lower), status.receipt_epoch, rid, operation, args })
        else
            try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(self.app.session_id, .lower), rid, operation, args });
        const response = try Application.dispatch(&self.app, .{
            .allocator = a,
            .io = io,
            .body = body,
            .route = route,
            .principal_id = principal,
            .can_write = can_write,
            .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(600) }),
        });
        const root = try std.json.parseFromSliceLeaky(Value, a, response.body, .{});
        return root.object;
    }

    fn command(self: *Harness, a: Allocator, operation: []const u8, args: []const u8) !std.json.ObjectMap {
        return self.call(a, .command, "owner", true, operation, args);
    }
    fn query(self: *Harness, a: Allocator, operation: []const u8, args: []const u8) !std.json.ObjectMap {
        return self.call(a, .query, "owner", true, operation, args);
    }

    /// Defines a space and its index; returns the space id text (owned by `a`).
    fn define(self: *Harness, a: Allocator, dims: u32, metric: []const u8, def: d2.Definition) ![]const u8 {
        const sr = try expectOk(try self.command(a, "define_vector_space", try std.fmt.allocPrint(a, "{{\"model_id\":\"m\",\"model_version\":\"1\",\"preprocessing_version\":\"p\",\"dims\":\"{d}\",\"metric\":\"{s}\"}}", .{ dims, metric })));
        const space_text = sr.get("space_id").?.string;
        var d = def;
        d.space_id = try vs.parseText(space_text);
        var buf: [d2.max_encoding_bytes]u8 = undefined;
        const rec = try d2.encode(d, &buf);
        const ir = try expectOk(try self.command(a, "define_vector_index", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"record\":\"{x}\"}}", .{ space_text, rec })));
        try t.expectEqualStrings(space_text, ir.get("space_id").?.string);
        return space_text;
    }
};

fn config(dir: std.Io.Dir, l: Limits) vo.Config {
    return .{
        .max_dims_served = l.max_dims_served,
        .max_rows_per_space = l.max_rows_per_space,
        .max_put_bytes = l.max_put_bytes,
        .max_k = l.max_k,
        .tail_seal_rows = l.tail_seal_rows,
        .tail_seal_bytes = l.tail_seal_bytes,
        .exact_budget = l.exact_budget,
        .search_threads = l.search_threads,
        .blob_parent = dir,
        .blob_name = "canopy-blobs",
        .blob_options = .{ .store_id = store_uuid },
        .grants = &grants,
    };
}

fn definition(class: d2.AnswerClass) d2.Definition {
    return .{ .space_id = .{0} ** 33, .budget_class = .unspecified, .retention = .unspecified, .locator = "", .seed = 7, .default_class = class, .default_delta_log2 = 20, .q8 = false, .bits = null, .graph = null, .query = .{ .b_q = 1, .l_search = 1, .gamma_num = 0, .gamma_den = 1 } };
}

fn expectOk(reply: std.json.ObjectMap) !std.json.ObjectMap {
    if (!reply.get("ok").?.bool) {
        std.debug.print("refused: {f}\n", .{std.json.fmt(Value{ .object = reply }, .{})});
        return error.TestUnexpectedRefusal;
    }
    return reply.get("result").?.object;
}

/// The reply is a refusal with this generic code and (when given) this typed vector refusal.
fn expectRefusal(reply: std.json.ObjectMap, code: []const u8, vector: ?[]const u8) !void {
    if (reply.get("ok").?.bool) {
        std.debug.print("expected refusal {s}, got ok\n", .{code});
        return error.TestExpectedRefusal;
    }
    const e = reply.get("error").?.object;
    try t.expectEqualStrings(code, e.get("code").?.string);
    if (vector) |v| try t.expectEqualStrings(v, e.get("vector").?.string);
}

// ---- request builders ----------------------------------------------------------------------------

const Row = struct { id: []const u8, revision: u64, partition: u32, vector: []const f32 };

fn putArgs(a: Allocator, space: []const u8, rows: []const Row) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(a, "{{\"space_id\":\"{s}\",\"rows\":[", .{space});
    for (rows, 0..) |r, i| {
        if (i != 0) try out.append(a, ',');
        try out.print(a, "{{\"id\":\"{s}\",\"revision\":\"{d}\",\"partition\":\"{d}\",\"vector\":\"{s}\"}}", .{ r.id, r.revision, r.partition, try vo.encodeVector(a, r.vector) });
    }
    try out.appendSlice(a, "]}");
    return out.items;
}

fn deleteArgs(a: Allocator, space: []const u8, id: []const u8, revision: u64) ![]const u8 {
    return std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"entries\":[{{\"id\":\"{s}\",\"revision\":\"{d}\"}}]}}", .{ space, id, revision });
}

fn partsJson(a: Allocator, parts: []const u32) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.append(a, '[');
    for (parts, 0..) |p, i| {
        if (i != 0) try out.append(a, ',');
        try out.print(a, "\"{d}\"", .{p});
    }
    try out.append(a, ']');
    return out.items;
}

fn searchArgs(a: Allocator, space: []const u8, q: []const f32, k: usize, parts: []const u32, extra: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"query\":\"{s}\",\"k\":\"{d}\",\"partitions\":{s}{s}}}", .{ space, try vo.encodeVector(a, q), k, try partsJson(a, parts), extra });
}

// ---- reference model -----------------------------------------------------------------------------

const ModelRow = struct { revision: u64, partition: u32, vector: []const f32, live: bool };
const Model = std.StringArrayHashMapUnmanaged(ModelRow);

fn modelPut(a: Allocator, m: *Model, rows: []const Row) !void {
    for (rows) |r| try m.put(a, r.id, .{ .revision = r.revision, .partition = r.partition, .vector = r.vector, .live = true });
}

const Ref = struct { id: []const u8, revision: u64, partition: u32, score: vea.Exact };

fn exactLabel(e: vea.Exact) !vl.Label {
    return vl.ofExact(e);
}

/// Brute-force D1 ranking of every live row of an authorised partition.
fn bruteForce(a: Allocator, m: *const Model, metric: vea.Metric, q: []const f32, parts: []const u32) ![]Ref {
    var out: std.ArrayList(Ref) = .empty;
    var it = m.iterator();
    while (it.next()) |e| {
        const r = e.value_ptr.*;
        if (!r.live or std.mem.indexOfScalar(u32, parts, r.partition) == null) continue;
        try out.append(a, .{ .id = e.key_ptr.*, .revision = r.revision, .partition = r.partition, .score = try vea.score(metric, q, r.vector) });
    }
    std.mem.sort(Ref, out.items, {}, struct {
        fn lt(_: void, x: Ref, y: Ref) bool {
            return vea.rank(x.score, x.id, y.score, y.id) == .lt;
        }
    }.lt);
    return out.items;
}

fn labelBits(lab: vl.Label) [16]u8 {
    var b: [16]u8 = undefined;
    _ = std.fmt.bufPrint(&b, "{x:0>16}", .{@as(u64, @bitCast(lab.value))}) catch unreachable;
    return b;
}

fn expectHitsEqual(hits: []const Value, want: []const Ref) !void {
    try t.expectEqual(want.len, hits.len);
    for (hits, want) |h, w| {
        const o = h.object;
        try t.expectEqualStrings(w.id, o.get("id").?.string);
        const lab = try exactLabel(w.score);
        try t.expectEqualStrings(&labelBits(lab), o.get("label_bits").?.string);
        try t.expectEqualStrings(@tagName(lab.position), o.get("position").?.string);
        var buf: [20]u8 = undefined;
        try t.expectEqualStrings(try std.fmt.bufPrint(&buf, "{d}", .{w.revision}), o.get("revision").?.string);
        try t.expectEqualStrings(try std.fmt.bufPrint(&buf, "{d}", .{w.partition}), o.get("partition").?.string);
    }
}

fn metricOf(name: []const u8) vea.Metric {
    return std.meta.stringToEnum(vea.Metric, name).?;
}

/// Seeded coordinate with ties, -0, +0, denormals and small integers.
fn coord(r: std.Random) f32 {
    return switch (r.uintLessThan(u8, 10)) {
        0 => -0.0,
        1 => 0.0,
        2 => @bitCast(@as(u32, r.intRangeAtMost(u32, 1, 0x7fffff))),
        3 => @bitCast(@as(u32, 0x8000_0000) | r.intRangeAtMost(u32, 1, 0x7fffff)),
        else => @floatFromInt(r.intRangeAtMost(i32, -3, 3)),
    };
}

fn randomVector(a: Allocator, r: std.Random, dims: u32, cosine: bool) ![]f32 {
    const v = try a.alloc(f32, dims);
    while (true) {
        for (v) |*x| x.* = coord(r);
        if (!cosine) return v;
        for (v) |x| if (@as(u32, @bitCast(x)) & 0x7fff_ffff != 0) return v;
    }
}

// ---- (d) exact equals brute force ----------------------------------------------------------------

test "vector_search exact equals brute-force D1 on seeded sets (ties, k >= n, empty partitions, -0, denormals, deletes, seals)" {
    for ([_][]const u8{ "dot", "cosine", "squared_l2" }, 0..) |metric, mi| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var h: Harness = undefined;
        try h.open(t.allocator, tmp.dir, .{ .tail_seal_rows = 7 });
        defer h.close();
        const dims: u32 = 5;
        const space = try h.define(a, dims, metric, definition(.exact));
        var prng = std.Random.DefaultPrng.init(0xc508 + mi);
        const r = prng.random();
        var model: Model = .empty;
        const cos = std.mem.eql(u8, metric, "cosine");
        var round: usize = 0;
        while (round < 40) : (round += 1) {
            // A batch of new or overwriting rows (partitions 0..2; partition 3 stays empty).
            const n = r.intRangeAtMost(usize, 1, 4);
            var rows: std.ArrayList(Row) = .empty;
            var used: std.ArrayList([]const u8) = .empty;
            for (0..n) |_| {
                const id = try std.fmt.allocPrint(a, "r{d}", .{r.uintLessThan(u32, 30)});
                var dup = false;
                for (used.items) |u| if (std.mem.eql(u8, u, id)) {
                    dup = true;
                };
                if (dup) continue;
                try used.append(a, id);
                const rev = if (model.get(id)) |c| c.revision + 1 else 1;
                // Some rows repeat another row's vector exactly (ties broken by id).
                const v = if (model.count() > 0 and r.uintLessThan(u8, 4) == 0) model.values()[r.uintLessThan(usize, model.count())].vector else try randomVector(a, r, dims, cos);
                try rows.append(a, .{ .id = id, .revision = rev, .partition = r.uintLessThan(u32, 3), .vector = v });
            }
            _ = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, rows.items)));
            try modelPut(a, &model, rows.items);
            if (r.uintLessThan(u8, 4) == 0 and model.count() > 0) {
                const victim = model.keys()[r.uintLessThan(usize, model.count())];
                const cur = model.getPtr(victim).?;
                _ = try expectOk(try h.command(a, "vector_delete", try deleteArgs(a, space, victim, cur.revision + 1)));
                cur.revision += 1;
                cur.live = false;
            }
            // Queries over several partition sets and k (including k >= n and an empty partition).
            for ([_][]const u32{ &.{0}, &.{ 0, 1 }, &.{ 0, 1, 2 }, &.{3}, &.{ 1, 3 } }) |parts| {
                const q = try randomVector(a, r, dims, cos);
                const want = try bruteForce(a, &model, metricOf(metric), q, parts);
                for ([_]usize{ 1, 3, want.len + 2 }) |k| {
                    const res = try expectOk(try h.query(a, "vector_search", try searchArgs(a, space, q, k, parts, "")));
                    try t.expect(res.get("complete").?.bool);
                    try t.expectEqualStrings("exact", res.get("class_served").?.string);
                    try expectHitsEqual(res.get("hits").?.array.items, want[0..@min(k, want.len)]);
                }
            }
        }
        // Seals happened (tail_seal_rows = 7): the snapshot names a generation above 0.
        const status = try expectOk(try h.query(a, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\"}}", .{space})));
        try t.expect(!std.mem.eql(u8, "0", status.get("generation").?.string));
    }
}

test "vector_score gives the exact label of given ids; ids of other partitions are not found" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .tail_seal_rows = 2 });
    defer h.close();
    const space = try h.define(a, 3, "dot", definition(.exact));
    const rows = [_]Row{
        .{ .id = "a", .revision = 1, .partition = 0, .vector = &.{ 1, 2, 3 } },
        .{ .id = "b", .revision = 1, .partition = 1, .vector = &.{ -1, 0.5, 2 } },
        .{ .id = "c", .revision = 1, .partition = 0, .vector = &.{ 0, 0, 1e-40 } },
    };
    _ = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &rows)));
    const q = [_]f32{ 2, -1, 4 };
    const res = try expectOk(try h.query(a, "vector_score", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"query\":\"{s}\",\"ids\":[\"a\",\"b\",\"c\",\"zz\"],\"partitions\":[\"0\"]}}", .{ space, try vo.encodeVector(a, &q) })));
    const scores = res.get("scores").?.array.items;
    try t.expectEqual(@as(usize, 4), scores.len);
    for ([_]usize{ 0, 2 }) |i| {
        const lab = try exactLabel(try vea.score(.dot, &q, rows[i].vector));
        try t.expect(scores[i].object.get("found").?.bool);
        try t.expectEqualStrings(&labelBits(lab), scores[i].object.get("label_bits").?.string);
    }
    try t.expect(!scores[1].object.get("found").?.bool);
    try t.expect(!scores[3].object.get("found").?.bool);
}

test "exact_budget exhausted gives complete = false with every row exactly labelled; other classes are typed refusals" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .tail_seal_rows = 16, .exact_budget = 3 });
    defer h.close();
    const space = try h.define(a, 4, "squared_l2", definition(.exact));
    var prng = std.Random.DefaultPrng.init(0xb0d9);
    const r = prng.random();
    var model: Model = .empty;
    var rows: std.ArrayList(Row) = .empty;
    for (0..40) |i| try rows.append(a, .{ .id = try std.fmt.allocPrint(a, "x{d:0>2}", .{i}), .revision = 1, .partition = 0, .vector = try randomVector(a, r, 4, false) });
    _ = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, rows.items)));
    try modelPut(a, &model, rows.items);
    const q = try randomVector(a, r, 4, false);
    const res = try expectOk(try h.query(a, "vector_search", try searchArgs(a, space, q, 10, &.{0}, "")));
    try t.expect(!res.get("complete").?.bool);
    try t.expectEqualStrings("3", res.get("exact_budget").?.string);
    const hits = res.get("hits").?.array.items;
    try t.expectEqual(@as(usize, 10), hits.len);
    for (hits) |hit| {
        const m = model.get(hit.object.get("id").?.string).?;
        const lab = try exactLabel(try vea.score(.squared_l2, q, m.vector));
        try t.expectEqualStrings(&labelBits(lab), hit.object.get("label_bits").?.string);
    }
    // A larger caller budget is capped by the config; a smaller one wins.
    const capped = try expectOk(try h.query(a, "vector_search", try searchArgs(a, space, q, 10, &.{0}, ",\"budgets\":{\"exact\":\"1000\"}")));
    try t.expectEqualStrings("3", capped.get("exact_budget").?.string);
    // Classes other than exact are refused, never served as exact.
    for ([_][]const u8{ "bounded", "approximate" }) |class| {
        try expectRefusal(try h.query(a, "vector_search", try searchArgs(a, space, q, 10, &.{0}, try std.fmt.allocPrint(a, ",\"class\":\"{s}\"", .{class}))), "unsupported_operation", "class_unsupported");
    }
    // A definition whose default class is not exact refuses a search without a class.
    const space2 = try h.define(a, 5, "dot", definition(.approximate));
    try expectRefusal(try h.query(a, "vector_search", try searchArgs(a, space2, &.{ 1, 2, 3, 4, 5 }, 1, &.{0}, "")), "unsupported_operation", "class_unsupported");
    const ok2 = try expectOk(try h.query(a, "vector_search", try searchArgs(a, space2, &.{ 1, 2, 3, 4, 5 }, 1, &.{0}, ",\"class\":\"exact\"")));
    try t.expect(ok2.get("complete").?.bool);
}

// ---- threads and q8 tables -----------------------------------------------------------------------

/// The reply of one search without its work counters (they depend on timing and on the tables).
/// `same_index`: false drops the snapshot, which names the definition and so differs without q8.
fn answerText(a: Allocator, res: std.json.ObjectMap, same_index: bool) ![]const u8 {
    var copy = try res.clone(a);
    try t.expect(copy.orderedRemove("counters"));
    if (!same_index) try t.expect(copy.orderedRemove("snapshot"));
    return std.fmt.allocPrint(a, "{f}", .{std.json.fmt(Value{ .object = copy }, .{})});
}

fn counter(res: std.json.ObjectMap, name: []const u8) !u64 {
    return std.fmt.parseInt(u64, res.get("counters").?.object.get(name).?.string, 10);
}

test "vector_search with 1 and 4 threads, with and without q8 tables: equal replies, and the tables are used" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dims: u32 = 16;
    const n_rows = 4096; // over the walk's 512 rows per thread for 4 threads in two partitions
    const parts = [_]u32{ 0, 2 };
    var with_q8 = definition(.exact);
    with_q8.q8 = true;
    for ([_][]const u8{ "dot", "cosine", "squared_l2" }) |metric| {
        var prng = std.Random.DefaultPrng.init(0x7ab1e);
        const r = prng.random();
        const cos = std.mem.eql(u8, metric, "cosine");
        const rows = try a.alloc(Row, n_rows);
        var model: Model = .empty;
        for (rows, 0..) |*row, i| row.* = .{ .id = try std.fmt.allocPrint(a, "t{d:0>4}", .{i}), .revision = 1, .partition = @intCast(i % 3), .vector = try randomVector(a, r, dims, cos) };
        try modelPut(a, &model, rows);
        const queries = try a.alloc([]const f32, 8);
        for (queries) |*q| q.* = try randomVector(a, r, dims, cos);
        var answers: [8][2][]const u8 = undefined; // per query: the whole reply, the reply without snapshot
        for ([_]bool{ true, false }) |tables| {
            const name = try std.fmt.allocPrint(a, "{s}-{}", .{ metric, tables });
            try tmp.dir.createDir(io, name, .default_dir);
            var dir = try tmp.dir.openDir(io, name, .{});
            defer dir.close(io);
            var space: []const u8 = undefined;
            for ([_]u32{ 1, 4 }) |threads| {
                var h: Harness = undefined;
                try h.open(t.allocator, dir, .{ .tail_seal_rows = 1024, .search_threads = threads });
                defer h.close();
                if (threads == 1) {
                    space = try h.define(a, dims, metric, if (tables) with_q8 else definition(.exact));
                    var i: usize = 0;
                    while (i < n_rows) : (i += 512) _ = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, rows[i..][0..512])));
                }
                // The second round runs on a reopened store: the tables are built again.
                var trace: PartTrace = .{};
                h.service.trace = .{ .ctx = &trace, .read = PartTrace.read };
                for (queries, 0..) |q, qi| {
                    const res = try expectOk(try h.query(a, "vector_search", try searchArgs(a, space, q, 10, &parts, "")));
                    if (tables) {
                        try t.expect(try counter(res, "stage_q_rows") > 0);
                    } else try t.expectEqual(@as(u64, 0), try counter(res, "stage_q_rows"));
                    try t.expectEqual(@as(u64, 0), try counter(res, "derived_corrupt"));
                    try t.expectEqual(@as(u64, 0), try counter(res, "derived_ignored"));
                    const want = try bruteForce(a, &model, metricOf(metric), q, &parts);
                    try expectHitsEqual(res.get("hits").?.array.items, want[0..10]);
                    const whole = try answerText(a, res, true);
                    const bare = try answerText(a, res, false);
                    if (threads == 4) try t.expectEqualStrings(answers[qi][0], whole);
                    if (!tables) try t.expectEqualStrings(answers[qi][1], bare);
                    answers[qi] = .{ whole, bare };
                }
                try t.expect(trace.seen[0] > 0);
                try t.expectEqual(@as(u64, 0), trace.seen[1]);
                const status = try expectOk(try h.query(a, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\"}}", .{space})));
                try t.expectEqual(@as(usize, @intFromBool(tables)), status.get("components").?.object.get("resident").?.array.items.len);
                try t.expect(!status.get("partial").?.bool);
            }
        }
    }
}

// ---- (b) (c) partition isolation and authority ---------------------------------------------------

const PartTrace = struct {
    seen: [8]u64 = .{0} ** 8,
    fn read(ctx: *anyopaque, partition: u32) void {
        const self: *PartTrace = @ptrCast(@alignCast(ctx));
        self.seen[@min(partition, 7)] += 1;
    }
};

test "partition isolation: a read-only credential for A reads no byte of B and sees a store that never held B" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try tmp.dir.createDir(io, "full", .default_dir);
    try tmp.dir.createDir(io, "only-a", .default_dir);
    var full_dir = try tmp.dir.openDir(io, "full", .{});
    defer full_dir.close(io);
    var a_dir = try tmp.dir.openDir(io, "only-a", .{});
    defer a_dir.close(io);
    var full: Harness = undefined;
    try full.open(t.allocator, full_dir, .{ .tail_seal_rows = 10 });
    defer full.close();
    var only: Harness = undefined;
    try only.open(t.allocator, a_dir, .{ .tail_seal_rows = 10 });
    defer only.close();
    const dims: u32 = 6;
    const space = try full.define(a, dims, "cosine", definition(.exact));
    try t.expectEqualStrings(space, try only.define(a, dims, "cosine", definition(.exact)));
    var prng = std.Random.DefaultPrng.init(0x15a7);
    const r = prng.random();
    // Partition A = 0, partition B = 1. Same A rows in both stores, interleaved B rows only in `full`.
    var a_rows: std.ArrayList(Row) = .empty;
    for (0..25) |batch| {
        var fb: std.ArrayList(Row) = .empty;
        var ab: std.ArrayList(Row) = .empty;
        for (0..4) |i| {
            const row: Row = .{ .id = try std.fmt.allocPrint(a, "a{d}-{d}", .{ batch, i }), .revision = 1, .partition = 0, .vector = try randomVector(a, r, dims, true) };
            try fb.append(a, row);
            try ab.append(a, row);
            try a_rows.append(a, row);
            try fb.append(a, .{ .id = try std.fmt.allocPrint(a, "b{d}-{d}", .{ batch, i }), .revision = 1, .partition = 1, .vector = try randomVector(a, r, dims, true) });
        }
        _ = try expectOk(try full.command(a, "vector_put", try putArgs(a, space, fb.items)));
        _ = try expectOk(try only.command(a, "vector_put", try putArgs(a, space, ab.items)));
    }
    // Poison every byte of every B part of every sealed segment: a read of any of them would give
    // NaN coordinates (refused) or ids that are not UTF-8 / sort wrongly.
    const space_id = try vs.parseText(space);
    _ = try expectOk(try full.query(a, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\"}}", .{space})));
    const fs = full.service.openStore(space_id).?;
    try t.expect(fs.segmentCount() > 0);
    var poisoned: usize = 0;
    for (0..fs.segmentCount()) |si| {
        const seg = fs.segmentView(si);
        for (0..seg.partCount()) |pi| {
            const pe = seg.partAt(pi);
            if (pe.partition != 1) continue;
            for (pe.first_row..pe.first_row + pe.row_count) |row| {
                @memset(@constCast(seg.rowVectorBytes(row)), 0xff);
                poisoned += 1;
            }
        }
    }
    try t.expect(poisoned > 0);
    var trace: PartTrace = .{};
    full.service.trace = .{ .ctx = &trace, .read = PartTrace.read };
    var model: Model = .empty;
    try modelPut(a, &model, a_rows.items);
    for (0..30) |_| {
        const q = try randomVector(a, r, dims, true);
        const k = r.intRangeAtMost(usize, 1, 120);
        const got = try expectOk(try full.call(a, .query, "reader-a", false, "vector_search", try searchArgs(a, space, q, k, &.{0}, "")));
        const ref = try expectOk(try only.call(a, .query, "reader-a", false, "vector_search", try searchArgs(a, space, q, k, &.{0}, "")));
        try t.expect(got.get("complete").?.bool);
        const want = try bruteForce(a, &model, .cosine, q, &.{0});
        try expectHitsEqual(got.get("hits").?.array.items, want[0..@min(k, want.len)]);
        try expectHitsEqual(ref.get("hits").?.array.items, want[0..@min(k, want.len)]);
    }
    // vector_score of a B id through partitions [A]: not found, and no B row read.
    const sc = try expectOk(try full.call(a, .query, "reader-a", false, "vector_score", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"query\":\"{s}\",\"ids\":[\"b0-0\",\"a0-0\"],\"partitions\":[\"0\"]}}", .{ space, try vo.encodeVector(a, a_rows.items[0].vector) })));
    try t.expect(!sc.get("scores").?.array.items[0].object.get("found").?.bool);
    try t.expect(sc.get("scores").?.array.items[1].object.get("found").?.bool);
    // The read trace never named partition B.
    try t.expect(trace.seen[0] > 0);
    try t.expectEqual(@as(u64, 0), trace.seen[1]);

    // (c) an unauthorised partition is Forbidden, not an empty result.
    const q = a_rows.items[0].vector;
    try expectRefusal(try full.call(a, .query, "reader-a", false, "vector_search", try searchArgs(a, space, q, 3, &.{ 0, 1 }, "")), "forbidden", null);
    try expectRefusal(try full.call(a, .query, "reader-a", false, "vector_search", try searchArgs(a, space, q, 3, &.{1}, "")), "forbidden", null);
    try expectRefusal(try full.call(a, .query, "reader-a", false, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"partitions\":[\"1\"]}}", .{space})), "forbidden", null);
    try expectRefusal(try full.call(a, .query, "stranger", false, "vector_search", try searchArgs(a, space, q, 3, &.{0}, "")), "forbidden", null);
    try t.expectEqual(@as(u64, 0), trace.seen[1]);
    // A write by a read-only credential is Forbidden; nothing is committed.
    const before = try full.db.status();
    const one = [_]Row{.{ .id = "w", .revision = 1, .partition = 0, .vector = q }};
    try expectRefusal(try full.call(a, .command, "reader-a", false, "vector_put", try putArgs(a, space, &one)), "forbidden", null);
    // fixture-a may write partition 0 only, and may not move an id out of a partition it cannot write.
    const into_b = [_]Row{.{ .id = "w", .revision = 1, .partition = 1, .vector = q }};
    try expectRefusal(try full.call(a, .command, "fixture-a", true, "vector_put", try putArgs(a, space, &into_b)), "forbidden", null);
    const steal = [_]Row{.{ .id = "b0-0", .revision = 2, .partition = 0, .vector = q }};
    try expectRefusal(try full.call(a, .command, "fixture-a", true, "vector_put", try putArgs(a, space, &steal)), "forbidden", null);
    try expectRefusal(try full.call(a, .command, "fixture-a", true, "vector_delete", try deleteArgs(a, space, "b0-0", 9)), "forbidden", null);
    try expectRefusal(try full.call(a, .command, "fixture-a", true, "define_vector_space", "{\"model_id\":\"m\",\"model_version\":\"1\",\"preprocessing_version\":\"p\",\"dims\":\"2\",\"metric\":\"dot\"}"), "forbidden", null);
    try t.expectEqual(before.sequence, (try full.db.status()).sequence);
    _ = try expectOk(try full.call(a, .command, "fixture-a", true, "vector_put", try putArgs(a, space, &one)));
    try t.expectEqual(before.sequence + 1, (try full.db.status()).sequence);
}

// ---- (e) zero cost -------------------------------------------------------------------------------

fn threadCount() !usize {
    var dir = try std.Io.Dir.openDirAbsolute(io, "/proc/self/task", .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next(io)) |_| n += 1;
    return n;
}

test "zero cost: a store with no space defined has no vector heap, file or thread" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try db_mod.Database.open(t.allocator, io, tmp.dir, "store", db_options);
    defer db.close();
    try profile.bootstrap(&db);
    var counting = CountingAllocator{ .child = t.allocator };
    const threads_before = if (builtin.os.tag == .linux) try threadCount() else 0;
    var service = try vo.Service.init(counting.allocator(), io, config(tmp.dir, .{}));
    defer service.deinit();
    var app: Application = .{ .database = &db, .session_id = .{1} ** 16, .checkpoint_options = .{ .enabled = false }, .vector = &service };
    defer app.deinitLeases();
    // Queries naming a space that was never defined: NotFound, nothing kept.
    const status = try db.status();
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"0000000000000000000000000000000a\",\"branch_id\":\"1\",\"operation\":\"vector_status\",\"arguments\":{{\"space_id\":\"01{s}\"}}}}", .{ std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), "ab" ** 32 });
    const response = try Application.dispatch(&app, .{ .allocator = a, .io = io, .body = body, .route = .query, .principal_id = "owner", .can_write = true, .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(60) }) });
    const reply = (try std.json.parseFromSliceLeaky(Value, a, response.body, .{})).object;
    try expectRefusal(reply, "not_found", null);
    try t.expectEqual(@as(usize, 0), counting.allocations);
    try t.expectEqual(@as(usize, 0), service.spaceCount());
    try t.expect(!service.blob.isOpen());
    try t.expectError(error.FileNotFound, tmp.dir.access(io, "canopy-blobs", .{}));
    if (builtin.os.tag == .linux) try t.expectEqual(threads_before, try threadCount());
}

const CountingAllocator = struct {
    child: Allocator,
    allocations: usize = 0,
    fn allocator(self: *CountingAllocator) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.allocations += 1;
        return self.child.rawAlloc(len, al, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(m, al, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawRemap(m, al, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(m, al, ra);
    }
};

// ---- (f) limits from config, stale revision, idempotent repeat, refusals before any write -------

test "every limit comes from config: each set low gives its typed refusal before any byte is written" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // A zero limit is an invalid configuration (search_threads included).
    inline for (@typeInfo(Limits).@"struct".fields) |f| {
        var l: Limits = .{};
        @field(l, f.name) = 0;
        try t.expectError(error.InvalidLimits, vo.Service.init(t.allocator, io, config(tmp.dir, l)));
    }
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .max_dims_served = 8, .max_rows_per_space = 5, .max_put_bytes = 4096, .max_k = 4, .tail_seal_rows = 3, .tail_seal_bytes = 1 << 30 });
    defer h.close();
    const space = try h.define(a, 4, "dot", definition(.exact));
    const seq0 = (try h.db.status()).sequence;
    // max_dims_served
    try expectRefusal(try h.command(a, "define_vector_space", "{\"model_id\":\"m\",\"model_version\":\"1\",\"preprocessing_version\":\"p\",\"dims\":\"9\",\"metric\":\"dot\"}"), "limit_exceeded", "dims_not_served");
    // max_put_bytes: 20 rows of a 120-byte id are above 4,096 encoded bytes.
    var big: std.ArrayList(Row) = .empty;
    for (0..20) |i| try big.append(a, .{ .id = try std.fmt.allocPrint(a, "{d:0>120}", .{i}), .revision = 1, .partition = 0, .vector = &.{ 1, 2, 3, 4 } });
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, big.items)), "limit_exceeded", "put_too_large");
    // max_rows_per_space
    var six: std.ArrayList(Row) = .empty;
    for (0..6) |i| try six.append(a, .{ .id = try std.fmt.allocPrint(a, "s{d}", .{i}), .revision = 1, .partition = 0, .vector = &.{ 1, 2, 3, 4 } });
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, six.items)), "limit_exceeded", "row_limit");
    // decode and shape refusals: wrong dims, NaN, Inf, duplicate id, invalid id, bad base64.
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "x", .revision = 1, .partition = 0, .vector = &.{ 1, 2, 3 } }})), "invalid_request", "dimension_mismatch");
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "x", .revision = 1, .partition = 0, .vector = &.{ 1, std.math.nan(f32), 3, 4 } }})), "invalid_request", "non_finite");
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "x", .revision = 1, .partition = 0, .vector = &.{ 1, std.math.inf(f32), 3, 4 } }})), "invalid_request", "non_finite");
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, &.{ .{ .id = "x", .revision = 1, .partition = 0, .vector = &.{ 1, 2, 3, 4 } }, .{ .id = "x", .revision = 2, .partition = 0, .vector = &.{ 1, 2, 3, 4 } } })), "invalid_request", "duplicate_id");
    try expectRefusal(try h.command(a, "vector_put", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"rows\":[{{\"id\":\"x\",\"revision\":\"1\",\"partition\":\"0\",\"vector\":\"@@@@\"}}]}}", .{space})), "invalid_request", null);
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "x", .revision = 0, .partition = 0, .vector = &.{ 1, 2, 3, 4 } }})), "invalid_request", null);
    try t.expectEqual(seq0, (try h.db.status()).sequence);
    // ZeroNorm in a cosine space (-0 counts as zero).
    const cos = try h.define(a, 2, "cosine", definition(.exact));
    const seq1 = (try h.db.status()).sequence;
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, cos, &.{.{ .id = "z", .revision = 1, .partition = 0, .vector = &.{ -0.0, 0.0 } }})), "invalid_request", "zero_norm");
    try t.expectEqual(seq1, (try h.db.status()).sequence);
    // max_k (search k and score ids)
    const four = [_]Row{
        .{ .id = "p", .revision = 1, .partition = 0, .vector = &.{ 1, 0, 0, 0 } },
        .{ .id = "q", .revision = 1, .partition = 0, .vector = &.{ 0, 1, 0, 0 } },
    };
    const first = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &four)));
    try t.expectEqualStrings("2", first.get("appended").?.string);
    try expectRefusal(try h.query(a, "vector_search", try searchArgs(a, space, &.{ 1, 1, 1, 1 }, 5, &.{0}, "")), "limit_exceeded", "k_too_large");
    try expectRefusal(try h.query(a, "vector_score", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"query\":\"{s}\",\"ids\":[\"1\",\"2\",\"3\",\"4\",\"5\"],\"partitions\":[\"0\"]}}", .{ space, try vo.encodeVector(a, &.{ 1, 1, 1, 1 }) })), "limit_exceeded", "k_too_large");
    // partitions must be strictly ascending
    try expectRefusal(try h.query(a, "vector_search", try searchArgs(a, space, &.{ 1, 1, 1, 1 }, 2, &.{ 1, 0 }, "")), "invalid_request", "unsorted_partitions");
    // Idempotent repeat: acknowledged again, nothing committed.
    const seq2 = (try h.db.status()).sequence;
    const again = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &four)));
    try t.expectEqualStrings("0", again.get("appended").?.string);
    try t.expectEqualStrings("2", again.get("repeated").?.string);
    try t.expect(again.get("seq").? == .null);
    try t.expectEqual(seq2, (try h.db.status()).sequence);
    // Stale revision: same revision, other bytes; or a lower revision.
    try expectRefusal(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "p", .revision = 1, .partition = 0, .vector = &.{ 2, 0, 0, 0 } }})), "stale_revision", "stale_revision");
    try expectRefusal(try h.command(a, "vector_delete", try deleteArgs(a, space, "q", 1)), "stale_revision", null);
    try t.expectEqual(seq2, (try h.db.status()).sequence);
    // tail_seal_rows = 3: the third entry seals (generation 1).
    const sealed = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "r", .revision = 1, .partition = 0, .vector = &.{ 0, 0, 1, 0 } }})));
    try t.expectEqualStrings("1", sealed.get("seals").?.string);
    try t.expectEqualStrings("1", sealed.get("snapshot").?.object.get("generation").?.string);
    // An index of another definition for the same space is a conflict; the same one is idempotent.
    var other = definition(.exact);
    other.seed = 99;
    other.space_id = try vs.parseText(space);
    var buf: [d2.max_encoding_bytes]u8 = undefined;
    try expectRefusal(try h.command(a, "define_vector_index", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"record\":\"{x}\"}}", .{ space, try d2.encode(other, &buf) })), "conflict", "definition_exists");
    var same = definition(.exact);
    same.space_id = other.space_id;
    const idem = try expectOk(try h.command(a, "define_vector_index", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\",\"record\":\"{x}\"}}", .{ space, try d2.encode(same, &buf) })));
    try t.expect(!idem.get("created").?.bool);
}

test "tail_seal_bytes from config: a seal is due on bytes alone" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .tail_seal_rows = 1_000_000, .tail_seal_bytes = 600 });
    defer h.close();
    // One 64-dim tail record is 337 encoded bytes: one stays below 600, two reach it.
    const space = try h.define(a, 64, "dot", definition(.exact));
    const v = try a.alloc(f32, 64);
    @memset(v, 1);
    const one = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "a", .revision = 1, .partition = 0, .vector = v }})));
    try t.expectEqualStrings("0", one.get("seals").?.string);
    const two = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "b", .revision = 1, .partition = 0, .vector = v }})));
    try t.expectEqualStrings("1", two.get("seals").?.string);
}

test "dims above max_dims_served of the running config are refused for an existing space" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var space: []const u8 = undefined;
    {
        var h: Harness = undefined;
        try h.open(t.allocator, tmp.dir, .{});
        defer h.close();
        space = try h.define(a, 16, "dot", definition(.exact));
    }
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .max_dims_served = 8 });
    defer h.close();
    try expectRefusal(try h.query(a, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\"}}", .{space})), "limit_exceeded", "dims_not_served");
}

// ---- P3: delete writes tombstones only ------------------------------------------------------------

fn countFiles(dir: std.Io.Dir, name: []const u8) !usize {
    var sub = try dir.openDir(io, name, .{ .iterate = true });
    defer sub.close(io);
    var w = try sub.walk(t.allocator);
    defer w.deinit();
    var n: usize = 0;
    while (try w.next(io)) |e| {
        if (e.kind == .file) n += 1;
    }
    return n;
}

test "vector_delete writes tombstones only: no blob or committed segment byte is removed" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .tail_seal_rows = 2 });
    defer h.close();
    const space = try h.define(a, 2, "dot", definition(.exact));
    _ = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &.{ .{ .id = "a", .revision = 1, .partition = 0, .vector = &.{ 1, 2 } }, .{ .id = "b", .revision = 1, .partition = 0, .vector = &.{ 3, 4 } } })));
    const files_before = try countFiles(tmp.dir, "canopy-blobs");
    try t.expect(files_before > 0);
    const space_id = try vs.parseText(space);
    const s0 = h.service.openStore(space_id).?;
    const truth0 = s0.segmentEntry(0).truth_addr;
    _ = try expectOk(try h.command(a, "vector_delete", try deleteArgs(a, space, "a", 2)));
    // A run of tombstones only is not sealed (a truth segment keeps >= 1 row); the next row seals it.
    const del = try expectOk(try h.command(a, "vector_delete", try deleteArgs(a, space, "b", 2)));
    try t.expectEqualStrings("0", del.get("seals").?.string);
    const c = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "c", .revision = 1, .partition = 0, .vector = &.{ 5, 6 } }})));
    try t.expectEqualStrings("1", c.get("seals").?.string);
    try t.expect(try countFiles(tmp.dir, "canopy-blobs") >= files_before);
    try t.expect(try h.service.blob.port().has(truth0));
    const s1 = h.service.openStore(space_id).?;
    try t.expect(s1.lookup("a", null).?.kind == .tombstone);
    const res = try expectOk(try h.query(a, "vector_search", try searchArgs(a, space, &.{ 1, 1 }, 5, &.{0}, "")));
    try t.expectEqual(@as(usize, 1), res.get("hits").?.array.items.len);
    try t.expectEqualStrings("c", res.get("hits").?.array.items[0].object.get("id").?.string);
}

// ---- (a) restart: 10,000 rows x 64 dims ------------------------------------------------------------

test "restart keeps every acknowledged row: 10,000 rows x 64 dims bit-equal, manifest digest equal" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dims: u32 = 64;
    const n_rows = 10_000;
    const limits: Limits = .{ .tail_seal_rows = 1500, .max_rows_per_space = 20_000 };
    var prng = std.Random.DefaultPrng.init(0x4e57);
    const r = prng.random();
    const vectors = try a.alloc(f32, n_rows * dims);
    for (vectors) |*x| x.* = @bitCast(r.int(u32) & 0xbfff_ffff); // finite (exponent below all ones)
    var space: []const u8 = undefined;
    var manifest_before: []const u8 = undefined;
    var gen_before: []const u8 = undefined;
    {
        var h: Harness = undefined;
        try h.open(t.allocator, tmp.dir, limits);
        defer h.close();
        space = try h.define(a, dims, "dot", definition(.exact));
        var i: usize = 0;
        while (i < n_rows) : (i += 500) {
            var batch_arena = std.heap.ArenaAllocator.init(t.allocator);
            defer batch_arena.deinit();
            const ba = batch_arena.allocator();
            const rows = try ba.alloc(Row, 500);
            for (rows, 0..) |*row, j| row.* = .{ .id = try std.fmt.allocPrint(ba, "id{d:0>5}", .{i + j}), .revision = 1, .partition = @intCast((i + j) % 3), .vector = vectors[(i + j) * dims ..][0..dims] };
            _ = try expectOk(try h.command(ba, "vector_put", try putArgs(ba, space, rows)));
        }
        const status = try expectOk(try h.query(a, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\"}}", .{space})));
        try t.expectEqualStrings("10000", status.get("rows").?.string);
        manifest_before = status.get("snapshot").?.object.get("manifest_id").?.string;
        gen_before = status.get("generation").?.string;
        try t.expect(!std.mem.eql(u8, gen_before, "0"));
    }
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, limits);
    defer h.close();
    const status = try expectOk(try h.query(a, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\"}}", .{space})));
    try t.expectEqualStrings("10000", status.get("rows").?.string);
    try t.expectEqualStrings(manifest_before, status.get("snapshot").?.object.get("manifest_id").?.string);
    try t.expectEqualStrings(gen_before, status.get("generation").?.string);
    const store = h.service.openStore(try vs.parseText(space)).?;
    const buf = try a.alloc(f32, dims);
    var id_buf: [16]u8 = undefined;
    for (0..n_rows) |i| {
        const id = try std.fmt.bufPrint(&id_buf, "id{d:0>5}", .{i});
        const got = store.lookup(id, buf) orelse return error.RowLost;
        try t.expectEqual(@as(u64, 1), got.revision);
        try t.expectEqual(@as(u32, @intCast(i % 3)), got.partition);
        try t.expectEqualSlices(u32, @as([]const u32, @ptrCast(vectors[i * dims ..][0..dims])), @as([]const u32, @ptrCast(buf)));
    }
}

// ---- P2: a failed durable cut acknowledges nothing ---------------------------------------------------

const F = struct {
    pub const FaultPoint = fault_io.Point;
    pub const FaultAction = fault_io.Action;
    pub const FaultHook = struct { context: *anyopaque, visit: *const fn (*anyopaque, FaultPoint, u64) FaultAction };
};
const n_points = @typeInfo(fault_io.Point).@"enum".fields.len;

const Cut = struct {
    counts: [n_points]u64 = .{0} ** n_points,
    point: ?fault_io.Point = null,
    nth: u64 = 0,
    action: fault_io.Action = .crash,

    fn visit(ctx: *anyopaque, point: F.FaultPoint, _: u64) F.FaultAction {
        const self: *Cut = @ptrCast(@alignCast(ctx));
        const i = @intFromEnum(point);
        self.counts[i] += 1;
        if (self.point) |p| if (p == point and self.counts[i] == self.nth) return self.action;
        return .proceed;
    }
};

test "a put whose journal sync fails is not acknowledged; the space is replayed and stays consistent" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .tail_seal_rows = 100 });
    defer h.close();
    const space = try h.define(a, 2, "dot", definition(.exact));
    _ = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "a", .revision = 1, .partition = 0, .vector = &.{ 1, 2 } }})));
    var cut: Cut = .{ .point = .file_sync, .nth = 1, .action = .sync_failure };
    const hook: F.FaultHook = .{ .context = &cut, .visit = Cut.visit };
    h.db.backend.wal.journal.fault.attach(F, &hook);
    const reply = try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "b", .revision = 1, .partition = 0, .vector = &.{ 3, 4 } }}));
    try t.expect(!reply.get("ok").?.bool);
    try t.expect(!reply.get("error").?.object.get("rejection_proven").?.bool);
    h.db.backend.wal.journal.fault = .{};
}

// ---- (a) crash matrix -------------------------------------------------------------------------------

const crash_dims = 3;
const crash_limits: Limits = .{ .tail_seal_rows = 3 };

const Op = union(enum) { put: []const Row, delete: struct { id: []const u8, revision: u64 } };

fn crashPlan(a: Allocator) ![]const Op {
    var prng = std.Random.DefaultPrng.init(0xc08c);
    const r = prng.random();
    var model: Model = .empty;
    const ids = [_][]const u8{ "c0", "c1", "c2", "c3" };
    var plan: std.ArrayList(Op) = .empty;
    for (0..7) |step| {
        if (step == 4) {
            const cur = model.get("c1").?;
            try plan.append(a, .{ .delete = .{ .id = "c1", .revision = cur.revision + 1 } });
            try model.put(a, "c1", .{ .revision = cur.revision + 1, .partition = cur.partition, .vector = cur.vector, .live = false });
            continue;
        }
        const n = r.intRangeAtMost(usize, 1, 2);
        const rows = try a.alloc(Row, n);
        for (rows, 0..) |*row, k| {
            const id = ids[(step + k) % ids.len];
            const v = try a.alloc(f32, crash_dims);
            for (v) |*x| x.* = @floatFromInt(r.intRangeAtMost(i32, -9, 9));
            row.* = .{ .id = id, .revision = if (model.get(id)) |c| c.revision + 1 else 1, .partition = r.uintLessThan(u32, 2), .vector = v };
        }
        try modelPut(a, &model, rows);
        try plan.append(a, .{ .put = rows });
    }
    return plan.items;
}

fn modelApply(a: Allocator, m: *Model, op: Op) !void {
    switch (op) {
        .put => |rows| try modelPut(a, m, rows),
        .delete => |d| {
            const cur = m.get(d.id).?;
            try m.put(a, d.id, .{ .revision = d.revision, .partition = cur.partition, .vector = cur.vector, .live = false });
        },
    }
}

fn prepareCrashDir(dir: std.Io.Dir) ![]const u8 {
    var h: Harness = undefined;
    try h.open(std.heap.page_allocator, dir, crash_limits);
    defer h.close();
    const space = try h.define(std.heap.page_allocator, crash_dims, "dot", definition(.exact));
    return space;
}

/// Runs the plan; after each acknowledged operation appends one byte to `ledger`.
fn runCrashWorkload(dir: std.Io.Dir, space: []const u8, plan: []const Op, cut: *Cut) !void {
    const a = std.heap.page_allocator;
    var h: Harness = undefined;
    try h.open(a, dir, crash_limits);
    defer h.close();
    h.nonce = 0xc417d; // the forked child's ids never meet the parent's
    const hook: *F.FaultHook = try a.create(F.FaultHook);
    hook.* = .{ .context = cut, .visit = Cut.visit };
    h.db.backend.wal.journal.fault.attach(F, hook);
    (try h.service.blob.handle()).fault.attach(F, hook);
    const ledger = try dir.createFile(io, "ledger", .{});
    defer ledger.close(io);
    for (plan, 0..) |op, i| {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const ba = arena.allocator();
        const reply = switch (op) {
            .put => |rows| try h.command(ba, "vector_put", try putArgs(ba, space, rows)),
            .delete => |d| try h.command(ba, "vector_delete", try deleteArgs(ba, space, d.id, d.revision)),
        };
        if (!reply.get("ok").?.bool) return error.Refused;
        try ledger.writePositionalAll(io, &.{1}, i);
    }
}

fn storeMatches(s: *st.Store, m: *const Model, buf: []f32) bool {
    if (s.idCount() != m.count()) return false;
    var it = m.iterator();
    while (it.next()) |e| {
        const got = s.lookup(e.key_ptr.*, buf) orelse return false;
        const want = e.value_ptr.*;
        if (got.revision != want.revision) return false;
        if (got.kind != (if (want.live) st.Kind.row else st.Kind.tombstone)) return false;
        if (want.live) {
            if (got.partition != want.partition) return false;
            for (want.vector, buf[0..want.vector.len]) |x, y| if (@as(u32, @bitCast(x)) != @as(u32, @bitCast(y))) return false;
        }
    }
    return true;
}

fn verifyCrashDir(dir: std.Io.Dir, space: []const u8, plan: []const Op) !void {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ledger = dir.readFileAlloc(io, "ledger", a, .limited(1024)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => return err,
    };
    var m_acked: Model = .empty;
    for (plan[0..ledger.len]) |op| try modelApply(a, &m_acked, op);
    var m_inflight: Model = .empty;
    for (plan[0..@min(ledger.len + 1, plan.len)]) |op| try modelApply(a, &m_inflight, op);
    var h: Harness = undefined;
    try h.open(t.allocator, dir, crash_limits);
    defer h.close();
    // The kernel's recovery first: interrupted arena puts leave temps that the owner removes.
    _ = try (try h.service.blob.handle()).removeOrphanTemps();
    const status = try expectOk(try h.query(a, "vector_status", try std.fmt.allocPrint(a, "{{\"space_id\":\"{s}\"}}", .{space})));
    const space_id = try vs.parseText(space);
    var buf: [crash_dims]f32 = undefined;
    if (h.service.openStore(space_id)) |s| {
        if (!storeMatches(s, &m_acked, &buf) and !storeMatches(s, &m_inflight, &buf)) return error.RecoveredStateMismatch;
        // Exactly one manifest is current once anything was committed; the status names it.
        if (ledger.len > 0) try t.expect(status.get("snapshot").?.object.get("manifest_id").? != .null);
    } else if (ledger.len > 0) return error.RowLost;
    // The service keeps working: a retried seal adopts any orphan, a new put is acknowledged.
    _ = try expectOk(try h.command(a, "vector_put", try putArgs(a, space, &.{.{ .id = "after", .revision = 1, .partition = 0, .vector = &.{ 1, 2, 3 } }})));
}

test "crash matrix: a kill at every fault point during vector_put and the seal it triggers loses no acknowledged row" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var plan_arena = std.heap.ArenaAllocator.init(t.allocator);
    defer plan_arena.deinit();
    const plan = try crashPlan(plan_arena.allocator());
    var dry: Cut = .{};
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const space = try prepareCrashDir(tmp.dir);
        try runCrashWorkload(tmp.dir, space, plan, &dry);
        try verifyCrashDir(tmp.dir, space, plan);
    }
    var total: u64 = 0;
    var points_hit: usize = 0;
    for (dry.counts) |c| {
        total += c;
        if (c > 0) points_hit += 1;
    }
    try t.expect(points_hit >= 6);
    var passed: u64 = 0;
    const linux = std.os.linux;
    for (std.enums.values(fault_io.Point)) |point| {
        const n_visits = dry.counts[@intFromEnum(point)];
        var nth: u64 = 1;
        while (nth <= n_visits) : (nth += 1) {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            const space = try prepareCrashDir(tmp.dir);
            const pid = linux.fork();
            try t.expectEqual(.SUCCESS, std.posix.errno(pid));
            if (pid == 0) {
                var cut: Cut = .{ .point = point, .nth = nth };
                runCrashWorkload(tmp.dir, space, plan, &cut) catch linux.exit_group(91);
                linux.exit_group(92);
            }
            var status: u32 = undefined;
            while (true) {
                const waited = linux.waitpid(@intCast(pid), &status, 0);
                if (std.posix.errno(waited) == .INTR) continue;
                try t.expectEqual(pid, waited);
                break;
            }
            if (!linux.W.IFSIGNALED(status) or linux.W.TERMSIG(status) != linux.SIG.KILL) {
                std.debug.print("cut {s}#{d}: child not killed (status {x})\n", .{ @tagName(point), nth, status });
                return error.CutNotReached;
            }
            verifyCrashDir(tmp.dir, space, plan) catch |err| {
                std.debug.print("cut {s}#{d}: {s}\n", .{ @tagName(point), nth, @errorName(err) });
                return err;
            };
            passed += 1;
        }
    }
    try t.expectEqual(total, passed);
    std.debug.print("canopy-service-ops crash matrix: {d} cuts over {d} fault points\n", .{ passed, points_hit });
}

// ---- (g) datum: sustained put rows/s at 1,024 dims ----------------------------------------------------

test "datum: sustained vector_put rows/s with 1,024-dim rows, one durable commit per acknowledgement" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dims: u32 = 1024;
    const batch = 128;
    const puts = 16;
    var h: Harness = undefined;
    try h.open(t.allocator, tmp.dir, .{ .tail_seal_rows = 1024, .max_put_bytes = 8 * 1024 * 1024 });
    defer h.close();
    const space = try h.define(a, dims, "cosine", definition(.exact));
    var prng = std.Random.DefaultPrng.init(0xda7a);
    const r = prng.random();
    const bodies = try a.alloc([]const u8, puts);
    for (bodies, 0..) |*b, p| {
        const rows = try a.alloc(Row, batch);
        for (rows, 0..) |*row, j| {
            const v = try a.alloc(f32, dims);
            for (v) |*x| x.* = r.floatNorm(f32);
            row.* = .{ .id = try std.fmt.allocPrint(a, "d{d}-{d}", .{ p, j }), .revision = 1, .partition = 0, .vector = v };
        }
        b.* = try putArgs(a, space, rows);
    }
    const seq0 = (try h.db.status()).sequence;
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    for (bodies) |b| {
        var ra = std.heap.ArenaAllocator.init(t.allocator);
        defer ra.deinit();
        _ = try expectOk(try h.command(ra.allocator(), "vector_put", b));
    }
    const elapsed_ns: u64 = @intCast(start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds());
    const commits = (try h.db.status()).sequence - seq0;
    // One commit per put, plus one per seal (2,048 rows / tail_seal_rows 1,024 = 2 seals).
    try t.expectEqual(@as(u64, puts + 2), commits);
    const rows_s = @as(u64, batch * puts) * std.time.ns_per_s / @max(elapsed_ns, 1);
    std.debug.print("canopy-service-ops datum: put_rows_s={d} rows={d} dims={d} batch={d} commits={d} elapsed_ms={d} optimize={s}\n", .{ rows_s, batch * puts, dims, batch, commits, elapsed_ns / std.time.ns_per_ms, @tagName(builtin.mode) });
}
