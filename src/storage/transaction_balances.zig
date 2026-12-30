//! Grant accounting snapshots in the transaction descriptor's allocation tree.
const std = @import("std");
const g = @import("grant_envelope.zig");
const r = @import("transaction_records.zig");
const Tree = @import("transaction_tree.zig").Tree;
const Allocator = std.mem.Allocator;

pub const max_rows = 65_536;

const Collector = struct {
    allocator: Allocator,
    scope: g.Scope,
    rows: std.ArrayList(g.Row) = .empty,

    fn collect(self: *Collector, key: []const u8, value: []const u8) !bool {
        if (self.rows.items.len == max_rows) return error.Corrupt;
        try self.rows.append(self.allocator, try r.parseGrant(self.scope, key, value));
        return true;
    }
};

/// Read and validate a complete canonical snapshot. The caller owns the slice.
pub fn load(a: Allocator, scope: g.Scope, tree: Tree) ![]g.Row {
    var collector: Collector = .{ .allocator = a, .scope = scope };
    defer collector.rows.deinit(a);
    try tree.walk(a, null, &collector, Collector.collect);
    g.validate(a, scope, collector.rows.items) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.Corrupt,
    };
    return collector.rows.toOwnedSlice(a);
}

fn sameIdentity(prior: g.Row, next: g.Row) bool {
    return prior.kind == next.kind and prior.initial == next.initial and
        std.meta.eql(prior.parent_reservation_id, next.parent_reservation_id);
}

/// The caller supplies the rows loaded from this tree under the domain lock.
/// Keep historical rows and their identities, including terminal reservations.
/// Expose the new root only after every changed row has been stored.
pub fn persist(a: Allocator, tree: *Tree, before: []const g.Row, after: []const g.Row) !void {
    if (before.len > max_rows or after.len > max_rows) return error.TooManyRows;
    if (before.len > after.len) return error.InvalidState;
    if (after.len == 0) return;

    const scope = if (before.len == 0) after[0].scope else before[0].scope;
    try g.validate(a, scope, before);
    try g.validate(a, scope, after);

    var changed: std.ArrayList(usize) = .empty;
    defer changed.deinit(a);
    var old_index: usize = 0;
    for (after, 0..) |next, index| {
        if (old_index < before.len) {
            const prior = before[old_index];
            const prior_key = r.grantKey(prior.resource, prior.reservation_id);
            const next_key = r.grantKey(next.resource, next.reservation_id);
            switch (std.mem.order(u8, &prior_key, &next_key)) {
                .lt => return error.InvalidState,
                .gt => {},
                .eq => {
                    old_index += 1;
                    if (std.meta.eql(prior, next)) continue;
                    if (!sameIdentity(prior, next) or next.generation <= prior.generation)
                        return error.InvalidState;
                },
            }
        }
        try changed.append(a, index);
    }
    if (old_index != before.len) return error.InvalidState;

    var staged = tree.*;
    for (changed.items) |index| {
        const row = after[index];
        try staged.put(a, &r.grantKey(row.resource, row.reservation_id), &r.grantBytes(row));
    }
    tree.root = staged.root;
}

/// Count the finish records reserved for the validated snapshot's obligations.
pub fn finishDebt(rows: []const g.Row) !u64 {
    if (rows.len > max_rows) return error.TooManyRows;
    var total: u64 = 0;
    for (rows) |row| {
        total += switch (row.status) {
            .open => if (row.kind == .envelope) @as(u64, 1) else 2,
            .settled => 1,
            .returned, .closed => 0,
        };
    }
    return total;
}

/// An accepted operation can be retired only after all referenced direct
/// reservations and subdivisions have reached terminal states.
pub fn pending(rows: []const g.Row, scope: g.Scope, ops: []const g.Allocation) !bool {
    var live = false;
    for (ops) |op| {
        if (!scope.eql(op.scope)) return error.Corrupt;
        const row = g.find(scope, rows, op.resource, op.reservation_id) orelse return error.Corrupt;
        if (!std.meta.eql(row.parent_reservation_id, op.parent_reservation_id)) return error.Corrupt;
        const outstanding = switch (row.kind) {
            .direct => row.status == .open or row.status == .settled,
            .envelope => row.parent_reservation_id != null and row.status == .open,
        };
        live = live or outstanding;
    }
    return live;
}

const testing = std.testing;
const Arena = @import("arena.zig").Arena;
const test_scope: g.Scope = .{ .store_id = id(1), .tenant_id = id(2), .domain_id = id(3) };
const money: g.ResourceKey = .{ .account_id = id(4), .unit_id = id(5) };
const device: g.ResourceKey = .{ .account_id = id(4), .unit_id = id(6), .location = .{ .device = id(7) } };

fn id(value: u8) g.Id {
    return @splat(value);
}

fn allocation(resource: g.ResourceKey, reservation: u8, parent: u8, generation: u64, op: g.Operation, quantity: u64) g.Allocation {
    return .{
        .scope = test_scope,
        .resource = resource,
        .reservation_id = id(reservation),
        .parent_reservation_id = id(parent),
        .previous_generation = generation,
        .operation = op,
        .quantity = quantity,
    };
}

test "transaction balances round trip two resources and retain the prior immutable cuts" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    const empty = try load(a, test_scope, tree);
    defer a.free(empty);
    try testing.expectEqual(0, empty.len);

    const first = try g.issueRoot(a, test_scope, empty, device, id(10), 30);
    defer a.free(first);
    const roots = try g.issueRoot(a, test_scope, first, money, id(10), 100);
    defer a.free(roots);
    try persist(a, &tree, empty, roots);
    const prior = tree;
    try persist(a, &tree, roots, roots);
    try testing.expectEqual(prior.root, tree.root);

    const ops = [_]g.Allocation{
        allocation(money, 9, 10, 1, .reserve, 60),
        allocation(device, 11, 10, 1, .subdivide, 20),
    };
    const reserved = try g.reduce(a, test_scope, roots, &ops);
    defer a.free(reserved);
    try persist(a, &tree, roots, reserved);
    try testing.expect(try pending(reserved, test_scope, &ops));
    try testing.expectEqual(5, try finishDebt(reserved));

    const settled = try g.reduce(a, test_scope, reserved, &.{allocation(money, 9, 10, 1, .spend, 23)});
    defer a.free(settled);
    try persist(a, &tree, reserved, settled);
    try testing.expect(try pending(settled, test_scope, ops[0..1]));
    try testing.expect(try pending(settled, test_scope, ops[1..]));
    try testing.expectEqual(4, try finishDebt(settled));

    const finished = try g.reduce(a, test_scope, settled, &.{
        allocation(money, 9, 10, 2, .return_unused, 37),
        allocation(device, 11, 10, 1, .close, 0),
    });
    defer a.free(finished);
    try persist(a, &tree, settled, finished);
    try testing.expect(!try pending(finished, test_scope, &ops));
    try testing.expectEqual(2, try finishDebt(finished));

    const loaded = try load(a, test_scope, tree);
    defer a.free(loaded);
    try testing.expectEqualDeep(finished, loaded);
    try testing.expectEqual(77, g.find(test_scope, loaded, money, id(10)).?.free);
    try testing.expectEqual(30, g.find(test_scope, loaded, device, id(10)).?.free);
    const old = try load(a, test_scope, prior);
    defer a.free(old);
    try testing.expectEqualDeep(roots, old);
    try testing.expectError(error.Corrupt, pending(reserved, test_scope, &.{
        ops[0],
        allocation(device, 12, 10, 1, .reserve, 1),
    }));
}

test "transaction balances reject malformed records, deletions and identity swaps" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };

    const rows = try g.issueRoot(a, test_scope, &.{}, money, id(10), 100);
    defer a.free(rows);
    try persist(a, &tree, &.{}, rows);
    const original = tree;
    try testing.expectError(error.InvalidState, persist(a, &tree, rows, &.{}));

    var altered = rows[0];
    altered.reservation_id = id(11);
    try testing.expectError(error.InvalidState, persist(a, &tree, rows, &.{altered}));
    altered = rows[0];
    altered.initial += 1;
    altered.free += 1;
    altered.generation += 1;
    try testing.expectError(error.InvalidState, persist(a, &tree, rows, &.{altered}));
    try testing.expectEqual(original.root, tree.root);

    const key = r.grantKey(money, id(10));
    try tree.put(a, &key, "short");
    try testing.expectError(error.Corrupt, load(a, test_scope, tree));
    altered = rows[0];
    altered.free += 1;
    try tree.put(a, &key, &r.grantBytes(altered));
    try testing.expectError(error.Corrupt, load(a, test_scope, tree));
}

fn checkAllocationFailure(a: Allocator, tree: Tree, before: []const g.Row, after: []const g.Row) !void {
    const loaded = try load(a, test_scope, tree);
    defer a.free(loaded);
    try testing.expectEqualDeep(before, loaded);

    var staged = tree;
    persist(a, &staged, loaded, after) catch |err| {
        try testing.expectEqual(tree.root, staged.root);
        return err;
    };

    const result = try load(a, test_scope, staged);
    defer a.free(result);
    try testing.expectEqualDeep(after, result);
}

test "transaction balances allocator failures leave the original root and rows intact" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };

    const before = try g.issueRoot(a, test_scope, &.{}, money, id(10), 100);
    defer a.free(before);
    try persist(a, &tree, &.{}, before);
    const after = try g.reduce(a, test_scope, before, &.{
        allocation(money, 9, 10, 1, .reserve, 60),
        allocation(money, 11, 10, 2, .subdivide, 20),
    });
    defer a.free(after);
    try testing.checkAllAllocationFailures(a, checkAllocationFailure, .{ tree, before, after });
    const still_before = try load(a, test_scope, tree);
    defer a.free(still_before);
    try testing.expectEqualDeep(before, still_before);
}
