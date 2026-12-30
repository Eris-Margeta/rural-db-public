//! Deterministic scoped resource accounting. The caller authorizes the plan
//! and publishes its successor rows with the evidence and durable outcome in
//! one commit. A reducer refusal leaves the input rows untouched.
const std = @import("std");

pub const max_allocations = 256;
pub const Id = [16]u8;

pub const Scope = struct {
    store_id: Id,
    tenant_id: Id,
    domain_id: Id,

    pub fn eql(self: Scope, other: Scope) bool {
        return std.meta.eql(self, other);
    }
};

pub const Location = union(enum) {
    device: Id,
    provider: Id,
};

pub const ResourceKey = struct {
    account_id: Id,
    unit_id: Id,
    location: ?Location = null,

    pub fn eql(self: ResourceKey, other: ResourceKey) bool {
        return orderResource(self, other) == .eq;
    }
};

pub const Kind = enum { envelope, direct };
pub const Status = enum { open, settled, returned, closed };
pub const Operation = enum { reserve, subdivide, spend, return_unused, close };

pub const Allocation = struct {
    scope: Scope,
    resource: ResourceKey,
    reservation_id: Id,
    parent_reservation_id: ?Id,
    /// Creation checks the parent. Every other operation checks the target.
    previous_generation: u64,
    operation: Operation,
    quantity: u64,
};

pub const Row = struct {
    scope: Scope,
    resource: ResourceKey,
    reservation_id: Id,
    parent_reservation_id: ?Id,
    kind: Kind,
    status: Status = .open,
    generation: u64 = 1,
    initial: u64,
    /// Terminal rows retain the historical free amount for reconciliation.
    /// Only an open envelope can apply this amount to new commitments.
    free: u64,
    direct: u64 = 0,
    delegated: u64 = 0,
    spent: u64 = 0,
};

pub const Error = std.mem.Allocator.Error || error{
    WrongScope,
    InvalidState,
    TooManyAllocations,
    DuplicateReservation,
    ReservationNotFound,
    ParentMismatch,
    StaleGeneration,
    InvalidOperation,
    InvalidQuantity,
    InsufficientBalance,
    SettlementExceedsMaximum,
    OutstandingObligations,
    AlreadySettled,
    Closed,
    Overflow,
};

fn orderId(left: Id, right: Id) std.math.Order {
    return std.mem.order(u8, &left, &right);
}

fn orderResource(left: ResourceKey, right: ResourceKey) std.math.Order {
    const accounts = orderId(left.account_id, right.account_id);
    if (accounts != .eq) return accounts;
    const units = orderId(left.unit_id, right.unit_id);
    if (units != .eq) return units;
    const left_location = left.location orelse return if (right.location == null) .eq else .lt;
    const right_location = right.location orelse return .gt;
    const tags = std.math.order(@intFromEnum(std.meta.activeTag(left_location)), @intFromEnum(std.meta.activeTag(right_location)));
    if (tags != .eq) return tags;
    return switch (left_location) {
        .device => |id| orderId(id, right_location.device),
        .provider => |id| orderId(id, right_location.provider),
    };
}

const Key = struct {
    resource: ResourceKey,
    id: Id,

    fn order(self: Key, other: Row) std.math.Order {
        const resources = orderResource(self.resource, other.resource);
        if (resources != .eq) return resources;
        return orderId(self.id, other.reservation_id);
    }
};

fn rowKey(row: Row) Key {
    return .{ .resource = row.resource, .id = row.reservation_id };
}

fn lowerBound(rows: []const Row, key: Key) usize {
    return std.sort.lowerBound(Row, rows, key, Key.order);
}

fn findIndex(rows: []const Row, key: Key) ?usize {
    const index = lowerBound(rows, key);
    if (index == rows.len or key.order(rows[index]) != .eq) return null;
    return index;
}

/// Look up an exact resource row in a canonical snapshot.
pub fn find(scope: Scope, rows: []const Row, resource: ResourceKey, id: Id) ?Row {
    const index = findIndex(rows, .{ .resource = resource, .id = id }) orelse return null;
    return if (scope.eql(rows[index].scope)) rows[index] else null;
}

fn sum(left: u64, right: u64) Error!u64 {
    return std.math.add(u64, left, right) catch error.Overflow;
}

fn subtract(left: u64, right: u64) Error!u64 {
    return std.math.sub(u64, left, right) catch error.InvalidState;
}

fn terminal(status: Status) bool {
    return status == .returned or status == .closed;
}

const Scratch = struct {
    parent: ?usize = null,
    visit: enum { unseen, active, done } = .unseen,
    direct: u64 = 0,
    delegated: u64 = 0,
    spent: u64 = 0,
};

/// Verify that a snapshot is canonical, that every parent is in the same scope
/// and resource, and that balances equal the obligations represented by rows.
/// Traversal is iterative so stored hierarchy depth does not consume stack.
pub fn validate(allocator: std.mem.Allocator, scope: Scope, rows: []const Row) Error!void {
    for (rows, 0..) |row, i| {
        if (!scope.eql(row.scope)) return error.WrongScope;
        if (i > 0 and rowKey(rows[i - 1]).order(row) != .lt) return error.InvalidState;
        if (row.generation == 0 or row.initial == 0) return error.InvalidState;

        const outstanding = try sum(row.direct, row.delegated);
        const local = try sum(row.free, row.spent);
        if (try sum(local, outstanding) != row.initial) return error.InvalidState;
        if (terminal(row.status) and outstanding != 0) return error.InvalidState;
        if (row.status == .returned and row.free == 0) return error.InvalidState;

        switch (row.kind) {
            .envelope => {
                if (row.status == .settled) return error.InvalidState;
                if (row.parent_reservation_id == null and row.status == .returned) return error.InvalidState;
            },
            .direct => {
                if (row.parent_reservation_id == null or outstanding != 0) return error.InvalidState;
                if (row.status == .open and row.spent != 0) return error.InvalidState;
                if (!terminal(row.status) and row.free == 0) return error.InvalidState;
            },
        }
    }

    const scratch = try allocator.alloc(Scratch, rows.len);
    defer allocator.free(scratch);
    @memset(scratch, .{});

    for (rows, 0..) |row, i| {
        const parent_id = row.parent_reservation_id orelse continue;
        const parent_index = findIndex(rows, .{ .resource = row.resource, .id = parent_id }) orelse return error.InvalidState;
        const parent = rows[parent_index];
        if (parent.kind != .envelope) return error.InvalidState;
        if (terminal(parent.status) and !terminal(row.status)) return error.InvalidState;
        scratch[i].parent = parent_index;

        const totals = &scratch[parent_index];
        switch (row.kind) {
            .direct => {
                if (!terminal(row.status)) totals.direct = try sum(totals.direct, row.free);
                totals.spent = try sum(totals.spent, row.spent);
            },
            .envelope => {
                if (terminal(row.status)) {
                    totals.spent = try sum(totals.spent, row.spent);
                } else {
                    totals.delegated = try sum(totals.delegated, row.initial);
                }
            },
        }
    }

    for (rows, scratch, 0..) |row, totals, i| {
        if (row.kind == .envelope and
            (row.direct != totals.direct or row.delegated != totals.delegated or row.spent != totals.spent))
            return error.InvalidState;

        var cursor: ?usize = i;
        while (cursor) |index| : (cursor = scratch[index].parent) {
            switch (scratch[index].visit) {
                .unseen => scratch[index].visit = .active,
                .active => return error.InvalidState,
                .done => break,
            }
        }

        cursor = i;
        while (cursor) |index| : (cursor = scratch[index].parent) {
            if (scratch[index].visit != .active) break;
            scratch[index].visit = .done;
        }
    }
}

const Rows = std.ArrayList(Row);

fn insertNew(allocator: std.mem.Allocator, rows: *Rows, row: Row) Error!void {
    const key = rowKey(row);
    const index = lowerBound(rows.items, key);
    if (index < rows.items.len and key.order(rows.items[index]) == .eq) return error.DuplicateReservation;
    try rows.insert(allocator, index, row);
}

/// Stage an authority-approved root with a positive maximum. Each call issues
/// one resource row. The caller owns the slice and decides when to publish it.
pub fn issueRoot(
    allocator: std.mem.Allocator,
    scope: Scope,
    current: []const Row,
    resource: ResourceKey,
    reservation_id: Id,
    maximum: u64,
) Error![]Row {
    if (maximum == 0) return error.InvalidQuantity;
    try validate(allocator, scope, current);
    var staged: Rows = .empty;
    defer staged.deinit(allocator);
    try staged.appendSlice(allocator, current);
    try insertNew(allocator, &staged, .{
        .scope = scope,
        .resource = resource,
        .reservation_id = reservation_id,
        .parent_reservation_id = null,
        .kind = .envelope,
        .initial = maximum,
        .free = maximum,
    });
    return staged.toOwnedSlice(allocator);
}

fn create(allocator: std.mem.Allocator, rows: *Rows, allocation: Allocation) Error!void {
    const parent_id = allocation.parent_reservation_id orelse return error.ParentMismatch;
    const parent_index = findIndex(rows.items, .{ .resource = allocation.resource, .id = parent_id }) orelse
        return error.ReservationNotFound;
    const kind: Kind = if (allocation.operation == .reserve) .direct else .envelope;
    var parent = rows.items[parent_index];
    if (parent.kind != .envelope) return error.ParentMismatch;
    if (allocation.previous_generation != parent.generation) return error.StaleGeneration;
    if (parent.status != .open) return error.Closed;
    if (allocation.quantity == 0) return error.InvalidQuantity;
    if (allocation.quantity > parent.free) return error.InsufficientBalance;
    parent.generation = try sum(parent.generation, 1);
    parent.free = try subtract(parent.free, allocation.quantity);
    switch (kind) {
        .direct => parent.direct = try sum(parent.direct, allocation.quantity),
        .envelope => parent.delegated = try sum(parent.delegated, allocation.quantity),
    }

    const child: Row = .{
        .scope = allocation.scope,
        .resource = allocation.resource,
        .reservation_id = allocation.reservation_id,
        .parent_reservation_id = parent_id,
        .kind = kind,
        .initial = allocation.quantity,
        .free = allocation.quantity,
    };
    try insertNew(allocator, rows, child);
    // Inserting a child can shift the parent in the canonical ordering.
    const shifted_index = findIndex(rows.items, rowKey(parent)).?;
    rows.items[shifted_index] = parent;
}

fn updateParent(rows: []Row, row: Row, operation: Operation, quantity: u64) Error!void {
    const parent_id = row.parent_reservation_id orelse return;
    const index = findIndex(rows, .{ .resource = row.resource, .id = parent_id }) orelse return error.InvalidState;
    var parent = rows[index];
    if (parent.status != .open) return error.InvalidState;

    if (operation == .spend) {
        // A zero settlement changes only the reservation's generation.
        if (quantity == 0) return;
        parent.direct = try subtract(parent.direct, quantity);
        parent.spent = try sum(parent.spent, quantity);
    } else {
        switch (row.kind) {
            .direct => parent.direct = try subtract(parent.direct, row.free),
            .envelope => {
                parent.delegated = try subtract(parent.delegated, row.initial);
                parent.spent = try sum(parent.spent, row.spent);
            },
        }
        parent.free = try sum(parent.free, row.free);
    }
    parent.generation = try sum(parent.generation, 1);
    rows[index] = parent;
}

fn update(rows: []Row, allocation: Allocation) Error!void {
    const index = findIndex(rows, .{ .resource = allocation.resource, .id = allocation.reservation_id }) orelse
        return error.ReservationNotFound;
    var row = rows[index];
    if (!std.meta.eql(row.parent_reservation_id, allocation.parent_reservation_id)) return error.ParentMismatch;
    if (allocation.previous_generation != row.generation) return error.StaleGeneration;

    if (row.status == .returned and allocation.operation == .close) {
        if (allocation.quantity != 0) return error.InvalidQuantity;
        row.generation = try sum(row.generation, 1);
        row.status = .closed;
        rows[index] = row;
        return;
    }
    if (terminal(row.status)) return error.Closed;
    row.generation = try sum(row.generation, 1);

    switch (allocation.operation) {
        .spend => {
            if (row.kind != .direct) return error.InvalidOperation;
            if (row.status == .settled) return error.AlreadySettled;
            if (allocation.quantity > row.free) return error.SettlementExceedsMaximum;
            row.free = try subtract(row.free, allocation.quantity);
            row.spent = try sum(row.spent, allocation.quantity);
            row.status = if (row.free == 0) .closed else .settled;
        },
        .return_unused => {
            if (row.parent_reservation_id == null) return error.ParentMismatch;
            if (allocation.quantity == 0 or allocation.quantity != row.free) return error.InvalidQuantity;
            if (row.direct != 0 or row.delegated != 0) return error.OutstandingObligations;
            row.status = .returned;
        },
        .close => {
            if (allocation.quantity != 0) return error.InvalidQuantity;
            if (row.direct != 0 or row.delegated != 0) return error.OutstandingObligations;
            row.status = .closed;
        },
        .reserve, .subdivide => unreachable,
    }

    try updateParent(rows, row, allocation.operation, allocation.quantity);
    rows[index] = row;
}

/// Apply a bounded vector in order to a private successor. The caller owns the
/// returned slice and must publish it in the same commit as related records.
/// Use return_unused for a full return to the immediate parent, or close to
/// retire and return the entire unused balance together. For external effects,
/// arrange a confirmed settlement or authority to release before calling.
pub fn reduce(
    allocator: std.mem.Allocator,
    scope: Scope,
    current: []const Row,
    allocations: []const Allocation,
) Error![]Row {
    if (allocations.len > max_allocations) return error.TooManyAllocations;
    for (allocations) |allocation| {
        if (!scope.eql(allocation.scope)) return error.WrongScope;
    }
    try validate(allocator, scope, current);
    var staged: Rows = .empty;
    defer staged.deinit(allocator);
    try staged.appendSlice(allocator, current);
    for (allocations) |allocation| {
        switch (allocation.operation) {
            .reserve, .subdivide => try create(allocator, &staged, allocation),
            .spend, .return_unused, .close => try update(staged.items, allocation),
        }
    }
    return staged.toOwnedSlice(allocator);
}

const testing = std.testing;
const test_scope: Scope = .{ .store_id = testId(1), .tenant_id = testId(2), .domain_id = testId(3) };
const test_resource: ResourceKey = .{
    .account_id = testId(1),
    .unit_id = testId(2),
    .location = .{ .provider = testId(3) },
};

fn testId(value: u8) Id {
    return .{value} ** 16;
}

fn testAllocation(id: u8, parent: ?u8, generation: u64, operation: Operation, quantity: u64) Allocation {
    return .{
        .scope = test_scope,
        .resource = test_resource,
        .reservation_id = testId(id),
        .parent_reservation_id = if (parent) |value| testId(value) else null,
        .previous_generation = generation,
        .operation = operation,
        .quantity = quantity,
    };
}

fn testRow(rows: []const Row, id: u8) Row {
    return find(test_scope, rows, test_resource, testId(id)).?;
}

test "grant envelope nested delegation conserves each level and returns only to the immediate parent" {
    const allocator = testing.allocator;
    const root = try issueRoot(allocator, test_scope, &.{}, test_resource, testId(6), 100);
    defer allocator.free(root);
    const admitted = try reduce(allocator, test_scope, root, &.{
        testAllocation(8, 6, 1, .reserve, 5),
        testAllocation(4, 6, 2, .subdivide, 70),
        testAllocation(5, 4, 1, .reserve, 20),
        testAllocation(2, 4, 2, .subdivide, 35),
        testAllocation(1, 2, 1, .reserve, 11),
        testAllocation(1, 2, 1, .spend, 7),
    });
    defer allocator.free(admitted);
    try validate(allocator, test_scope, admitted);
    try testing.expectEqual(100, testRow(root, 6).free);
    try testing.expectEqual(25, testRow(admitted, 6).free);
    try testing.expectEqual(5, testRow(admitted, 6).direct);
    try testing.expectEqual(70, testRow(admitted, 6).delegated);
    try testing.expectEqual(0, testRow(admitted, 6).spent);
    try testing.expectEqual(15, testRow(admitted, 4).free);
    try testing.expectEqual(35, testRow(admitted, 4).delegated);
    try testing.expectEqual(24, testRow(admitted, 2).free);
    try testing.expectEqual(4, testRow(admitted, 2).direct);
    try testing.expectEqual(7, testRow(admitted, 2).spent);
    try testing.expectError(error.OutstandingObligations, reduce(allocator, test_scope, admitted, &.{
        testAllocation(2, 4, 3, .close, 0),
    }));

    const nearer = try reduce(allocator, test_scope, admitted, &.{
        testAllocation(1, 2, 2, .return_unused, 4),
        testAllocation(2, 4, 4, .close, 0),
    });
    defer allocator.free(nearer);
    try validate(allocator, test_scope, nearer);
    try testing.expectEqual(25, testRow(nearer, 6).free);
    try testing.expectEqual(43, testRow(nearer, 4).free);
    try testing.expectEqual(7, testRow(nearer, 4).spent);

    const finished = try reduce(allocator, test_scope, nearer, &.{
        testAllocation(5, 4, 1, .spend, 20),
        testAllocation(4, 6, 5, .return_unused, 43),
        testAllocation(4, 6, 6, .close, 0),
        testAllocation(8, 6, 1, .close, 0),
        testAllocation(6, null, 5, .close, 0),
    });
    defer allocator.free(finished);
    try validate(allocator, test_scope, finished);
    const final_root = testRow(finished, 6);
    try testing.expectEqual(Status.closed, final_root.status);
    try testing.expectEqual(73, final_root.free);
    try testing.expectEqual(27, final_root.spent);
    try testing.expectEqual(0, final_root.direct);
    try testing.expectEqual(0, final_root.delegated);
}

test "grant envelope wrong scopes, units, accounts and location types do not match durable rows" {
    const allocator = testing.allocator;
    const root = try issueRoot(allocator, test_scope, &.{}, test_resource, testId(6), 10);
    defer allocator.free(root);
    var allocation = testAllocation(1, 6, 1, .reserve, 2);
    const other_scopes = [_]Scope{
        .{ .store_id = testId(8), .tenant_id = test_scope.tenant_id, .domain_id = test_scope.domain_id },
        .{ .store_id = test_scope.store_id, .tenant_id = testId(8), .domain_id = test_scope.domain_id },
        .{ .store_id = test_scope.store_id, .tenant_id = test_scope.tenant_id, .domain_id = testId(8) },
    };
    for (other_scopes) |scope| {
        allocation.scope = scope;
        try testing.expectError(error.WrongScope, reduce(allocator, test_scope, root, &.{allocation}));
        try testing.expectError(error.WrongScope, validate(allocator, scope, root));
        try testing.expectEqual(null, find(scope, root, test_resource, testId(6)));
    }

    const other_resources = [_]ResourceKey{
        .{ .account_id = testId(8), .unit_id = test_resource.unit_id, .location = test_resource.location },
        .{ .account_id = test_resource.account_id, .unit_id = testId(8), .location = test_resource.location },
        .{ .account_id = test_resource.account_id, .unit_id = test_resource.unit_id, .location = .{ .device = testId(3) } },
        .{ .account_id = test_resource.account_id, .unit_id = test_resource.unit_id, .location = .{ .provider = testId(8) } },
        .{ .account_id = test_resource.account_id, .unit_id = test_resource.unit_id },
    };
    allocation.scope = test_scope;
    for (other_resources) |resource| {
        allocation.resource = resource;
        try testing.expectError(error.ReservationNotFound, reduce(allocator, test_scope, root, &.{allocation}));
    }

    const device = other_resources[2];
    const two_resources = try issueRoot(allocator, test_scope, root, device, testId(6), 1);
    defer allocator.free(two_resources);
    allocation.resource = device;
    allocation.quantity = 1;
    const successor = try reduce(allocator, test_scope, two_resources, &.{allocation});
    defer allocator.free(successor);
    try validate(allocator, test_scope, successor);
    try testing.expectEqual(0, find(test_scope, successor, device, testId(6)).?.free);
    try testing.expectEqual(10, testRow(successor, 6).free);
}

test "grant envelope batch refusal leaves earlier allocations unpublished and rejects duplicated settlement or return" {
    const allocator = testing.allocator;
    const root = try issueRoot(allocator, test_scope, &.{}, test_resource, testId(6), 10);
    defer allocator.free(root);
    try testing.expectError(error.InsufficientBalance, reduce(allocator, test_scope, root, &.{
        testAllocation(1, 6, 1, .reserve, 6),
        testAllocation(2, 6, 2, .subdivide, 5),
    }));
    try testing.expectEqual(1, root.len);
    try testing.expectEqual(10, testRow(root, 6).free);
    try testing.expectEqual(1, testRow(root, 6).generation);

    const reserved = try reduce(allocator, test_scope, root, &.{testAllocation(1, 6, 1, .reserve, 6)});
    defer allocator.free(reserved);
    try testing.expectError(error.StaleGeneration, reduce(allocator, test_scope, reserved, &.{testAllocation(2, 6, 1, .reserve, 1)}));
    try testing.expectError(error.DuplicateReservation, reduce(allocator, test_scope, reserved, &.{testAllocation(1, 6, 2, .reserve, 1)}));
    try testing.expectError(error.ParentMismatch, reduce(allocator, test_scope, reserved, &.{testAllocation(1, 4, 1, .spend, 6)}));
    try testing.expectError(error.ParentMismatch, reduce(allocator, test_scope, reserved, &.{testAllocation(2, 1, 1, .subdivide, 1)}));
    try testing.expectError(error.SettlementExceedsMaximum, reduce(allocator, test_scope, reserved, &.{testAllocation(1, 6, 1, .spend, 7)}));
    try testing.expectEqual(6, testRow(reserved, 6).direct);

    const partially_spent = try reduce(allocator, test_scope, reserved, &.{testAllocation(1, 6, 1, .spend, 2)});
    defer allocator.free(partially_spent);
    try testing.expectError(error.StaleGeneration, reduce(allocator, test_scope, partially_spent, &.{testAllocation(1, 6, 1, .spend, 2)}));
    try testing.expectError(error.AlreadySettled, reduce(allocator, test_scope, partially_spent, &.{testAllocation(1, 6, 2, .spend, 2)}));
    try testing.expectError(error.InvalidQuantity, reduce(allocator, test_scope, partially_spent, &.{testAllocation(1, 6, 2, .return_unused, 6)}));
    const returned = try reduce(allocator, test_scope, partially_spent, &.{testAllocation(1, 6, 2, .return_unused, 4)});
    defer allocator.free(returned);
    try validate(allocator, test_scope, returned);
    try testing.expectError(error.Closed, reduce(allocator, test_scope, returned, &.{testAllocation(1, 6, 3, .return_unused, 4)}));
    try testing.expectError(error.DuplicateReservation, reduce(allocator, test_scope, returned, &.{testAllocation(1, 6, 4, .reserve, 1)}));
    try testing.expectEqual(8, testRow(returned, 6).free);
    try testing.expectEqual(2, testRow(returned, 6).spent);
}

test "grant envelope zero settlement records a terminal outcome and unsigned limits never wrap" {
    const allocator = testing.allocator;
    const maximum = std.math.maxInt(u64);
    const root = try issueRoot(allocator, test_scope, &.{}, test_resource, testId(6), maximum);
    defer allocator.free(root);
    var exhausted_generation = [_]Row{root[0]};
    exhausted_generation[0].generation = maximum;
    try testing.expectError(error.Overflow, reduce(allocator, test_scope, &exhausted_generation, &.{
        testAllocation(1, 6, maximum, .reserve, 1),
    }));
    try testing.expectEqual(maximum, exhausted_generation[0].free);
    const reserved = try reduce(allocator, test_scope, root, &.{testAllocation(1, 6, 1, .reserve, maximum)});
    defer allocator.free(reserved);
    var parent_overflow = [_]Row{ reserved[0], exhausted_generation[0] };
    parent_overflow[1].free = 0;
    parent_overflow[1].direct = maximum;
    try testing.expectError(error.Overflow, reduce(allocator, test_scope, &parent_overflow, &.{
        testAllocation(1, 6, 1, .spend, 1),
    }));
    try testing.expectEqual(maximum, parent_overflow[0].free);
    try testing.expectEqual(0, parent_overflow[1].spent);

    const zero = try reduce(allocator, test_scope, reserved, &.{testAllocation(1, 6, 1, .spend, 0)});
    defer allocator.free(zero);
    try testing.expectEqual(Status.settled, testRow(zero, 1).status);
    try testing.expectEqual(2, testRow(zero, 6).generation);
    try testing.expectError(error.AlreadySettled, reduce(allocator, test_scope, zero, &.{testAllocation(1, 6, 2, .spend, 1)}));

    const closed = try reduce(allocator, test_scope, zero, &.{testAllocation(1, 6, 2, .close, 0)});
    defer allocator.free(closed);
    try validate(allocator, test_scope, closed);
    try testing.expectEqual(maximum, testRow(closed, 6).free);
    const oversized = [_]Allocation{testAllocation(1, 6, 2, .close, 0)} ** (max_allocations + 1);
    try testing.expectError(error.TooManyAllocations, reduce(allocator, test_scope, closed, &oversized));
}

test "grant envelope snapshot verification rejects inconsistent aggregates, parent cycles and scope crossing" {
    const allocator = testing.allocator;
    const root = try issueRoot(allocator, test_scope, &.{}, test_resource, testId(6), 10);
    defer allocator.free(root);
    var false_total = [_]Row{root[0]};
    false_total[0].free = 9;
    false_total[0].direct = 1;
    try testing.expectError(error.InvalidState, validate(allocator, test_scope, &false_total));

    var first = root[0];
    first.reservation_id = testId(1);
    first.parent_reservation_id = testId(6);
    first.status = .closed;
    var second = root[0];
    second.parent_reservation_id = first.reservation_id;
    second.status = .closed;
    try testing.expectError(error.InvalidState, validate(allocator, test_scope, &.{ first, second }));
    try testing.expectError(error.InvalidState, validate(allocator, test_scope, &.{ second, first }));
    try testing.expectError(error.InvalidState, validate(allocator, test_scope, &.{ first, first }));
    try testing.expectError(error.InvalidState, validate(allocator, test_scope, &.{first}));

    second.parent_reservation_id = null;
    second.scope.tenant_id = testId(9);
    try testing.expectError(error.WrongScope, validate(allocator, test_scope, &.{ first, second }));
    second.scope = test_scope;
    second.resource.location = .{ .provider = testId(8) };
    try testing.expectError(error.InvalidState, validate(allocator, test_scope, &.{ first, second }));
}

fn testAllocationFailures(allocator: std.mem.Allocator) !void {
    const root = try issueRoot(allocator, test_scope, &.{}, test_resource, testId(6), 10);
    defer allocator.free(root);
    const successor = try reduce(allocator, test_scope, root, &.{
        testAllocation(1, 6, 1, .subdivide, 8),
        testAllocation(2, 1, 1, .reserve, 8),
        testAllocation(2, 1, 1, .spend, 7),
        testAllocation(2, 1, 2, .close, 0),
        testAllocation(1, 6, 4, .close, 0),
    });
    defer allocator.free(successor);
    try validate(allocator, test_scope, successor);
    try testing.expectEqual(10, testRow(root, 6).free);
    try testing.expectEqual(3, testRow(successor, 6).free);
}

test "grant envelope allocation failures release staged rows without modifying the source snapshot" {
    try testing.checkAllAllocationFailures(testing.allocator, testAllocationFailures, .{});
}
