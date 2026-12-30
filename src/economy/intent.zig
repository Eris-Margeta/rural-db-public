//! Durable-shaped in-memory model for control-branch external intentions.

const std = @import("std");
const ledger = @import("ledger.zig");

pub const max_intents = 32;
pub const Status = enum { pending, confirmed, rejected, unknown, cancelled };

pub const Intent = struct {
    id: []const u8,
    payer_id: []const u8,
    issuer_id: []const u8,
    reserved: i64,
    captured: i64 = 0,
    released: i64 = 0,
    status: Status = .pending,
};

pub const Operation = enum { capture, release, reject };

pub const Receipt = struct {
    operation: Operation,
    operation_id: []const u8,
    intent_id: []const u8,
    amount: i64,
    status: Status,
};

pub const Store = struct {
    intents: [max_intents]Intent = undefined,
    intent_count: usize = 0,
    receipts: [max_intents * 3]Receipt = undefined,
    receipt_count: usize = 0,

    /// Reservation and intention creation share this one control-plane operation.
    pub fn reserve(self: *Store, book: *ledger.Ledger, branch_id: u64, intent_id: []const u8, payer_id: []const u8, issuer_id: []const u8, amount: i64) !*Intent {
        if (branch_id != ledger.control_branch_id) return error.ControlBranchRequired;
        if (intent_id.len == 0 or amount <= 0) return error.InvalidIntent;
        if (self.find(intent_id)) |existing| {
            if (std.mem.eql(u8, existing.payer_id, payer_id) and std.mem.eql(u8, existing.issuer_id, issuer_id) and existing.reserved == amount) return existing;
            return error.IdempotencyConflict;
        }
        if (self.intent_count == max_intents) return error.IntentLimit;
        if (book.find(issuer_id) == null) return error.UnknownAccount;
        try book.reserve(branch_id, payer_id, amount);
        self.intents[self.intent_count] = .{ .id = intent_id, .payer_id = payer_id, .issuer_id = issuer_id, .reserved = amount };
        self.intent_count += 1;
        return &self.intents[self.intent_count - 1];
    }

    pub fn capture(self: *Store, book: *ledger.Ledger, branch_id: u64, operation_id: []const u8, intent_id: []const u8, amount: i64) !Receipt {
        if (branch_id != ledger.control_branch_id) return error.ControlBranchRequired;
        if (try self.lookupOperation(operation_id, intent_id, .capture)) |receipt| {
            if (receipt.amount != amount) return error.IdempotencyConflict;
            return receipt;
        }
        if (book.lookupPosting(operation_id) != null) return error.IdempotencyConflict;
        const intent = self.find(intent_id) orelse return error.UnknownIntent;
        if (intent.status == .confirmed) return error.EffectAlreadyConfirmed;
        if (amount <= 0 or amount > intent.reserved - intent.captured - intent.released) return error.InvalidCapture;
        try self.requireReceiptCapacity();
        try book.capture(branch_id, operation_id, intent.payer_id, intent.issuer_id, amount);
        intent.captured += amount;
        if (intent.captured + intent.released == intent.reserved) intent.status = .confirmed;
        return self.record(operation_id, intent_id, amount, intent.status, .capture);
    }

    pub fn release(self: *Store, book: *ledger.Ledger, branch_id: u64, operation_id: []const u8, intent_id: []const u8, amount: i64) !Receipt {
        if (branch_id != ledger.control_branch_id) return error.ControlBranchRequired;
        if (try self.lookupOperation(operation_id, intent_id, .release)) |receipt| {
            if (receipt.amount != amount) return error.IdempotencyConflict;
            return receipt;
        }
        if (book.lookupPosting(operation_id) != null) return error.IdempotencyConflict;
        const intent = self.find(intent_id) orelse return error.UnknownIntent;
        if (intent.status == .confirmed) return error.EffectAlreadyConfirmed;
        if (amount <= 0 or amount > intent.reserved - intent.captured - intent.released) return error.InvalidRelease;
        try self.requireReceiptCapacity();
        try book.release(branch_id, intent.payer_id, amount);
        intent.released += amount;
        if (intent.captured + intent.released == intent.reserved) intent.status = .cancelled;
        return self.record(operation_id, intent_id, amount, intent.status, .release);
    }

    pub fn markUnknown(self: *Store, intent_id: []const u8) !void {
        const intent = self.find(intent_id) orelse return error.UnknownIntent;
        if (intent.status == .pending) intent.status = .unknown;
    }

    pub fn markRejected(self: *Store, book: *ledger.Ledger, branch_id: u64, operation_id: []const u8, intent_id: []const u8) !Receipt {
        if (branch_id != ledger.control_branch_id) return error.ControlBranchRequired;
        if (try self.lookupOperation(operation_id, intent_id, .reject)) |receipt| return receipt;
        if (book.lookupPosting(operation_id) != null) return error.IdempotencyConflict;
        const intent = self.find(intent_id) orelse return error.UnknownIntent;
        if (intent.status == .confirmed) return error.EffectAlreadyConfirmed;
        const remaining = intent.reserved - intent.captured - intent.released;
        if (remaining == 0) return error.NoReservationRemaining;
        try self.requireReceiptCapacity();
        try book.release(branch_id, intent.payer_id, remaining);
        intent.released += remaining;
        intent.status = .rejected;
        return self.record(operation_id, intent_id, remaining, .rejected, .reject);
    }

    pub fn find(self: *Store, intent_id: []const u8) ?*Intent {
        for (self.intents[0..self.intent_count]) |*item| if (std.mem.eql(u8, item.id, intent_id)) return item;
        return null;
    }

    /// Identity lookup only; command/dispatch callers must validate current authority first.
    pub fn lookupOperation(self: *const Store, operation_id: []const u8, intent_id: []const u8, operation: Operation) !?Receipt {
        if (operation_id.len == 0) return error.InvalidOperation;
        for (self.receipts[0..self.receipt_count]) |receipt| if (std.mem.eql(u8, receipt.operation_id, operation_id)) {
            if (std.mem.eql(u8, receipt.intent_id, intent_id) and receipt.operation == operation) return receipt;
            return error.IdempotencyConflict;
        };
        return null;
    }

    fn requireReceiptCapacity(self: *const Store) !void {
        if (self.receipt_count == self.receipts.len) return error.ReceiptLimit;
    }

    // Capacity is reserved by validation before the ledger or intent is changed.
    fn record(self: *Store, operation_id: []const u8, intent_id: []const u8, amount: i64, status: Status, operation: Operation) Receipt {
        const receipt: Receipt = .{ .operation = operation, .operation_id = operation_id, .intent_id = intent_id, .amount = amount, .status = status };
        self.receipts[self.receipt_count] = receipt;
        self.receipt_count += 1;
        return receipt;
    }
};
