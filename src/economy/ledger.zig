//! Control-branch-only synthetic TEST_CREDIT ledger.

const std = @import("std");

pub const control_branch_id: u64 = 2;
pub const asset = "TEST_CREDIT";
pub const scale: u8 = 2;
pub const max_accounts = 16;
pub const max_postings = 128;

pub const Account = struct {
    id: []const u8,
    balance: i64,
    held: i64 = 0,

    pub fn available(self: Account) i64 {
        return self.balance - self.held;
    }
};

pub const PostingOperation = enum { fund, capture };

pub const Posting = struct {
    operation: PostingOperation,
    receipt_id: []const u8,
    debit_account: []const u8,
    credit_account: []const u8,
    amount: i64,
};

pub const Ledger = struct {
    accounts: [max_accounts]Account = undefined,
    account_count: usize = 0,
    postings: [max_postings]Posting = undefined,
    posting_count: usize = 0,

    pub fn addAccount(self: *Ledger, id: []const u8, opening_balance: i64) !void {
        if (id.len == 0 or opening_balance < 0) return error.InvalidAccount;
        if (self.account_count == max_accounts) return error.AccountLimit;
        if (self.find(id) != null) return error.DuplicateAccount;
        self.accounts[self.account_count] = .{ .id = id, .balance = opening_balance };
        self.account_count += 1;
    }

    /// The fixture issuer is the sole funding path. Generic CRUD has no ledger API.
    pub fn fundFixture(self: *Ledger, branch_id: u64, receipt_id: []const u8, issuer_id: []const u8, recipient_id: []const u8, amount: i64) !void {
        try self.requireControl(branch_id);
        try self.transfer(.fund, receipt_id, issuer_id, recipient_id, amount);
    }

    pub fn reserve(self: *Ledger, branch_id: u64, account_id: []const u8, amount: i64) !void {
        try self.requireControl(branch_id);
        if (amount <= 0) return error.InvalidAmount;
        const account = self.findMutable(account_id) orelse return error.UnknownAccount;
        if (account.available() < amount) return error.InsufficientAvailableCredit;
        account.held = try std.math.add(i64, account.held, amount);
    }

    pub fn capture(self: *Ledger, branch_id: u64, receipt_id: []const u8, payer_id: []const u8, issuer_id: []const u8, amount: i64) !void {
        try self.requireControl(branch_id);
        if (amount <= 0) return error.InvalidAmount;
        if (try self.hasPosting(.capture, receipt_id, payer_id, issuer_id, amount)) return;
        const payer = self.findMutable(payer_id) orelse return error.UnknownAccount;
        if (payer.held < amount) return error.InsufficientHeldCredit;
        payer.held -= amount;
        errdefer payer.held += amount;
        try self.transfer(.capture, receipt_id, payer_id, issuer_id, amount);
    }

    pub fn release(self: *Ledger, branch_id: u64, account_id: []const u8, amount: i64) !void {
        try self.requireControl(branch_id);
        if (amount <= 0) return error.InvalidAmount;
        const account = self.findMutable(account_id) orelse return error.UnknownAccount;
        if (account.held < amount) return error.InsufficientHeldCredit;
        account.held -= amount;
    }

    pub fn totalBalance(self: *const Ledger) !i64 {
        var total: i64 = 0;
        for (self.accounts[0..self.account_count]) |entry| total = try std.math.add(i64, total, entry.balance);
        return total;
    }

    pub fn find(self: *const Ledger, id: []const u8) ?*const Account {
        for (self.accounts[0..self.account_count]) |*entry| if (std.mem.eql(u8, entry.id, id)) return entry;
        return null;
    }

    fn findMutable(self: *Ledger, id: []const u8) ?*Account {
        for (self.accounts[0..self.account_count]) |*entry| if (std.mem.eql(u8, entry.id, id)) return entry;
        return null;
    }

    fn requireControl(_: *const Ledger, branch_id: u64) !void {
        if (branch_id != control_branch_id) return error.ControlBranchRequired;
    }

    /// Borrowed immutable posting; never evidence that another intent owns it.
    pub fn lookupPosting(self: *const Ledger, receipt_id: []const u8) ?Posting {
        for (self.postings[0..self.posting_count]) |posting| {
            if (std.mem.eql(u8, posting.receipt_id, receipt_id)) return posting;
        }
        return null;
    }

    fn hasPosting(self: *const Ledger, operation: PostingOperation, receipt_id: []const u8, debit_id: []const u8, credit_id: []const u8, amount: i64) !bool {
        if (receipt_id.len == 0 or amount <= 0) return error.InvalidPosting;
        if (self.lookupPosting(receipt_id)) |posting| {
            if (std.mem.eql(u8, posting.debit_account, debit_id) and std.mem.eql(u8, posting.credit_account, credit_id) and posting.amount == amount and posting.operation == operation) return true;
            return error.ReceiptConflict;
        }
        return false;
    }

    fn transfer(self: *Ledger, operation: PostingOperation, receipt_id: []const u8, debit_id: []const u8, credit_id: []const u8, amount: i64) !void {
        if (try self.hasPosting(operation, receipt_id, debit_id, credit_id, amount)) return;
        if (self.posting_count == max_postings) return error.PostingLimit;
        const debit = self.findMutable(debit_id) orelse return error.UnknownAccount;
        if (debit.balance < amount) return error.InsufficientBalance;
        if (debit.available() < amount) return error.InsufficientAvailableCredit;
        const credit = self.findMutable(credit_id) orelse return error.UnknownAccount;
        debit.balance -= amount;
        errdefer debit.balance += amount;
        credit.balance = try std.math.add(i64, credit.balance, amount);
        self.postings[self.posting_count] = .{ .operation = operation, .receipt_id = receipt_id, .debit_account = debit_id, .credit_account = credit_id, .amount = amount };
        self.posting_count += 1;
    }
};

test "reserve rejects amount <= 0 and accepts positive boundary" {
    var ledger = Ledger{};
    try ledger.addAccount("acct", 100);
    try std.testing.expectError(error.InvalidAmount, ledger.reserve(control_branch_id, "acct", 0));
    try std.testing.expectError(error.InvalidAmount, ledger.reserve(control_branch_id, "acct", -1));
    try ledger.reserve(control_branch_id, "acct", 1);
    const account = ledger.find("acct").?;
    try std.testing.expectEqual(@as(i64, 1), account.held);
    try std.testing.expectEqual(@as(i64, 99), account.available());
}
