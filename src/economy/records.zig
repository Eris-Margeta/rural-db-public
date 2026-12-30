//! Bounded TEST_CREDIT snapshot codec. Decoded strings belong to the caller arena.
const std = @import("std");
const ledger = @import("ledger.zig");
const intent = @import("intent.zig");
const wire = @import("../product/wire.zig");
const A = std.mem.Allocator;
pub const key = "control/wallet";
pub const max_bytes = 256 * 1024;
pub const Binding = struct { intent_id: []const u8, principal: []const u8, mandate_id: [16]u8, mandate_revision: u64, compass_id: [16]u8, compass_revision: u64, session_id: [16]u8 };
pub const Record = struct { revision: u64 = 1, book: ledger.Ledger, intents: intent.Store, bindings: [intent.max_intents]Binding = undefined, binding_count: usize = 0 };
const names = [_][]const u8{ "fixture-issuer", "fixture-a", "fixture-b" };
pub fn init() !Record {
    var r: Record = .{ .book = .{}, .intents = .{} };
    for (names, 0..) |name, i| try r.book.addAccount(name, if (i == 0) 10000 else 0);
    try r.book.fundFixture(2, "fixture-fund-a", names[0], names[1], 1000);
    try r.book.fundFixture(2, "fixture-fund-b", names[0], names[2], 1000);
    return r;
}
pub fn binding(r: *Record, id: []const u8) ?*Binding {
    for (r.bindings[0..r.binding_count]) |*b| if (eq(b.intent_id, id)) return b;
    return null;
}
fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn check(ok: bool) !void {
    if (!ok) return error.InvalidWalletRecord;
}
fn validateId(s: []const u8) !void {
    _ = wire.parseRequestId(s) catch return error.InvalidWalletRecord;
}
fn add(a: i64, b: i64) !i64 {
    return std.math.add(i64, a, b) catch error.InvalidWalletRecord;
}
fn account(s: []const u8) !usize {
    for (names, 0..) |n, i| if (eq(s, n)) return i;
    return error.InvalidWalletRecord;
}
pub fn validate(r: *const Record) !void {
    try check(r.revision > 0 and r.book.account_count == 3 and r.book.posting_count >= 2 and r.book.posting_count <= ledger.max_postings and r.intents.intent_count <= intent.max_intents and r.intents.receipt_count <= intent.max_intents * 3 and r.binding_count == r.intents.intent_count);
    var balances = [_]i64{ 10000, 0, 0 };
    var held = [_]i64{ 0, 0, 0 };
    for (r.book.postings[0..r.book.posting_count], 0..) |p, i| {
        try check(p.amount > 0);
        const debit = try account(p.debit_account);
        const credit = try account(p.credit_account);
        try check(debit != credit);
        if (i < 2) {
            try check(p.operation == .fund and p.amount == 1000 and debit == 0 and credit == i + 1 and eq(p.receipt_id, if (i == 0) "fixture-fund-a" else "fixture-fund-b"));
        } else {
            try validateId(p.receipt_id);
            try check(p.operation == .capture and debit != 0 and credit == 0);
        }
        for (r.book.postings[0..i]) |prior| try check(!eq(prior.receipt_id, p.receipt_id));
        try check(balances[debit] >= p.amount);
        balances[debit] -= p.amount;
        balances[credit] = try add(balances[credit], p.amount);
        if (i >= 2) {
            var found: usize = 0;
            for (r.intents.receipts[0..r.intents.receipt_count]) |receipt| if (eq(receipt.operation_id, p.receipt_id) and receipt.operation == .capture) {
                found += 1;
            };
            try check(found == 1);
        }
    }
    for (r.intents.intents[0..r.intents.intent_count], 0..) |v, i| {
        try validateId(v.id);
        const payer = try account(v.payer_id);
        try check(payer != 0 and eq(v.issuer_id, names[0]) and v.reserved > 0 and v.captured >= 0 and v.released >= 0);
        const used = try add(v.captured, v.released);
        try check(used <= v.reserved);
        const remaining = v.reserved - used;
        try check(if (remaining > 0) v.status == .pending or v.status == .unknown else v.status == .confirmed or v.status == .cancelled or v.status == .rejected);
        held[payer] = try add(held[payer], remaining);
        for (r.intents.intents[0..i]) |prior| try check(!eq(prior.id, v.id));
        var captured: i64 = 0;
        var released: i64 = 0;
        for (r.intents.receipts[0..r.intents.receipt_count]) |receipt| if (eq(receipt.intent_id, v.id)) {
            if (receipt.operation == .capture) {
                captured = try add(captured, receipt.amount);
            } else {
                released = try add(released, receipt.amount);
            }
        };
        try check(captured == v.captured and released == v.released);
        var matched: usize = 0;
        for (r.bindings[0..r.binding_count]) |b| if (eq(b.intent_id, v.id)) {
            matched += 1;
            try check(eq(b.principal, v.payer_id) and b.mandate_revision > 0 and b.compass_revision > 0);
        };
        try check(matched == 1);
    }
    for (r.intents.receipts[0..r.intents.receipt_count], 0..) |receipt, i| {
        try validateId(receipt.operation_id);
        try validateId(receipt.intent_id);
        try check(receipt.amount > 0);
        for (r.intents.receipts[0..i]) |prior| try check(!eq(prior.operation_id, receipt.operation_id));
        var found = false;
        for (r.intents.intents[0..r.intents.intent_count]) |v| if (eq(v.id, receipt.intent_id)) {
            found = true;
            var previously_used: i64 = 0;
            for (r.intents.receipts[0..i]) |prior| if (eq(prior.intent_id, v.id)) {
                previously_used = try add(previously_used, prior.amount);
            };
            const after = try add(previously_used, receipt.amount);
            try check(previously_used < v.reserved and after <= v.reserved);
            const terminal = after == v.reserved;
            try check(switch (receipt.operation) {
                .capture => if (terminal) receipt.status == .confirmed else receipt.status == .pending or receipt.status == .unknown,
                .release => if (terminal) receipt.status == .cancelled else receipt.status == .pending or receipt.status == .unknown,
                .reject => terminal and receipt.status == .rejected,
            });
            if (terminal) try check(v.status == receipt.status);
            if (receipt.operation == .capture) {
                const p = r.book.lookupPosting(receipt.operation_id) orelse return error.InvalidWalletRecord;
                try check(p.operation == .capture and eq(p.debit_account, v.payer_id) and eq(p.credit_account, v.issuer_id) and p.amount == receipt.amount);
            }
        };
        try check(found);
        if (receipt.operation != .capture) try check(r.book.lookupPosting(receipt.operation_id) == null);
        try check(switch (receipt.operation) {
            .capture => receipt.status == .pending or receipt.status == .unknown or receipt.status == .confirmed,
            .release => receipt.status == .pending or receipt.status == .unknown or receipt.status == .cancelled,
            .reject => receipt.status == .rejected,
        });
    }
    for (r.book.accounts[0..3], 0..) |v, i| try check(eq(v.id, names[i]) and v.balance == balances[i] and v.held == held[i] and v.balance >= v.held);
}
// Wire structs keep integer spelling explicit and never expose unused fixed-array tails.
const Account = struct { id: []const u8, balance: []const u8, held: []const u8 };
const Posting = struct { operation: ledger.PostingOperation, receipt_id: []const u8, debit_account: []const u8, credit_account: []const u8, amount: []const u8 };
const Intent = struct { id: []const u8, payer_id: []const u8, issuer_id: []const u8, reserved: []const u8, captured: []const u8, released: []const u8, status: intent.Status };
const Receipt = struct { operation: intent.Operation, operation_id: []const u8, intent_id: []const u8, amount: []const u8, status: intent.Status };
const BindingWire = struct { intent_id: []const u8, principal: []const u8, mandate_id: []const u8, mandate_revision: []const u8, compass_id: []const u8, compass_revision: []const u8, session_id: []const u8 };
const Wire = struct { format: []const u8, asset: []const u8, scale: []const u8, revision: []const u8, accounts: []Account, postings: []Posting, intents: []Intent, receipts: []Receipt, bindings: []BindingWire };
fn toWire(comptime T: type, a: A, v: anytype) !T {
    var out: T = undefined;
    inline for (@typeInfo(T).@"struct".fields) |f| {
        const x = @field(v, f.name);
        @field(out, f.name) = switch (@typeInfo(@TypeOf(x))) {
            .int => try std.fmt.allocPrint(a, "{d}", .{x}),
            .array => try a.dupe(u8, &std.fmt.bytesToHex(x, .lower)),
            else => x,
        };
    }
    return out;
}
fn fromWire(comptime T: type, v: anytype) !T {
    var out: T = undefined;
    inline for (@typeInfo(T).@"struct".fields) |f| {
        const x = @field(v, f.name);
        @field(out, f.name) = switch (@typeInfo(f.type)) {
            .int => |info| if (info.signedness == .signed) try wire.parseSignedInteger(x) else try wire.parseDecimal(x),
            .array => try wire.parseRequestId(x),
            else => x,
        };
        if (@typeInfo(f.type) == .int) {
            if (eq(x, "-0")) return error.InvalidWalletRecord;
        }
    }
    return out;
}
fn arrayTo(comptime T: type, a: A, values: anytype) ![]T {
    const out = try a.alloc(T, values.len);
    for (values, out) |v, *o| o.* = try toWire(T, a, v);
    return out;
}
pub fn encode(a: A, r: Record) ![]u8 {
    try validate(&r);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const v: Wire = .{ .format = "1", .asset = ledger.asset, .scale = "2", .revision = try std.fmt.allocPrint(aa, "{d}", .{r.revision}), .accounts = try arrayTo(Account, aa, r.book.accounts[0..r.book.account_count]), .postings = try arrayTo(Posting, aa, r.book.postings[0..r.book.posting_count]), .intents = try arrayTo(Intent, aa, r.intents.intents[0..r.intents.intent_count]), .receipts = try arrayTo(Receipt, aa, r.intents.receipts[0..r.intents.receipt_count]), .bindings = try arrayTo(BindingWire, aa, r.bindings[0..r.binding_count]) };
    var buffer: [max_bytes]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    std.json.Stringify.value(v, .{}, &writer) catch return error.InvalidWalletRecord;
    return a.dupe(u8, writer.buffered());
}
pub fn decode(a: A, bytes: []const u8) !Record {
    return decodeInner(a, bytes) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.UnsupportedWalletFormat => error.UnsupportedWalletFormat,
        else => error.InvalidWalletRecord,
    };
}
fn decodeInner(a: A, bytes: []const u8) !Record {
    if (bytes.len > max_bytes or !std.unicode.utf8ValidateSlice(bytes)) return error.InvalidWalletRecord;
    var scanner = std.json.Scanner.initCompleteInput(a, bytes);
    defer scanner.deinit();
    var depth: usize = 0;
    while (true) {
        switch (try scanner.next()) {
            .object_begin, .array_begin => {
                depth += 1;
                try check(depth <= 8);
            },
            .object_end, .array_end => {
                try check(depth > 0);
                depth -= 1;
            },
            .end_of_document => break,
            else => {},
        }
    }

    const v = try std.json.parseFromSliceLeaky(Wire, a, bytes, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error", .max_value_len = 160 });
    if (!eq(v.format, "1")) return error.UnsupportedWalletFormat;
    try check(eq(v.asset, ledger.asset) and eq(v.scale, "2") and v.accounts.len == 3 and v.postings.len <= ledger.max_postings and v.intents.len <= intent.max_intents and v.receipts.len <= intent.max_intents * 3 and v.bindings.len <= intent.max_intents);
    var r: Record = .{ .revision = try wire.parseDecimal(v.revision), .book = .{}, .intents = .{} };
    for (v.accounts, 0..) |x, i| r.book.accounts[i] = try fromWire(ledger.Account, x);
    r.book.account_count = v.accounts.len;
    for (v.postings, 0..) |x, i| r.book.postings[i] = try fromWire(ledger.Posting, x);
    r.book.posting_count = v.postings.len;
    for (v.intents, 0..) |x, i| r.intents.intents[i] = try fromWire(intent.Intent, x);
    r.intents.intent_count = v.intents.len;
    for (v.receipts, 0..) |x, i| r.intents.receipts[i] = try fromWire(intent.Receipt, x);
    r.intents.receipt_count = v.receipts.len;
    for (v.bindings, 0..) |x, i| r.bindings[i] = try fromWire(Binding, x);
    r.binding_count = v.bindings.len;
    try validate(&r);
    return r;
}
