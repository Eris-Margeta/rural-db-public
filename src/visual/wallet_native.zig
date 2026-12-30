//! Connected Wallet controls. Service credentials and receipts remain in their owners.
const std = @import("std");
const rl = @import("native.zig");
const ui = @import("wallet_panel.zig");
const client = @import("../client/wallet.zig");
const mutation = @import("../client/mutation.zig");
const Input = @import("input.zig").Buffer;
const Painter = @import("font.zig").Painter;
const A = std.mem.Allocator;
pub const State = struct {
    panel: ui.Panel = .{},
    worker: ui.Worker,
    dirty: bool = false,
    reading: bool = false,
    operation: ?[]const u8 = null,
    draft: [4096]u8 = undefined,
    draft_len: usize = 0,
    draft_page: usize = 0,
    message: [:0]const u8 = "W Wallet / requires owner enable_wallet after intent activation",
    error_text: [200:0]u8 = undefined,

    pub fn init(a: A, io: std.Io, directory: []const u8) !State {
        return .{ .worker = try ui.Worker.init(a, io, directory) };
    }
    pub fn deinit(self: *State) void {
        self.worker.deinit();
        self.panel.clear();
    }
    pub fn refresh(self: *State) void {
        self.panel.clear();
        self.operation = null;
        self.dirty = self.panel.visible;
    }
    fn fail(self: *State, err: anyerror) void {
        self.message = std.fmt.bufPrintZ(&self.error_text, "Wallet: {s}; R refreshes", .{@errorName(err)}) catch "Wallet unavailable; R refreshes";
    }
    fn actor(self: *const State) []const u8 {
        return switch (self.panel.principal) {
            .owner => "owner",
            .fixture_a => "fixture-a",
            .fixture_b => "fixture-b",
        };
    }
    fn pages(bytes: []const u8) usize {
        var offset: usize = 0;
        var lines: usize = 0;
        while (offset < bytes.len) {
            const part = @import("relations.zig").preview(bytes[offset..], 100);
            if (part.len == 0) break;
            offset += part.len;
            lines += 1;
        }
        return @max(1, (lines + 7) / 8);
    }
    fn edit(self: *State, a: A, operation: []const u8, args: anytype) !void {
        const encoded = try std.json.Stringify.valueAlloc(a, args, .{});
        if (encoded.len > self.draft.len) return error.InputTooLarge;
        @memcpy(self.draft[0..encoded.len], encoded);
        self.draft_len = encoded.len;
        self.draft_page = 0;
        self.operation = operation;
        self.message = "Review arguments. Enter confirms / Escape cancels / F10 clears / Cmd+V pastes / PgUp-Down scroll";
    }
    pub fn frame(self: *State, a: A, io: std.Io, expected_store: *?[16]u8, enabled: bool, blocked: bool, read_input: *const fn (*Input) anyerror!bool) !?mutation.Command {
        if (self.reading) {
            const received = self.worker.poll() catch |err| blk: {
                self.reading = false;
                self.panel.readFailed();
                self.fail(err);
                break :blk null;
            };
            if (received) |value| {
                self.reading = false;
                var completion = value;
                if (expected_store.*) |store| {
                    if (!std.mem.eql(u8, &store, &completion.snapshot.stamp.store_id)) {
                        completion.snapshot.deinit();
                        self.panel.readFailed();
                        self.fail(error.RuntimeIdentityMismatch);
                        return null;
                    }
                } else expected_store.* = completion.snapshot.stamp.store_id;
                if (self.panel.adopt(&completion)) {
                    self.message = "Captured wallet view. R refreshes; writes require current revision.";
                }
            }
        }
        if (enabled and self.operation == null and rl.isKeyPressed(.w)) {
            self.panel.visible = !self.panel.visible;
            self.panel.clear();
            self.dirty = self.panel.visible;
        }
        if (!self.panel.visible) return null;
        if (self.dirty and !self.reading) {
            self.worker.start(expected_store.*, self.panel.principal, self.panel.generation) catch |err| {
                self.dirty = false;
                self.panel.readFailed();
                self.fail(err);
                return null;
            };
            self.reading = true;
            self.dirty = false;
        }
        if (!enabled or blocked) return null;
        if (self.operation) |operation| {
            if (rl.isKeyPressed(.escape)) {
                self.refresh();
                return null;
            }
            if (rl.isKeyPressed(.page_down) and self.draft_page + 1 < pages(self.draft[0..self.draft_len])) self.draft_page += 1;
            if (rl.isKeyPressed(.page_up) and self.draft_page > 0) self.draft_page -= 1;
            var input = Input.init(&self.draft);
            input.len = self.draft_len;
            if (rl.isKeyPressed(.f10)) input.clear();
            _ = read_input(&input) catch |err| {
                self.fail(err);
                return null;
            };
            self.draft_len = input.len;
            self.draft_page = @min(self.draft_page, pages(input.bytes()) - 1);
            if (rl.isKeyPressed(.enter)) {
                const snapshot = self.panel.snapshot orelse {
                    self.fail(error.StaleView);
                    return null;
                };
                var arena = std.heap.ArenaAllocator.init(a);
                defer arena.deinit();
                const args = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), input.bytes(), .{ .duplicate_field_behavior = .@"error", .parse_numbers = false }) catch |err| {
                    self.fail(err);
                    return null;
                };
                var request: [16]u8 = undefined;
                try io.randomSecure(&request);
                const epoch = snapshot.receipt_epoch orelse {
                    self.fail(error.ReceiptEpochUnavailable);
                    return null;
                };
                const command = client.prepare(a, snapshot.stamp, .{ .receipt_epoch = epoch, .request_id = request }, self.panel.principal, operation, args) catch |err| {
                    self.fail(err);
                    return null;
                };
                self.operation = null;
                self.panel.clear();
                self.message = "Sending principal-bound command; receipt required.";
                return command;
            }
            return null;
        }
        if (rl.isKeyPressed(.escape)) {
            self.panel.visible = false;
            self.panel.clear();
            self.dirty = self.panel.visible;
            return null;
        }
        if (rl.isKeyPressed(.tab)) {
            try self.panel.setPrincipal(if (self.panel.principal == .fixture_a) .fixture_b else .fixture_a, false);
            self.dirty = true;
            return null;
        }
        if (rl.isKeyPressed(.r)) {
            self.refresh();
            return null;
        }
        if (self.reading) return null;
        const snapshot = if (self.panel.snapshot) |*v| v else return null;
        if (rl.isKeyPressed(.down) and snapshot.rows.len > 0) self.panel.selection = (self.panel.selection + 1) % snapshot.rows.len;
        if (rl.isKeyPressed(.up) and snapshot.rows.len > 0) self.panel.selection = (self.panel.selection + snapshot.rows.len - 1) % snapshot.rows.len;
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const temp = arena.allocator();
        const revision = try std.fmt.allocPrint(temp, "{d}", .{snapshot.revision});
        if (rl.isKeyPressed(.n)) {
            var id: [16]u8 = undefined;
            try io.randomSecure(&id);
            try self.edit(temp, "wallet_reserve", .{ .id = std.fmt.bytesToHex(id, .lower)[0..], .mandate_id = "REPLACE_WITH_OWN_MANDATE_ID", .expected_mandate_revision = "REPLACE_WITH_CURRENT_REVISION", .expected_revision = revision, .amount = "1" });
        } else if (snapshot.rows.len > 0) {
            const row = snapshot.rows[self.panel.selection];
            const id = std.fmt.bytesToHex(row.id, .lower);
            const remaining = row.reserved - row.captured - row.released;
            if (ui.canReconcile(row)) {
                if (rl.isKeyPressed(.e)) try self.edit(temp, "wallet_reconcile", .{ .id = &id, .expected_revision = revision, .resolution = "no_additional_effect" });
            } else if (ui.canSpend(row)) {
                const amount = try std.fmt.allocPrint(temp, "{d}", .{remaining});
                if (rl.isKeyPressed(.c)) try self.edit(temp, "wallet_capture", .{ .id = &id, .expected_revision = revision, .amount = amount }) else if (rl.isKeyPressed(.x)) try self.edit(temp, "wallet_release", .{ .id = &id, .expected_revision = revision, .amount = amount }) else if (rl.isKeyPressed(.q)) try self.edit(temp, "wallet_unknown", .{ .id = &id, .expected_revision = revision });
            }
        }
        return null;
    }
    pub fn draw(self: *const State, painter: *const Painter) void {
        if (!self.panel.visible) return;
        rl.drawRectangle(24, 155, rl.getScreenWidth() - 48, rl.getScreenHeight() - 195, .{ .r = 15, .g = 35, .b = 43, .a = 255 });
        var text: [1200:0]u8 = undefined;
        painter.draw(std.fmt.bufPrintZ(&text, "WALLET / {s} / personal TEST_CREDIT", .{self.actor()}) catch "Wallet", 44, 173, 25, .gold);
        painter.draw("Tab identity / N reserve / arrows select / R refresh / W close", 44, 212, 16, .sky_blue);
        painter.draw(self.message, 44, 240, 15, .light_gray);
        if (self.operation) |operation| {
            if (std.mem.eql(u8, operation, "wallet_reconcile")) painter.draw("Local simulator assertion: no additional simulated effect", 44, 580, 17, .gold);
            painter.draw(std.fmt.bufPrintZ(&text, "Confirm {s}", .{operation}) catch "Confirm", 44, 278, 20, .gold);
            var offset: usize = 0;
            var line: usize = 0;
            while (offset < self.draft_len) {
                const shown = @import("relations.zig").preview(self.draft[offset..self.draft_len], 100);
                if (line / 8 == self.draft_page) painter.draw(std.fmt.bufPrintZ(&text, "{s}", .{shown}) catch "Draft line", 44, 320 + @as(i32, @intCast(line % 8)) * 26, 15, .ray_white);
                if (shown.len == 0) break;
                offset += shown.len;
                line += 1;
            }
            painter.draw(std.fmt.bufPrintZ(&text, "Page {d}/{d} / {d} bytes / PgUp-PgDown", .{ self.draft_page + 1, @max(1, (line + 7) / 8), self.draft_len }) catch "Draft", 44, 540, 15, .sky_blue);
            return;
        }
        const snapshot = if (self.panel.snapshot) |*s| s else {
            painter.draw(if (self.reading) "Reading..." else "No authorized current view", 44, 290, 20, .light_gray);
            return;
        };
        painter.draw(std.fmt.bufPrintZ(&text, "control head {d} / observed {d}", .{ snapshot.stamp.snapshot, snapshot.stamp.coverage_position }) catch "View", 44, 272, 15, .light_gray);
        painter.draw(std.fmt.bufPrintZ(&text, "Balance {d} / held {d} / available {d} / minor units, scale 2", .{ snapshot.account.balance, snapshot.account.held, snapshot.account.available }) catch "Account", 44, 306, 19, .gold);
        painter.draw("C capture / X release / Q unknown / E reconcile (explicit) / Escape close", 44, 339, 16, .sky_blue);
        if (snapshot.rows.len == 0) {
            painter.draw("No intentions", 44, 377, 18, .light_gray);
            return;
        }
        const row = snapshot.rows[self.panel.selection];
        painter.draw(std.fmt.bufPrintZ(&text, "Intent {d}/{d}: {x}", .{ self.panel.selection + 1, snapshot.rows.len, row.id }) catch "Intent", 44, 377, 17, .ray_white);
        painter.draw(std.fmt.bufPrintZ(&text, "Reserved {d} / captured {d} / released {d}", .{ row.reserved, row.captured, row.released }) catch "Amounts", 44, 410, 17, .ray_white);
        painter.draw(std.fmt.bufPrintZ(&text, "Status {s} / quarantined {} / wallet revision {d}", .{ @tagName(row.status), row.quarantined, snapshot.revision }) catch "Status", 44, 443, 17, .gold);
        painter.draw(std.fmt.bufPrintZ(&text, "Mandate {x} / revision {d}", .{ row.mandate_id, row.mandate_revision }) catch "Mandate", 44, 476, 16, .ray_white);
        painter.draw(std.fmt.bufPrintZ(&text, "Compass {x} / revision {d}", .{ row.compass_id, row.compass_revision }) catch "Compass", 44, 509, 16, .ray_white);
        if (row.quarantined or row.status == .unknown) painter.draw("Held credit retained. Explicit reconciliation required before new effects.", 44, 548, 16, .gold);
    }
};
