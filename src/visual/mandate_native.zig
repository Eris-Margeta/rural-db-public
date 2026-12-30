//! Connected Mandate controls. Service credentials and receipts remain in their owners.
const std = @import("std");
const rl = @import("native.zig");
const ui = @import("mandate_panel.zig");
const client = @import("../client/mandates.zig");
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
    draft: [64 * 1024]u8 = undefined,
    draft_len: usize = 0,
    draft_page: usize = 0,
    message: [:0]const u8 = "J Mandate / requires owner enable_intent and service restart",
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
        self.message = std.fmt.bufPrintZ(&self.error_text, "Mandate: {s}; R refreshes", .{@errorName(err)}) catch "Mandate unavailable; R refreshes";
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
                    self.message = "Captured mandate view. R refreshes; writes require current revision.";
                    if (self.panel.snapshot.?.record) |detail| {
                        var terms_arena = std.heap.ArenaAllocator.init(a);
                        defer terms_arena.deinit();
                        const bytes = try @import("../intent/consent.zig").encode(terms_arena.allocator(), detail.record);
                        if (bytes.len > self.draft.len) return error.InputTooLarge;
                        @memcpy(self.draft[0..bytes.len], bytes);
                        self.draft_len = bytes.len;
                        self.draft_page = 0;
                    }
                }
            }
        }
        if (enabled and self.operation == null and rl.isKeyPressed(.j)) {
            self.panel.visible = !self.panel.visible;
            self.panel.clear();
            self.dirty = self.panel.visible;
        }
        if (!self.panel.visible) return null;
        if (self.dirty and !self.reading) {
            self.worker.start(expected_store.*, self.panel.principal, self.panel.query, self.panel.generation) catch |err| {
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
            if (self.panel.query.id != null) self.panel.setQuery(.{ .shared = self.panel.query.shared }) else {
                self.panel.visible = false;
                self.panel.clear();
            }
            self.dirty = self.panel.visible;
            return null;
        }
        if (rl.isKeyPressed(.tab)) {
            try self.panel.setPrincipal(if (self.panel.principal == .fixture_a) .fixture_b else .fixture_a, false);
            self.panel.setQuery(.{});
            self.dirty = true;
            return null;
        }
        if (rl.isKeyPressed(.s)) {
            self.panel.setQuery(.{ .shared = !self.panel.query.shared });
            self.dirty = true;
            return null;
        }
        if (rl.isKeyPressed(.r)) {
            self.refresh();
            return null;
        }
        if (self.reading) return null;
        const snapshot = if (self.panel.snapshot) |*v| v else return null;
        if (snapshot.record == null) {
            if (rl.isKeyPressed(.down) and snapshot.entries.len > 0) self.panel.selection = (self.panel.selection + 1) % snapshot.entries.len;
            if (rl.isKeyPressed(.up) and snapshot.entries.len > 0) self.panel.selection = (self.panel.selection + snapshot.entries.len - 1) % snapshot.entries.len;
            if (rl.isKeyPressed(.enter) and snapshot.entries.len > 0) {
                const id = snapshot.entries[self.panel.selection].id;
                self.panel.setQuery(.{ .shared = self.panel.query.shared, .id = id });
                self.dirty = true;
                return null;
            }
        }
        if (snapshot.record != null) {
            if (rl.isKeyPressed(.page_down) and self.draft_page + 1 < pages(self.draft[0..self.draft_len])) self.draft_page += 1;
            if (rl.isKeyPressed(.page_up) and self.draft_page > 0) self.draft_page -= 1;
        }
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const temp = arena.allocator();
        if (rl.isKeyPressed(.n)) {
            var id: [16]u8 = undefined;
            try io.randomSecure(&id);
            try self.edit(temp, "mandate_create", .{ .record = .{
                .format = "2",
                .policy = "self-consent/1",
                .kind = if (self.panel.query.shared) "shared" else "personal",
                .mandate = .{
                    .format = "1",
                    .id = std.fmt.bytesToHex(id, .lower)[0..],
                    .compass_id = "REPLACE_WITH_MATCHING_MAIN_COMPASS_ID",
                    .compass_branch = "1",
                    .owner_id = self.actor(),
                    .scope_id = "shared-project",
                    .compass_revision = "REPLACE_WITH_CURRENT_REVISION",
                    .adoption = "exact_revision",
                    .permitted_evidence = "compass_summary",
                    .permitted_actions = "test_credit_transfer",
                    .resource_ceiling = "1",
                    .expires_at_ms = "REPLACE_WITH_FUTURE_EXPIRY_MS_WITHIN_30_DAYS",
                    .revision = "1",
                    .status = "active",
                    .participants = .{self.actor()},
                },
            } });
        } else if (snapshot.record) |detail| {
            const record = detail.record.mandate;
            const id = std.fmt.bytesToHex(record.id, .lower);
            const revision = try std.fmt.allocPrint(temp, "{d}", .{record.value.revision});
            if (rl.isKeyPressed(.c)) try self.edit(temp, "mandate_consent", .{ .id = &id, .expected_revision = revision }) else if (rl.isKeyPressed(.x)) try self.edit(temp, "mandate_revoke", .{ .id = &id, .expected_revision = revision }) else if (rl.isKeyPressed(.delete) and std.mem.eql(u8, record.value.owner_id, self.actor())) try self.edit(temp, "mandate_retire", .{ .id = &id, .expected_revision = revision });
        }
        return null;
    }
    pub fn draw(self: *const State, painter: *const Painter) void {
        if (!self.panel.visible) return;
        rl.drawRectangle(24, 155, rl.getScreenWidth() - 48, rl.getScreenHeight() - 195, .{ .r = 15, .g = 35, .b = 43, .a = 255 });
        var text: [1200:0]u8 = undefined;
        painter.draw(std.fmt.bufPrintZ(&text, "MANDATES / {s} / {s}", .{ self.actor(), if (self.panel.query.shared) "shared" else "personal" }) catch "Mandate", 44, 173, 25, .gold);
        painter.draw("Tab identity / S personal-shared / N create / Enter detail / R refresh / J close", 44, 212, 16, .sky_blue);
        painter.draw(self.message, 44, 240, 15, .light_gray);
        if (self.operation) |operation| {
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
        if (snapshot.record) |detail| {
            painter.draw(std.fmt.bufPrintZ(&text, "Captured complete {} / eligible {} / no dispatch authority", .{ detail.complete, detail.eligible }) catch "Captured status", 44, 303, 18, .gold);
            painter.draw("C consent / X revoke / Delete owner retire / PgUp-Down terms / Escape list", 44, 335, 16, .sky_blue);
            var offset: usize = 0;
            var line: usize = 0;
            while (offset < self.draft_len) {
                const shown = @import("relations.zig").preview(self.draft[offset..self.draft_len], 100);
                if (shown.len == 0) break;
                if (line / 8 == self.draft_page) painter.draw(std.fmt.bufPrintZ(&text, "{s}", .{shown}) catch "Term", 44, 369 + @as(i32, @intCast(line % 8)) * 24, 15, .ray_white);
                offset += shown.len;
                line += 1;
            }
            painter.draw(std.fmt.bufPrintZ(&text, "Full immutable terms / page {d}/{d}", .{ self.draft_page + 1, pages(self.draft[0..self.draft_len]) }) catch "Terms", 44, 565, 15, .sky_blue);
        } else {
            const first = self.panel.selection / 7 * 7;
            for (snapshot.entries[first..@min(first + 7, snapshot.entries.len)], first..) |entry, i| painter.draw(std.fmt.bufPrintZ(&text, "{s} {x} / {s} / {s} / rev {d} / complete {} eligible {}", .{ if (i == self.panel.selection) ">" else " ", entry.id, entry.owner, @tagName(entry.kind), entry.revision, entry.complete, entry.eligible }) catch "Mandate entry", 44, 309 + @as(i32, @intCast(i - first)) * 34, 16, if (i == self.panel.selection) .gold else .ray_white);
        }
    }
};
