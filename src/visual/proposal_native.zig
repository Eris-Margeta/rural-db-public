//! Connected Proposals controls. Service credentials and receipts remain in their owners.
const std = @import("std");
const rl = @import("native.zig");
const ui = @import("proposal_panel.zig");
const client = @import("../client/proposals.zig");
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
    projection: [128 * 1024]u8 = undefined,
    projection_len: usize = 0,
    projection_page: usize = 0,
    message: [:0]const u8 = "P Proposals / requires owner enable_proposals",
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
        self.message = std.fmt.bufPrintZ(&self.error_text, "Proposals: {s}; R refreshes", .{@errorName(err)}) catch "Proposals unavailable; R refreshes";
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
                    self.message = "Captured view; no authority inferred.";
                    try self.capture(a);
                }
            }
        }
        if (enabled and self.operation == null and rl.isKeyPressed(.p)) {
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
                const args = client.parseArguments(arena.allocator(), input.bytes()) catch |err| {
                    self.fail(err);
                    return null;
                };
                if (std.mem.eql(u8, operation, "plan_compare")) {
                    const q: client.Query = .{ .mode = .compare, .arguments = input.bytes() };
                    client.validateQuery(arena.allocator(), q) catch |err| {
                        self.fail(err);
                        return null;
                    };
                    try self.panel.setQuery(q);
                    self.operation = null;
                    self.dirty = true;
                    return null;
                }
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
        if (rl.isKeyPressed(.l) or rl.isKeyPressed(.t)) {
            try self.panel.setQuery(.{ .mode = if (rl.isKeyPressed(.t)) .tasks else .proposals });
            self.dirty = true;
            return null;
        }
        if (rl.isKeyPressed(.r)) {
            self.refresh();
            return null;
        }
        if (self.reading) return null;
        const snapshot = if (self.panel.snapshot) |*v| v else return null;
        const count = if (self.panel.query.mode == .proposals) snapshot.proposals.len else snapshot.tasks.len;
        if (rl.isKeyPressed(.down) and count > 0) {
            self.panel.selection = (self.panel.selection + 1) % count;
            try self.capture(a);
        }
        if (rl.isKeyPressed(.up) and count > 0) {
            self.panel.selection = (self.panel.selection + count - 1) % count;
            try self.capture(a);
        }
        if (rl.isKeyPressed(.page_down) and self.projection_page + 1 < pages(self.projection[0..self.projection_len])) self.projection_page += 1;
        if (rl.isKeyPressed(.page_up) and self.projection_page > 0) self.projection_page -= 1;
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const temp = arena.allocator();
        if (rl.isKeyPressed(.d)) {
            try self.edit(temp, "plan_compare", .{ .compass_id = "REPLACE_WITH_OWN_COMPASS_ID", .expected_compass_revision = "REPLACE_WITH_CURRENT_REVISION", .plans = .{ .{ .name = "Plan A", .cost = "Declared cost", .benefit = "Declared benefit", .unknown = "Unknown evidence" }, .{ .name = "Plan B", .cost = "Different cost", .benefit = "Different benefit", .unknown = "Different unknown" } } });
        } else if (rl.isKeyPressed(.n)) {
            var id: [16]u8 = undefined;
            try io.randomSecure(&id);
            try self.edit(temp, "proposal_prepare", .{ .id = std.fmt.bytesToHex(id, .lower)[0..], .mandate_id = "REPLACE_WITH_TASK_MANDATE_ID", .expected_mandate_revision = "REPLACE_WITH_CURRENT_REVISION", .title = "Proposed task", .rationale = "Explicit rationale" });
        } else if (self.panel.query.mode == .proposals and count > 0) {
            const entry = snapshot.proposals[self.panel.selection];
            const p = entry.record;
            const id = std.fmt.bytesToHex(p.id, .lower);
            const rev = try std.fmt.allocPrint(temp, "{d}", .{p.revision});
            if (p.status == .pending) {
                if (rl.isKeyPressed(.a) and !entry.quarantined) try self.edit(temp, "proposal_apply", .{ .id = &id, .expected_revision = rev }) else if (rl.isKeyPressed(.x)) try self.edit(temp, "proposal_cancel", .{ .id = &id, .expected_revision = rev }) else if (rl.isKeyPressed(.e) and entry.quarantined) try self.edit(temp, "proposal_reconcile", .{ .id = &id, .expected_revision = rev });
            }
        }
        return null;
    }
    pub fn draw(self: *const State, painter: *const Painter) void {
        if (!self.panel.visible) return;
        rl.drawRectangle(24, 155, rl.getScreenWidth() - 48, rl.getScreenHeight() - 195, .{ .r = 15, .g = 35, .b = 43, .a = 255 });
        var text: [1200:0]u8 = undefined;
        painter.draw(std.fmt.bufPrintZ(&text, "PROPOSALS / {s} / personal", .{self.actor()}) catch "Proposals", 44, 173, 25, .gold);
        painter.draw("Tab identity / L proposals / T tasks / D compare / N prepare / R refresh / P close", 44, 212, 16, .sky_blue);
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
        painter.draw("A apply / X cancel / E reconcile / arrows select / PgUp-Down full text", 44, 306, 16, .sky_blue);
        var offset: usize = 0;
        var line: usize = 0;
        while (offset < self.projection_len) {
            const shown = @import("relations.zig").preview(self.projection[offset..self.projection_len], 100);
            if (shown.len == 0) break;
            if (line / 8 == self.projection_page) painter.draw(std.fmt.bufPrintZ(&text, "{s}", .{shown}) catch "Text", 44, 345 + @as(i32, @intCast(line % 8)) * 25, 16, .ray_white);
            offset += shown.len;
            line += 1;
        }
        painter.draw(std.fmt.bufPrintZ(&text, "Captured {s} / page {d}/{d}", .{ @tagName(self.panel.query.mode), self.projection_page + 1, pages(self.projection[0..self.projection_len]) }) catch "Captured", 44, 561, 16, .gold);
    }
    fn capture(self: *State, a: A) !void {
        const snapshot = self.panel.snapshot orelse return;
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();
        const codec = @import("../intent/proposals.zig");
        const bytes = if (snapshot.comparison) |comparison| try std.json.Stringify.valueAlloc(aa, .{ .compass_id = std.fmt.bytesToHex(comparison.compass_id, .lower)[0..], .compass_revision = comparison.compass_revision, .summary = comparison.summary, .plans = comparison.plans }, .{}) else if (self.panel.query.mode == .proposals and snapshot.proposals.len > 0) blk: {
            const entry = snapshot.proposals[self.panel.selection];
            const value = try std.json.parseFromSliceLeaky(std.json.Value, aa, try codec.encodeProposal(aa, entry.record), .{});
            break :blk try std.json.Stringify.valueAlloc(aa, .{ .record = value, .quarantined = entry.quarantined }, .{});
        } else if (self.panel.query.mode == .tasks and snapshot.tasks.len > 0) blk: {
            const value = try std.json.parseFromSliceLeaky(std.json.Value, aa, try codec.encodeTask(aa, snapshot.tasks[self.panel.selection]), .{});
            break :blk try std.json.Stringify.valueAlloc(aa, value, .{});
        } else "No owned records";
        if (bytes.len > self.projection.len) return error.InputTooLarge;
        @memcpy(self.projection[0..bytes.len], bytes);
        self.projection_len = bytes.len;
        self.projection_page = 0;
    }
};
