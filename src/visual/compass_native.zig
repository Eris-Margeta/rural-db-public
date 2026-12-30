//! Connected Compass controls. Service credentials and receipts remain in their owners.
const std = @import("std");
const rl = @import("native.zig");
const ui = @import("compass_panel.zig");
const client = @import("../client/compass.zig");
const mutation = @import("../client/mutation.zig");
const records = @import("../intent/records.zig");
const domain = @import("../intent/compass.zig");
const Input = @import("input.zig").Buffer;
const Painter = @import("font.zig").Painter;
const A = std.mem.Allocator;
pub const State = struct {
    panel: ui.Panel = .{},
    worker: ui.Worker,
    dirty: bool = false,
    reading: bool = false,
    priority: usize = 0,
    operation: ?[]const u8 = null,
    draft: [64 * 1024]u8 = undefined,
    draft_len: usize = 0,
    draft_page: usize = 0,
    message: [:0]const u8 = "U Compass / requires owner enable_intent and service restart",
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
        self.message = std.fmt.bufPrintZ(&self.error_text, "Compass: {s}; R refreshes", .{@errorName(err)}) catch "Compass unavailable; R refreshes";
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
                if (self.panel.adopt(&completion)) self.message = "Captured Compass view. R refreshes; writes require current revision.";
            }
        }
        if (enabled and self.operation == null and rl.isKeyPressed(.u)) {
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
                self.operation = null;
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
            self.priority = 0;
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
                self.priority = 0;
                self.dirty = true;
                return null;
            }
        }
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const temp = arena.allocator();
        if (rl.isKeyPressed(.n) and !self.panel.query.shared) {
            var c = try domain.Compass.init(self.actor(), "shared-project");
            try c.addPriority(.{ .name = "care", .definition = "What matters to me", .desired_outcome = "Time to rest", .preferred_tradeoff = "Choose deliberately", .hard_boundary = "Explicit consent", .value = .unmeasured });
            c.revision = 1;
            var id: [16]u8 = undefined;
            try io.randomSecure(&id);
            const value = try std.json.parseFromSliceLeaky(std.json.Value, temp, try records.encodeCompass(temp, .{ .id = id, .value = c }), .{ .parse_numbers = false });
            try self.edit(temp, "compass_create", .{ .record = value });
        } else if (snapshot.record) |record| {
            if (self.panel.query.shared or !std.mem.eql(u8, record.value.owner_id, self.actor())) return null;
            const c = record.value;
            if (rl.isKeyPressed(.right) and c.priority_count > 0) self.priority = (self.priority + 1) % c.priority_count;
            if (rl.isKeyPressed(.left) and c.priority_count > 0) self.priority = (self.priority + c.priority_count - 1) % c.priority_count;
            const id = std.fmt.bytesToHex(record.id, .lower);
            const revision = try std.fmt.allocPrint(temp, "{d}", .{c.revision});
            if (rl.isKeyPressed(.d)) try self.edit(temp, "compass_set_disclosure", .{ .id = &id, .expected_revision = revision, .disclosure = if (c.disclosure == .private) "shared_fragment" else "private" }) else if (rl.isKeyPressed(.p)) try self.edit(temp, "compass_set_state", .{ .id = &id, .expected_revision = revision, .state = if (c.state == .active) "paused" else "active" }) else if (c.priority_count > 0 and rl.isKeyPressed(.delete)) try self.edit(temp, "priority_retire", .{ .id = &id, .expected_revision = revision, .name = c.priorities[self.priority].name }) else if (c.priority_count > 0 and rl.isKeyPressed(.e)) {
                const raw = try records.encodeCompass(temp, record);
                const value = try std.json.parseFromSliceLeaky(std.json.Value, temp, raw, .{ .parse_numbers = false });
                try self.edit(temp, "priority_replace", .{ .id = &id, .expected_revision = revision, .name = c.priorities[self.priority].name, .priority = value.object.get("priorities").?.array.items[self.priority] });
            }
        }
        return null;
    }
    pub fn draw(self: *const State, painter: *const Painter) void {
        if (!self.panel.visible) return;
        rl.drawRectangle(24, 155, rl.getScreenWidth() - 48, rl.getScreenHeight() - 195, .{ .r = 15, .g = 35, .b = 43, .a = 255 });
        var text: [1200:0]u8 = undefined;
        painter.draw(std.fmt.bufPrintZ(&text, "COMPASS / {s} / {s}", .{ self.actor(), if (self.panel.query.shared) "shared" else "personal" }) catch "Compass", 44, 173, 25, .gold);
        painter.draw("Tab identity / S personal-shared / N create / Enter detail / R refresh / U close", 44, 212, 16, .sky_blue);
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
        painter.draw(std.fmt.bufPrintZ(&text, "main head {d} / observed {d}", .{ snapshot.stamp.snapshot, snapshot.stamp.coverage_position }) catch "View", 44, 272, 15, .light_gray);
        if (snapshot.record) |record| {
            const c = record.value;
            painter.draw(std.fmt.bufPrintZ(&text, "{s} / revision {d} / {s} / {s}", .{ c.context, c.revision, @tagName(c.state), @tagName(c.disclosure) }) catch "Record", 44, 303, 20, .ray_white);
            painter.draw("Left/right priority / E edit / Delete retire / D disclosure / P pause / Escape list", 44, 340, 16, .sky_blue);
            if (c.priority_count > 0) {
                const p = c.priorities[@min(self.priority, c.priority_count - 1)];
                painter.draw(std.fmt.bufPrintZ(&text, "{s}{s}: {s}", .{ p.name, if (p.retired) " [retired]" else "", p.definition }) catch "Priority", 44, 380, 18, .gold);
                painter.draw(std.fmt.bufPrintZ(&text, "Outcome: {s}", .{p.desired_outcome}) catch "Outcome", 44, 412, 16, .ray_white);
                painter.draw(std.fmt.bufPrintZ(&text, "Boundary: {s}", .{p.hard_boundary}) catch "Boundary", 44, 442, 16, .ray_white);
                const label = switch (p.value) {
                    .unmeasured => "unmeasured",
                    .qualitative => |v| v,
                    .quantitative => "quantitative (exact value retained in edit)",
                };
                painter.draw(std.fmt.bufPrintZ(&text, "Value: {s}", .{label}) catch "Value", 44, 472, 16, .ray_white);
            }
        } else {
            const first = self.panel.selection / 7 * 7;
            for (snapshot.entries[first..@min(first + 7, snapshot.entries.len)], first..) |entry, i| painter.draw(std.fmt.bufPrintZ(&text, "{s} {x} / {s} / rev {d} / {s}", .{ if (i == self.panel.selection) ">" else " ", entry.id, entry.context, entry.revision, @tagName(entry.disclosure) }) catch "Compass entry", 44, 309 + @as(i32, @intCast(i - first)) * 34, 16, if (i == self.panel.selection) .gold else .ray_white);
        }
    }
};
