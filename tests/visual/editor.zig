const std = @import("std");
const editor = @import("rural").visual_editor;
const definition = "{\"format\":\"3\",\"id\":\"custom\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true},{\"name\":\"count\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"flag\",\"primitive\":\"boolean\"},{\"name\":\"details\",\"primitive\":\"object\",\"nullable\":true}]}";
fn set(draft: *editor.Editor, i: usize, text: []const u8) !void {
    draft.fields[i].text.clear();
    try std.testing.expect(try draft.fields[i].text.insert(text));
    draft.fields[i].presence = .value;
}
fn lifecycle(a: std.mem.Allocator) !void {
    var draft = try editor.Editor.init(a, definition, null);
    defer draft.deinit();
    try set(&draft, 0, "Čarolija");
    try set(&draft, 1, "9007199254740993");
    try set(&draft, 2, "true");
    try set(&draft, 3, "{\"keep\":42}");
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const values = try draft.values(arena.allocator());
    try std.testing.expectEqualStrings("9007199254740993", values.body_or_set.object.get("count").?.number_string);
    try std.testing.expect(values.body_or_set.object.get("flag").?.bool);
    var edit = try editor.Editor.init(a, definition, values.body_or_set);
    defer edit.deinit();
    try set(&edit, 0, "Changed");
    const patch = try edit.values(arena.allocator());
    try std.testing.expectEqual(@as(usize, 1), patch.body_or_set.object.count());
    try std.testing.expect(patch.body_or_set.object.get("details") == null);
    edit.fields[3].presence = .null_value;
    const nullable = try edit.values(arena.allocator());
    try std.testing.expect(nullable.body_or_set.object.get("details").? == .null);
    edit.fields[3].presence = .absent;
    const absent = try edit.values(arena.allocator());
    try std.testing.expectEqualStrings("details", absent.unset[0]);
}
test "typed create preserves exact integer and dirty patch preserves untouched structured fields with OOM rollback" {
    try lifecycle(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, lifecycle, .{});
}
test "required nullable and malformed primitive states remain distinct" {
    var draft = try editor.Editor.init(std.testing.allocator, definition, null);
    defer draft.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.MissingRequired, draft.values(arena.allocator()));
    try set(&draft, 0, "Title");
    try set(&draft, 1, "1.5");
    try std.testing.expectError(error.TypeMismatch, draft.values(arena.allocator()));
    try set(&draft, 1, "12");
    try set(&draft, 2, "\"true\"");
    try std.testing.expectError(error.TypeMismatch, draft.values(arena.allocator()));
    draft.fields[2].presence = .null_value;
    try std.testing.expectError(error.NullNotAllowed, draft.values(arena.allocator()));
}
test "critical unknown semantics deny every editor while optional future semantics remain editable" {
    const critical = "{\"format\":\"3\",\"id\":\"opaque\",\"version\":\"1\",\"fields\":[{\"name\":\"x\",\"primitive\":\"string\",\"semantic\":{\"role\":\"future\",\"critical\":true}}]}";
    try std.testing.expectError(error.UnsupportedCriticalSemantics, editor.Editor.init(std.testing.allocator, critical, null));
    var draft = try editor.Editor.init(std.testing.allocator, "{\"format\":\"3\",\"id\":\"opaque\",\"version\":\"1\",\"fields\":[{\"name\":\"x\",\"primitive\":\"string\",\"semantic\":{\"role\":\"future\",\"critical\":false}}]}", null);
    defer draft.deinit();
    try std.testing.expect(draft.fields[0].control.writable);
}
test "unchanged edit refuses submission and field bound never truncates" {
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"title\":\"Keep\",\"count\":12}", .{});
    defer parsed.deinit();
    var draft = try editor.Editor.init(std.testing.allocator, definition, parsed.value);
    defer draft.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.NoChanges, draft.values(arena.allocator()));
    const before = draft.fields[0].text.len;
    try std.testing.expect(!(try draft.fields[0].text.insert("x" ** 4097)));
    try std.testing.expectEqual(before, draft.fields[0].text.len);
    try set(&draft, 3, "{\"x\":1,\"x\":2}");
    try std.testing.expectError(error.DuplicateField, draft.values(arena.allocator()));
}
test "pasted schema depth and duplicate keys are rejected before generic allocation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.TooDeep, editor.parseDefinition(arena.allocator(), "[" ** 17 ++ "0" ++ "]" ** 17));
    try std.testing.expectError(error.DuplicateField, editor.parseDefinition(arena.allocator(), "{\"id\":\"x\",\"id\":\"y\"}"));
}
