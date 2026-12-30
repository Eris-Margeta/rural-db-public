const std = @import("std");
const rural = @import("rural");

const element: rural.document_schema.Field = .{ .name = "element", .primitive = .string, .nullable = true };

fn definition(field: *const rural.document_schema.Field) rural.document_schema.Definition {
    return .{ .id = "arrayitem", .version = 1, .fields = field[0..1] };
}

fn probe() rural.query_plan.Predicate {
    return .{ .array_contains = .{ .field = "labels", .value = .{ .string = "x" } } };
}

fn labels(max_len: ?usize) rural.document_schema.Field {
    return .{ .name = "labels", .primitive = .array, .nullable = true, .max_len = max_len, .array_element = &element };
}

test "arrayField refuses a null array max_len" {
    const field = labels(null);
    const defined = definition(&field);
    try rural.document_schema.validateDefinition(defined);
    const member = probe();
    try std.testing.expectError(error.UnsupportedArraySemantics, rural.query_plan.arrayField(member.array_contains, &defined));
}

test "arrayField refuses array max_len 17" {
    const field = labels(17);
    const defined = definition(&field);
    try rural.document_schema.validateDefinition(defined);
    const member = probe();
    try std.testing.expectError(error.UnsupportedArraySemantics, rural.query_plan.arrayField(member.array_contains, &defined));
}

test "arrayField admits array max_len 16" {
    const field = labels(16);
    const defined = definition(&field);
    try rural.document_schema.validateDefinition(defined);
    const member = probe();
    const admitted = try rural.query_plan.arrayField(member.array_contains, &defined);
    try std.testing.expectEqual(&field, admitted);
    try std.testing.expectEqualStrings("labels", admitted.name);
    try std.testing.expect(admitted.primitive == .array);
    try std.testing.expectEqual(@as(?usize, 16), admitted.max_len);
    try std.testing.expectEqualStrings("element", admitted.array_element.?.name);
    try std.testing.expect(admitted.array_element.?.primitive == .string);
}
