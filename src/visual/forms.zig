//! Schema-driven editor descriptors. Renderers receive only these neutral
//! controls and never need collection-specific components.
const schema = @import("../model/schema.zig");

pub const Editor = enum { text, integer, toggle, structured, plain, disabled };
pub const FieldRole = enum { label, title, description, quantity, flag, unknown };

pub const FieldSpec = struct {
    field: schema.Field,
    role: FieldRole = .unknown,
    critical: bool = false,
};

pub const Control = struct {
    name: []const u8,
    editor: Editor,
    required: bool,
    nullable: bool,
    writable: bool,
    reason: ?[]const u8 = null,
};

/// Maps declared primitive semantics to a portable editor. Unknown noncritical
/// fields remain editable as plain JSON/text; critical unknown semantics fail
/// closed with an explanation.
pub fn compose(spec: FieldSpec) Control {
    const editor: Editor = switch (spec.field.primitive) {
        .string => switch (spec.role) {
            .label, .title, .description, .unknown => .text,
            else => .plain,
        },
        .integer => .integer,
        .boolean => .toggle,
        .object, .array => .structured,
    };
    if (spec.role == .unknown and spec.critical) return .{
        .name = spec.field.name,
        .editor = .disabled,
        .required = spec.field.required,
        .nullable = spec.field.nullable,
        .writable = false,
        .reason = "unsupported critical semantic role",
    };
    return .{ .name = spec.field.name, .editor = editor, .required = spec.field.required, .nullable = spec.field.nullable, .writable = true };
}

test "new schema fields compose without collection UI" {
    const control = compose(.{ .field = .{ .name = "deadline", .primitive = .string }, .role = .unknown });
    try @import("std").testing.expectEqual(Editor.text, control.editor);
    try @import("std").testing.expect(control.writable);
}

/// Use the catalog's shared semantic descriptor rather than a UI-only override.
pub fn fromField(field: schema.Field) Control {
    const role: FieldRole = if (field.semantic) |semantic| @import("std").meta.stringToEnum(FieldRole, semantic.role) orelse .unknown else .unknown;
    return compose(.{ .field = field, .role = role, .critical = if (field.semantic) |semantic| semantic.critical else false });
}
