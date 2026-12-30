//! Shared-recipe embedded trace for PF11 differential proof. No listener.
//! Prints one JSON line with title, committed/replay heads, and request_id.
const std = @import("std");
const rural = @import("rural");
const embedded = rural.embedded;
const state = rural.state_engine;
const documents = rural.documents;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 8 * 1024 * 1024 } };
const definition: rural.document_schema.Definition = .{
    .id = "note",
    .version = 1,
    .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .max_len = 40 }},
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.Usage;
    try embedded.checkVersion(embedded.api_major, embedded.api_minor);
    var parent = try std.Io.Dir.cwd().openDir(io, args[1], .{ .follow_symlinks = false });
    defer parent.close(io);
    var diagnostic: embedded.Diagnostic = .{};
    var slot: embedded.Handle = undefined;
    try embedded.open(&slot, allocator, io, parent, args[2], options, embedded.api_major, embedded.api_minor, &diagnostic);
    defer embedded.close(&slot);

    var first = write(0x22, 0, "{\"title\":\"parity\"}");
    first.logical_request_hash = .{0x22} ** 32;
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, first, &created);
    const created_receipt = switch (created) {
        .committed, .replayed => |receipt| receipt,
        .rejected => |failure| {
            std.debug.print("rejected category={s} op={s} name={s}\n", .{
                @tagName(failure.category),
                @tagName(failure.operation),
                failure.diagnostic.static_name orelse "?",
            });
            return error.Mutation;
        },
        .unknown => |u| {
            std.debug.print("unknown category={s} name={s}\n", .{
                @tagName(u.failure.category),
                u.failure.diagnostic.static_name orelse "?",
            });
            return error.Mutation;
        },
    };

    var got: embedded.Read(?[]u8) = undefined;
    embedded.get(&slot, 1, "notes", "diff-1", &got);
    const body = switch (got) {
        .success => |value| value orelse return error.Missing,
        .failure => return error.Get,
    };
    defer allocator.free(body);
    if (std.mem.indexOf(u8, body, "\"title\":\"parity\"") == null) return error.Title;

    var again = write(0x22, 0, "{\"title\":\"parity\"}");
    again.logical_request_hash = .{0x22} ** 32;
    var replayed: embedded.Mutation = undefined;
    embedded.create(&slot, again, &replayed);
    const replay_receipt = try requireReceipt(replayed);
    if (replay_receipt.head != created_receipt.head) return error.ReplayHead;
    if (!std.mem.eql(u8, &replay_receipt.request_id, &created_receipt.request_id)) return error.ReplayId;

    var output: [256]u8 = undefined;
    const line = try std.fmt.bufPrint(&output,
        "{{\"path\":\"embedded\",\"committed_head\":{d},\"replay_head\":{d},\"title\":\"parity\",\"request_id\":\"{s}\",\"replayed\":true}}\n",
        .{ created_receipt.head, replay_receipt.head, "22222222222222222222222222222222" },
    );
    try std.Io.File.stdout().writeStreamingAll(io, line);
    embedded.drain(&slot);
}

fn requireReceipt(mutation: embedded.Mutation) !state.Receipt {
    return switch (mutation) {
        .committed, .replayed => |receipt| receipt,
        else => error.Mutation,
    };
}

fn write(id: u8, head: u64, body: []const u8) documents.Write {
    return .{
        .request_id = .{id} ** 16,
        .branch_id = 1,
        .expected_head = head,
        .collection = "notes",
        .id = "diff-1",
        .schema = definition,
        .owner_id = "owner",
        .scope_id = "local",
        .body_json = body,
    };
}
