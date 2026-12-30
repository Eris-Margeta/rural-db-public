//! Check the retained import decision against independent historical
//! enrollment and the transaction's prior prefix, including on recovery.
const std = @import("std");
const t = @import("transaction_types.zig");
const r = @import("transaction_records.zig");
const codec = @import("replica_codec.zig");
const check = @import("replica_check.zig");
const receipts = @import("receipt_log.zig");
const arena = @import("arena.zig");

const prefix = "\x00rural/import/1/";
const max_count = t.max_facts - 1;
const max_record = 17 * 1024;
const max_evidence = 256 + codec.head_len + max_count * (4 + max_record);
const head_end = 46 + codec.head_len;
const header = head_end + 32;

pub fn reserved(q: t.Commit) bool {
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return true;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return true;
    return false;
}

/// The embedding host supplies immutable, independently verified historical
/// tables and the log mapping. This is separate from permission to write now.
/// All returned bytes must stay valid for the duration of the operation.
pub const History = struct {
    context: ?*anyopaque = null,
    lookup: *const fn (?*anyopaque, Claim) ?Source,
};

pub const Claim = struct {
    scope: t.Scope,
    author: codec.Name,
    writer_epoch: u64,
    table_digest: t.Digest,
    proof: *const [codec.head_len]u8,
};

pub const Source = struct { local: codec.Name, table: check.InForce };

const Stored = struct { kind: u16, payload: t.Hash };
fn priorFact(state: anytype, stream: []const u8, sequence: u64) !Stored {
    var scratch: [1 + t.max_stream + 8]u8 = undefined;
    const k = r.factKey(&scratch, stream, sequence);
    const raw = try state.tree(.facts).get(state.a, k) orelse return error.Corrupt;
    defer state.a.free(raw);
    if (raw.len != 72 or std.mem.readInt(u16, raw[36..38], .little) != 1) return error.Corrupt;
    return .{ .kind = std.mem.readInt(u16, raw[34..36], .little), .payload = try r.valid(raw[38..72].*) };
}

fn position(blob: []const u8) !codec.Position {
    if (blob.len < header or !std.mem.eql(u8, blob[0..4], "RRI1")) return error.Corrupt;
    return codec.Position.decode(blob[4..46]) catch error.Corrupt;
}

/// Check the entire reduction rather than trusting a caller-declared
/// frontier. Earlier decisions have already passed this same validation.
pub fn validate(state: anytype, q: t.Commit) !void {
    if (!reserved(q)) return;
    const history = state.import_history orelse return error.AccessDenied;
    if (q.writes.len != 1 or q.expected.len != 1 or q.facts.len == 0 or
        q.pins.len != 0 or q.allocations.len != 0) return error.Corrupt;
    const mark = q.writes[0].key;
    const n = prefix.len;
    if (mark.len != n + 42 or !std.mem.startsWith(u8, mark, prefix) or mark[n] != 'a') return error.Corrupt;
    const author = codec.Name.decode(mark[n + 1 ..][0..33]) catch return error.Corrupt;
    const epoch = std.mem.readInt(u64, mark[n + 34 ..][0..8], .big);
    const data = prefix.* ++ "r".* ++ author.raw ++ r.seqKey(epoch);
    const decision = q.facts[0];
    const expected = q.expected[0];
    if (epoch == 0 or !std.mem.eql(u8, mark, expected.key) or !std.mem.eql(u8, mark, decision.stream) or
        decision.sequence == 0 or decision.sequence - 1 != expected.generation or decision.schema != 1 or
        !std.meta.eql(decision.payload, q.reply) or !std.meta.eql(q.writes[0].address, @as(?t.Hash, q.reply))) return error.Corrupt;

    var previous = codec.Position.empty;
    if (expected.generation != 0) {
        const last = try priorFact(state, mark, expected.generation);
        if (last.kind != 1 or !std.meta.eql(last.payload, expected.address orelse return error.Corrupt)) return error.Corrupt;
        const old = try r.object(state.data, state.a, last.payload, max_evidence);
        defer state.a.free(old);
        previous = try position(old);
    } else if (expected.address != null) return error.Corrupt;
    const frontier = try state.get(r.Frontier, .streams, &data) orelse r.Frontier{};
    if (frontier.sequence != previous.seq) return error.Corrupt;

    const blob = try r.object(state.data, state.a, q.reply, max_evidence);
    defer state.a.free(blob);
    const recorded = try position(blob);
    const claim: Claim = .{
        .scope = q.scope,
        .author = author,
        .writer_epoch = epoch,
        .table_digest = blob[head_end..header].*,
        .proof = blob[46..head_end],
    };
    const source = history.lookup(history.context, claim) orelse return error.AccessDenied;
    const stamp = check.TableStamp.fromTable(source.table);
    if (!std.meta.eql(stamp.digest, claim.table_digest) or !std.meta.eql(source.table.table.storeId(), q.scope.store_id))
        return error.AccessDenied;
    for ([_]codec.Name{ author, source.local }) |name| {
        const member = source.table.find(name) orelse return error.AccessDenied;
        if (member.closing != null) return error.AccessDenied;
    }

    var rows: [max_count]receipts.Receipt = undefined;
    var addresses: [max_count]t.Hash = undefined;
    var count: usize = 0;
    var rest = blob[header..];
    while (rest.len > 0) {
        if (count == rows.len or rest.len < 4) return error.Corrupt;
        const len = std.mem.readInt(u32, rest[0..4], .little);
        rest = rest[4..];
        if (len > max_record or len > rest.len) return error.Corrupt;
        const record = try receipts.decode(rest[0..len]);
        if (record.consumed != len) return error.Corrupt;
        try @import("receipt_canonical.zig").validate(record.receipt.body);
        rows[count] = record.receipt;
        addresses[count] = arena.blake3Multihash(rest[0..len]);
        count += 1;
        rest = rest[len..];
    }
    if (count == 0 or rows[0].seq == 0 or rows[0].seq > previous.seq + 1) return error.Corrupt;
    const first = rows[0];
    const checked = try check.checkSlice(q.scope.store_id, source.local, author, source.table, .{ .head = .{ .bytes = claim.proof } }, rows[0..count], .{ .end = .{ .seq = first.seq - 1, .hash = first.prev } });
    const overlap: usize = @intCast(@min(count, previous.seq + 1 - first.seq));
    var divergent = overlap == 0 and !std.meta.eql(first.prev, previous.hash);
    for (rows[0..overlap], 0..) |row, i| {
        const saved = try priorFact(state, &data, row.seq);
        if (saved.kind != 1) return error.Corrupt;
        if (!std.meta.eql(saved.payload, addresses[i])) divergent = true;
    }
    if (divergent) {
        if (decision.kind != 2 or q.facts.len != 1 or !recorded.eql(previous)) return error.Corrupt;
        return;
    }
    if (decision.kind != 1 or overlap == count or !recorded.eql(checked.end) or
        q.facts.len != count - overlap + 1) return error.Corrupt;
    for (q.facts[1..], overlap..) |f, i| {
        if (!std.mem.eql(u8, f.stream, &data) or f.kind != 1 or f.schema != 1 or
            f.sequence != rows[i].seq or !std.meta.eql(f.payload, addresses[i])) return error.Corrupt;
    }
}
