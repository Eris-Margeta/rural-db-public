//! RU-09 transactional inbox for one live, signed RU-07 author. The host
//! assigns the authenticated log to a single tenant and epoch. Legacy head
//! bytes alone do not authorize any cross-tenant or cross-epoch transfer.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const r = @import("transaction_records.zig");
const codec = @import("replica_codec.zig");
const check = @import("replica_check.zig");
const receipts = @import("receipt_log.zig");
const arena = @import("arena.zig");

const prefix = "\x00rural/import/1/";
const Key = [prefix.len + 1 + 33 + 8]u8;
const max_records = t.max_facts - 1;
const max_record = 17 * 1024;
const max_evidence = 256 + codec.head_len + max_records * (4 + max_record);
const evidence_head_at = 4 + 42;
const evidence_rows_at = evidence_head_at + codec.head_len + @sizeOf(t.Digest);

var registrar_token: u8 = 0;
pub fn registered(token: ?*const anyopaque) bool {
    return token == @as(?*const anyopaque, &registrar_token);
}

pub const Binding = struct {
    scope: t.Scope,
    local: codec.Name,
    author: codec.Name,
    writer_epoch: u64,
    table: check.TableStamp,
};

/// Pinned membership and an independent mapping authority are mandatory.
/// Both callbacks run under the transaction mutex on Commit and Resolve.
/// They must be local, nonblocking and non-reentrant.
pub const Authority = struct {
    context: *anyopaque,
    current: *const fn (*anyopaque, Binding) bool,
    /// Confirm independent evidence that this exact signed statement belongs
    /// to the binding's tenant, domain and writer epoch. The legacy head
    /// authenticates store and node only. A matching self-description is not
    /// evidence of scope. Retained replies can refer to an earlier author key.
    headCurrent: *const fn (*anyopaque, Binding, *const [codec.head_len]u8) bool,
};

pub const Cut = struct {
    revision: u64 = 0,
    evidence: ?t.Hash = null,
    end: codec.Position = .empty,
    fenced: bool = false,
};
pub const Decision = union(enum) {
    missing: u64,
    duplicate: codec.Position,
    published: tx.Result,
    quarantined: tx.Result,

    pub fn deinit(self: Decision, a: std.mem.Allocator) void {
        switch (self) {
            .published, .quarantined => |result| result.deinit(a),
            else => {},
        }
    }
};

pub const Import = struct {
    store: *tx.Store,
    access: tx.Access,
    binding: Binding,
    table: check.InForce,
    authority: Authority,

    fn allowed(self: Import) bool {
        return self.access.maintain and self.access.read and self.access.write and
            self.binding.writer_epoch != 0 and self.binding.scope.eql(self.access.scope) and
            std.meta.eql(self.binding.table, check.TableStamp.fromTable(self.table)) and
            std.meta.eql(self.table.table.storeId(), self.binding.scope.store_id) and
            self.authority.current(self.authority.context, self.binding);
    }

    fn key(self: Import, tag: u8) Key {
        return prefix.* ++ [1]u8{tag} ++ self.binding.author.raw ++ r.seqKey(self.binding.writer_epoch);
    }

    fn decisionAt(self: Import, revision: u64, hash: t.Hash) !Cut {
        if (revision == 0) return error.InvalidCut;
        const stream = self.key('a');
        const row = try self.store.fact(self.access, &stream, revision) orelse return error.InvalidCut;
        if (!std.meta.eql(row.payload, hash) or row.schema != 1 or (row.kind != 1 and row.kind != 2)) return error.InvalidCut;
        const bytes = try self.store.factPayload(self.access, &stream, revision, max_evidence);
        defer self.store.a.free(bytes);
        if (bytes.len < evidence_rows_at or !std.mem.eql(u8, bytes[0..4], "RRI1")) return error.Corrupt;
        const end = codec.Position.decode(bytes[4..46]) catch return error.Corrupt;
        return .{ .revision = revision, .evidence = hash, .end = end, .fenced = row.kind == 2 };
    }

    /// The signed receipt frontier is separate from application content.
    /// No receipt makes a claim about possession of the objects it names.
    pub fn current(self: Import) !Cut {
        if (!self.allowed()) return error.AccessDenied;
        const at = try self.store.describe(self.access, .{ .scope = self.access.scope });
        const name = self.key('a');
        const page = try self.store.readAt(self.access, .{ .scope = self.access.scope, .generation = at.generation, .keys = &.{&name}, .credit = 512 });
        defer page.deinit(self.store.a);
        if (page.entries.len != 1) return error.Corrupt;
        const row = page.entries[0].value;
        if (row.generation == 0) return .{};
        return self.decisionAt(row.generation, row.address orelse return error.Corrupt);
    }

    /// Validate a retained cut before requesting more data. A historical
    /// cut may be used for exact replay. A stale mutation still fails CAS.
    pub fn authorizeCut(self: Import, cut: Cut) !void {
        if (!self.allowed()) return error.AccessDenied;
        try self.verifyCut(cut);
    }

    fn verifyCut(self: Import, cut: Cut) !void {
        const original = if (cut.evidence) |h| try self.decisionAt(cut.revision, h) else Cut{};
        if (!std.meta.eql(cut, original)) return error.InvalidCut;
        if (cut.fenced) return error.WriterFenced;
    }

    fn evidence(self: Import, frontier: codec.Position, proof: []const u8, rows: []const receipts.Receipt) !t.Hash {
        // Preserve the entire alternative proof on conflict. Never replace
        // the earlier evidence. Bind retransmission identity to all rows,
        // including the part of the transfer overlapping our prefix.
        var buf: std.ArrayList(u8) = .empty;
        const a = self.store.a;
        defer buf.deinit(a);
        try buf.appendSlice(a, "RRI1");
        try buf.appendSlice(a, &try frontier.encode());
        try buf.appendSlice(a, proof);
        try buf.appendSlice(a, &self.binding.table.digest);
        for (rows) |row| {
            const raw = try receipts.encode(a, row);
            defer a.free(raw);
            const len = try buf.addManyAsSlice(a, 4);
            std.mem.writeInt(u32, len[0..4], @intCast(raw.len), .little);
            try buf.appendSlice(a, raw);
        }
        if (buf.items.len > max_evidence) return error.RequestTooLarge;
        return self.store.stage(self.access, buf.items);
    }

    const Recorded = struct { address: t.Hash, conflict: bool };

    /// Match the exact offered transfer against the immutable successor of
    /// the supplied cut. Its evidence retains the policy under which it was
    /// admitted, so current enrollment changes do not rename a saved result.
    fn recorded(self: Import, cut: Cut, proof: *const [codec.head_len]u8, rows: []const receipts.Receipt) !?Recorded {
        const mark = self.key('a');
        const revision = try std.math.add(u64, cut.revision, 1);
        const fact = try self.store.fact(self.access, &mark, revision) orelse return null;
        if (fact.schema != 1 or (fact.kind != 1 and fact.kind != 2)) return error.Corrupt;
        const bytes = try self.store.factPayload(self.access, &mark, revision, max_evidence);
        defer self.store.a.free(bytes);
        if (bytes.len < evidence_rows_at or !std.mem.eql(u8, bytes[0..4], "RRI1")) return error.Corrupt;
        if (!std.mem.eql(u8, bytes[evidence_head_at..][0..codec.head_len], proof)) return null;
        const accepted_head = codec.Head.decode(proof) catch return error.Corrupt;
        const conflict = fact.kind == 2;
        const prior_end = codec.Position.decode(bytes[4..evidence_head_at]) catch return error.Corrupt;
        if (!prior_end.eql(if (conflict) cut.end else accepted_head.at)) return error.Corrupt;

        var saved = bytes[evidence_rows_at..];
        for (rows) |row| {
            if (saved.len == 0) return null;
            if (saved.len < 4) return error.Corrupt;
            const len = std.mem.readInt(u32, saved[0..4], .little);
            saved = saved[4..];
            if (len > max_record or len > saved.len) return error.Corrupt;
            if (len != receipts.encodedLen(row)) return null;
            const raw = try receipts.encode(self.store.a, row);
            defer self.store.a.free(raw);
            if (!std.mem.eql(u8, raw, saved[0..len])) return null;
            saved = saved[len..];
        }
        if (saved.len != 0) return null;
        return .{ .address = fact.payload, .conflict = conflict };
    }

    const Guard = struct {
        host: Import,
        proof: *const [codec.head_len]u8,
        fn checkCommit(ctx: *anyopaque, id: t.Id, request: t.Request) bool {
            const self: *Guard = @ptrCast(@alignCast(ctx));
            if (!self.host.allowed() or !self.host.authority.headCurrent(self.host.authority.context, self.host.binding, self.proof)) return false;
            if (self.host.access.policy) |p| return p.allow(p.context, id, request);
            return true;
        }
    };

    /// Retain the original Cut, serial and exact transfer until confirmed.
    /// Retries rebuild the same Commit, even after newer rows have landed.
    /// Serialize imports per author. The CAS also rejects a stale concurrent
    /// publication. A gap or duplicate does not consume a client serial.
    pub fn receive(self: Import, cut: Cut, serial: u64, proof: []const u8, rows: []const receipts.Receipt) !Decision {
        if (!self.allowed()) return error.AccessDenied;
        if (serial == 0 or proof.len != codec.head_len or rows.len == 0 or rows.len > max_records) return error.Malformed;
        const signed_head = proof[0..codec.head_len];
        try self.verifyCut(cut);
        const author = self.binding.author;
        if (author.eql(self.binding.local)) return error.OwnLog;
        const member = self.table.find(author) orelse return error.NodeNotEnrolled;
        if (member.closing != null) return error.NodeRetired;
        const local = self.table.find(self.binding.local) orelse return error.NodeNotEnrolled;
        if (local.closing != null) return error.NodeRetired;
        if (rows[0].seq == 0) return error.ChainBroken;
        for (rows) |row| {
            if (row.kind.len > 32 or row.at.len > 20 or row.body.len > 16384) return error.InvalidRecord;
            try @import("receipt_canonical.zig").validate(row.body);
        }
        if (!self.authority.headCurrent(self.authority.context, self.binding, signed_head)) return error.AccessDenied;
        const first = rows[0];
        const next = cut.end.seq + 1;

        if (first.seq <= next) if (try self.recorded(cut, signed_head, rows)) |saved| {
            const overlap: usize = @intCast(@min(rows.len, next - first.seq));
            if (!saved.conflict and overlap == rows.len) return error.Corrupt;
            return self.finish(cut, serial, signed_head, rows[overlap..], saved, true);
        };

        // Verify the complete offered chain and the author's signature before
        // interpreting *any* disagreement as evidence against the writer.
        const accepted = try check.checkSlice(self.access.scope.store_id, self.binding.local, author, self.table, .{ .head = .{ .bytes = proof } }, rows, .{ .end = .{ .seq = first.seq - 1, .hash = first.prev } });
        // Every transfer that missed the exact recorded replay path must use
        // the next available serial, even if it only produces a hint.
        try self.store.checkUnusedSerial(self.access, serial);
        if (first.seq > next) {
            if (!std.meta.eql(cut, try self.current())) return error.StaleCut;
            return .{ .missing = next };
        }
        const data = self.key('r');
        var conflict = first.seq == next and !std.meta.eql(first.prev, cut.end.hash);
        const overlap: usize = @intCast(@min(rows.len, next - first.seq));
        for (rows[0..overlap]) |row| {
            const existing = try self.store.factPayload(self.access, &data, row.seq, max_record);
            defer self.store.a.free(existing);
            const offered = try receipts.encode(self.store.a, row);
            defer self.store.a.free(offered);
            if (!std.mem.eql(u8, existing, offered)) conflict = true;
        }
        if (!conflict and overlap == rows.len) {
            if (!std.meta.eql(cut, try self.current())) return error.StaleCut;
            return .{ .duplicate = cut.end };
        }
        const frontier = if (conflict) cut.end else accepted.end;
        const address = try self.evidence(frontier, proof, rows);
        return self.finish(cut, serial, signed_head, rows[overlap..], .{ .address = address, .conflict = conflict }, false);
    }

    fn finish(self: Import, cut: Cut, serial: u64, proof: *const [codec.head_len]u8, suffix: []const receipts.Receipt, decision: Recorded, replay_only: bool) !Decision {
        const mark = self.key('a');
        const data = self.key('r');
        var facts: [t.max_facts]t.Fact = undefined;
        facts[0] = .{ .stream = &mark, .sequence = try std.math.add(u64, cut.revision, 1), .kind = if (decision.conflict) 2 else 1, .schema = 1, .payload = decision.address };
        var used: usize = 1;
        if (!decision.conflict) for (suffix) |row| {
            const raw = try receipts.encode(self.store.a, row);
            defer self.store.a.free(raw);
            const hash = if (replay_only) arena.blake3Multihash(raw) else try self.store.stage(self.access, raw);
            facts[used] = .{ .stream = &data, .sequence = row.seq, .kind = 1, .schema = 1, .payload = hash };
            used += 1;
        };
        var guard: Guard = .{ .host = self, .proof = proof };
        var caller = self.access;
        caller.policy = .{ .context = &guard, .allow = Guard.checkCommit };
        caller.registrar = &registrar_token;
        const request: t.Commit = .{
            .scope = caller.scope,
            .client = caller.client,
            .epoch = caller.epoch,
            .serial = serial,
            .expected = &.{.{ .key = &mark, .generation = cut.revision, .address = cut.evidence }},
            .writes = &.{.{ .key = &mark, .address = decision.address }},
            .facts = facts[0..used],
            .reply = decision.address,
        };
        // An exact repeat is checked before the compare. A different or
        // unused serial cannot use historical proof for a new publication:
        // the immutable successor found by `recorded` makes this cut stale.
        const result = try self.store.commit(caller, request);
        return if (decision.conflict) .{ .quarantined = result } else .{ .published = result };
    }
};

/// A trusted, local profile resolves the signed application's dependencies.
/// Unknown syntax is never implicit evidence of an empty dependency set.
/// Keep the classifier fixed for the lifetime of a scan. The pin callback
/// only locates a candidate. It cannot authorize or attest a copy.
pub const ContentPolicy = struct {
    context: *anyopaque,
    findPin: *const fn (*anyopaque, Binding, t.Hash) ?t.Id,
    other: ?*const fn (*anyopaque, Binding, receipts.Receipt, *[max_roots]t.Hash) anyerror!?usize = null,
    pub const max_roots = 64;

    fn classify(self: ContentPolicy, scope: Binding, row: receipts.Receipt, out: *[max_roots]t.Hash) !?usize {
        if (std.mem.eql(u8, row.kind, "rural_meta_1")) {
            if (!std.mem.eql(u8, row.body, "{}")) return null;
            return 0;
        }
        if (!std.mem.eql(u8, row.kind, "rural_rlo_1")) {
            const describe = self.other orelse return null;
            const count = try describe(self.context, scope, row, out) orelse return null;
            if (count > out.len) return error.TooManyRoots;
            for (out[0..count]) |address| _ = r.valid(address) catch return error.InvalidAddress;
            return count;
        }
        const start = "{\"roots\":[";
        if (!std.mem.startsWith(u8, row.body, start) or !std.mem.endsWith(u8, row.body, "]}")) return null;
        var entries = std.mem.splitScalar(u8, row.body[start.len .. row.body.len - 2], ',');
        var n: usize = 0;
        while (entries.next()) |quoted| {
            if (n == out.len) return error.TooManyRoots;
            if (quoted.len != 70 or quoted[0] != '"' or quoted[69] != '"') return null;
            const hex = quoted[1..69];
            for (hex) |c| if (!std.ascii.isDigit(c) and (c < 'a' or c > 'f')) return null;
            _ = std.fmt.hexToBytes(&out[n], hex) catch return null;
            _ = r.valid(out[n]) catch return null;
            n += 1;
        }
        return n;
    }
};

pub const Frontiers = struct {
    receipt: codec.Position,
    content: codec.Position,
    state: enum { caught_up, more, missing, unknown_schema },
    /// First unavailable root in the next row. Never accept this from a peer.
    missing_root: ?t.Hash = null,
};

/// An ephemeral bounded walk over authenticated durable facts. The receipt
/// position may advance during a walk. Earlier rows never change. The pin
/// tree, store life and current authority must remain valid throughout.
/// Keep this value private to a single serialized registrar. Rebuild from
/// the local log after restart. Never load a cursor or a frontier off wire.
pub const ContentScan = struct {
    importer: Import,
    policy: ContentPolicy,
    pins: tx.Store.PinView,
    through: codec.Position = .empty,
    pending: ?codec.Position = null,
    roots: [ContentPolicy.max_roots]t.Hash = undefined,
    count: usize = 0,
    index: usize = 0,
    offset: u64 = 0,
    invalid: bool = false,

    pub fn begin(importer: Import, policy: ContentPolicy) !ContentScan {
        if (!importer.allowed()) return error.AccessDenied;
        return .{ .importer = importer, .policy = policy, .pins = try importer.store.pinView(importer.access) };
    }

    fn observe(self: *const ContentScan) !codec.Position {
        const imp = self.importer;
        const cut = try imp.current();
        if (cut.fenced) return error.WriterFenced;
        if (!std.meta.eql(self.pins, try imp.store.pinView(imp.access)) or cut.end.seq < self.through.seq) return error.StaleCut;
        if (!imp.allowed()) return error.AccessDenied;
        return cut.end;
    }

    fn load(self: *ContentScan) !bool {
        const imp = self.importer;
        const stream = imp.key('r');
        const seq = try std.math.add(u64, self.through.seq, 1);
        const raw = try imp.store.factPayload(imp.access, &stream, seq, max_record);
        defer imp.store.a.free(raw);
        const decoded = try receipts.decode(raw);
        const row = decoded.receipt;
        if (decoded.consumed != raw.len or row.seq != seq or !std.meta.eql(row.prev, self.through.hash)) return error.Corrupt;
        // The signed row, including its body, was verified at import. Every
        // subsequent read authenticates the same bytes via the fact address.
        self.count = try self.policy.classify(imp.binding, row, &self.roots) orelse return false;
        self.pending = .{ .seq = seq, .hash = row.hash };
        self.index = 0;
        self.offset = 0;
        return true;
    }

    /// One unit decodes one receipt or authenticates one RLO1 leaf path.
    /// A reported prefix is a point-in-time observation. Repeat a fresh walk
    /// for new custody evidence, even when the last scan was caught up.
    pub fn step(self: *ContentScan, units: u32) !Frontiers {
        if (self.invalid) return error.StaleCut;
        if (units == 0) return error.CreditTooSmall;
        errdefer self.invalid = true;
        const end = try self.observe();
        var report: Frontiers = .{ .receipt = end, .content = self.through, .state = .more };
        const imp = self.importer;
        var left = units;
        while (left != 0 and self.through.seq < end.seq) : (left -= 1) {
            if (!imp.allowed()) return error.AccessDenied;
            if (self.pending == null) {
                if (!try self.load()) {
                    report.state = .unknown_schema;
                    break;
                }
            } else {
                const root = self.roots[self.index];
                const id = self.policy.findPin(self.policy.context, imp.binding, root) orelse {
                    report.state = .missing;
                    report.missing_root = root;
                    break;
                };
                const next = imp.store.verifyPinnedLeaf(imp.access, id, root, self.offset) catch |err| switch (err) {
                    error.MissingPin => {
                        report.state = .missing;
                        report.missing_root = root;
                        break;
                    },
                    else => return err,
                };
                if (next) |offset| {
                    self.offset = offset;
                } else {
                    self.index += 1;
                    self.offset = 0;
                }
            }
            if (self.index == self.count) {
                self.through = self.pending.?;
                self.pending = null;
            }
        }
        report.receipt = try self.observe();
        report.content = self.through;
        if (self.through.seq == report.receipt.seq) {
            if (!self.through.eql(report.receipt)) return error.Corrupt;
            report.state = .caught_up;
        }
        return report;
    }
};
