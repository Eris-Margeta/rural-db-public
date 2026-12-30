//! R-01 protocol freeze.
//!
//! Storage format 2; not a change to GROVE 1.0.0 receipt/content bytes.
//! All integers below are unsigned little endian unless explicitly stated.
//! No native struct is written to disk. No decoder may fall back to legacy
//! after FORMAT exists, even if FORMAT's magic/checksum is damaged or absent
//! on a subsequent open. Production admission requires FORMAT and heads v2.
//!
//! Envelope: magic[8]="RGRV0002", version:u16=2, kind:u16, payload_len:u32,
//! payload[payload_len], SHA256(all preceding bytes)[32]. Exact length only,
//! no flags/reserved/trailing bytes; max payload 65536. Unknown versions refuse.
//! RU-07: FORMAT alone has version 3 in a store with a pinned administrator key; same payload.
//! FORMAT payload: UUID[16], chain:u8=1 (GROVE v1), node_len:u8, node bytes,
//! optionally the complete 2.1 pair rosetta addr[36], decoder addr[36].
//! COMMIT payload: UUID[16], chain:u8=1, node_len:u8, node, generation:u64,
//! head Boundary[54], index IndexRoot[87]. Boundary = seq:u64, hash[34],
//! segment:u32, end:u64. IndexRoot = digest[32], boundary[54], height:u8.
//! INDEX ROOT payload: UUID[16], chain:u8=1, node_len:u8, node, IndexRoot[87].
//! Empty boundary = seq=0, GENESIS hash (1220 + 32 zeros), segment=1,end=0.
//! Empty index = zero digest, empty boundary,height=0; no page exists for it.
//! Nonempty height 1..16; page byte cap 16384, fanout <=128, cache <=8 MiB.
//! An index digest = SHA256("RURAL-INDEX-PAGE-2" || complete page envelope).
//! The domain and identity binding prevent cross-use of metadata digests.
//! Page payload (R-04): UUID[16], chain:u8=1, node_len:u8,node,level:u8,
//! count:u16(1..128), then rows. Leaf rows: Boundary[54],offset:u64,
//! frame_len:u32; end=offset+frame_len, frame_len>=64, seq strictly increasing.
//! Interior rows: first_seq:u64,last_seq:u64,digest[32]; nonoverlapping sorted
//! inclusive ranges; level 1 means leaf, max16. Index roots bind identity and
//! exact committed checkpoint boundary, never authorize log deletion.
//!
//! REPAIR payload: UUID[16], event_id[32], damaged_node_len:u8,node,
//! segment:u32, last_good Boundary[54], previous_end:u64, bytes_dropped:u64,
//! local_node_len:u8,node, predecessor Boundary[54], at[20], audit_seq:u64,
//! audit_hash[34], receipt_len:u32, exact receipt bytes, settled:u8(0/1).
//! Event id = SHA256("RURAL-REPAIR-2" || UUID || damaged_node_len:u8 || node ||
//! segment:u32 || last_good[54] || previous_end:u64 || bytes_dropped:u64).
//! previous_end is observed physical length in the damaged segment; last_good
//! identifies the COMMIT boundary. For a rolled tail segment later than that
//! boundary, truncate to 0; otherwise truncate to last_good.end. Drop whole
//! unacknowledged batches, even complete frames, and include empty rolls in
//! recovery intent ordering (node bytes, then segment). Zero-byte empty-roll
//! removal still has an intent/audit with bytes_dropped=0.
//!
//! REPAIR PLAN kind=10 is the single durable
//! intent for a whole recovery pass. Payload: count:u32 (1..128), then count
//! rows of record_len:u32, REPAIR payload[record_len] (no inner envelope),
//! target Boundary[54]. Outer version/checksum/max_payload remain unchanged.
//! Oversized plans refuse BEFORE mutation; never split a pass into independently
//! authorized events. Kind4 remains a singleton codec, with its original bytes
//! and local last_good == predecessor restriction; do not use it for a pass
//! containing multiple events. encode/decodeRepairPlan are the multi-event API.
//! Rows strictly increase by unsigned node bytes then segment (no duplicates).
//! All rows share UUID/local_node/at/settled; all events for a node share its
//! ORIGINAL committed last_good. Local events anchor to row0.predecessor, NOT
//! their later audit predecessor. Row i>0 predecessor == row i-1 target in all
//! Boundary fields. Each target binds audit seq/hash and exact frame placement:
//! same segment, predecessor.end + frame_len, or next segment, end=frame_len;
//! no roll from an empty predecessor. frame_len = 64+88+9+20+canonical body len.
//! Reserve placement under the configured roll limit before publishing intent.
//! at is row0's preceding committed local receipt's at (epoch if empty); every
//! reserved audit inherits it. Proof grammar permits local last_good.seq below
//! audit predecessor.seq; proofs still require committed-chain authorization.
//!
//! Recovery proof value = envelope kind recovery_proof, payload event_id[32],
//! predecessor hash[34], receipt_len:u32, exact committed audit receipt bytes.
//! Scan rows = key_len:u32,key,value_len:u32,value (no envelope per row).
//! Kind1: UTF8 CAS key -> digest[34]; kind2: node -> empty; kind3: address[34]
//! -> 00 or 01||ciphertext[34]; kind4: audit seq:u64 BIG ENDIAN -> proof.
//! Rows strictly unsigned-byte sorted, exclusive cursor; limits1..1024.
//! Generation0 starts; any intervening mutation returns ScanChanged before rows.
//! Scan proof receipt/predecessor must be anchored in the committed local log;
//! a checksummed proof alone never grants authority to rebase a TxLog intent.
//!
//! Arena envelope payloads, bound to address and type:
//! sealed: address[34],bucketed_size:u64,key_id_len:u16,key_id(1..255 UTF8).
//! redaction: address[34],ciphertext[34], distinct and sealed readable target.
//! arena_intent: UUID[16],op:u8(1 sealed put,2 redact),address[34],
//! ciphertext[34] (zero for sealed put),stage_id[16],data_len:u64,
//! sealed_payload_len:u32,sealed_payload (zero for redact).
//! Published intent + synced staging is a redo decision. Resolve it before
//! serving: sealed data and metadata together; redaction stub then plaintext
//! unlink and directory sync. No plaintext read may pass an unresolved intent.
//! Private unreferenced staging may be removed under the owner lock only.
//!
//! Durability state machine (each step is a fault cut, including directory
//! creation and zero-byte rolls): reserve/validate -> create parents+sync their
//! parents -> write frames/pages/staging -> sync every affected file -> sync
//! new-entry directories -> write COMMIT.next -> sync it -> rename COMMIT ->
//! sync COMMIT parent -> publish memory -> acknowledge. The last directory
//! sync is the success boundary. Before it crash may expose old OR whole new
//! operation; never an import prefix. Sync/rename uncertainty poisons handle.
//! Checkpoint/import share node writer serialization: checkpoint must compare
//! generation and head before COMMIT publication; stale root cannot roll back
//! head/index. CAS has independent heads atomic replacement; no cross-log CAS
//! transaction is implied. Missing/corrupt published COMMIT/index is Corrupt,
//! never an older generation or truncation authorization. Historical damage
//! requires fsck; bounded open reads <=4096 receipts AND <=16MiB suffix.
//!
//! Repair: sync intent and parent BEFORE truncation; sync truncated file and
//! removed roll directories; ordinary local COMMIT protocol for exact audit;
//! sync settled intent before admitting users. On restart compare exact target
//! seq/hash/body in local committed chain: equal settles without reappend,
//! conflicting target fails closed/UnknownHeld in wrapper. An unacknowledged
//! torn audit is truncated using the ORIGINAL intent; never audit-of-audit.
//! Multiple repairs reserve local audit slots in deterministic order under the
//! same writer fence. Native recovery starts only after TxLog fence acquisition.
//! Retained application intent is never overwritten, rebased or re-signed.
//! R-01c: validate the WHOLE plan and committed histories, enumerate every tail,
//! and match original lengths/counts before any write. requireRepairPlanAnchors
//! compares externally verified original boundaries and local at; passing values
//! copied from the plan is not an authority check. Sync the whole intent+parent
//! before ANY truncation/removal; complete+sync ALL original repairs before the
//! first audit can reuse local tail space. Publish audits in plan order only.
//! On retry anchor the original boundaries in history, then verify the entire
//! already-committed audit prefix by exact seq/hash/receipt AND target location.
//! A non-prefix or conflicting target refuses before mutation. Never reapply an
//! original cut over committed audit bytes or remove a roll reused by audits.
//! Truncate only uncommitted audit suffix beyond the verified current COMMIT,
//! using this unchanged plan; append only the next missing target. Never turn
//! torn audit bytes into a new event. With no committed audits, original cuts
//! may already be complete: accept original OR repaired state per segment.
//! Retain the complete plan until every audit/proof is durable; settlement
//! changes all settled bits together, then syncs the intent and its directory.
//!
//! Copy upgrade only: source stopped+locked, fully scanned, trusted CAS export
//! compared; absent destination; sync refusal sentinel BEFORE FORMAT publication,
//! then all metadata/data and completion marker last. Old pinned legacy readers
//! see heads.bin = RHEADS02||SHA256(RHEADS02), even with zero CAS rows: their
//! legacy u16 parser sees 0x4852 (>512) and refuses. New pre-format-2 libraries
//! that already understand RHEADS02 CAN open this sentinel: each old version
//! needs its own check; this sentinel does not fence such newer binaries.
//! No in-place downgrade; return to preserved source copy, losing later writes.
//!
//! Codecs allocate only after bounds/structure validation. Decoded slices are
//! OWNED, independent of input; deinit with the same allocator exactly once.
//! Encoded byte buffers are owned and freed by caller. Overflow, malformed
//! length, identity/chain mismatch and damaged magic/checksum all refuse; no
//! file I/O or mutation in this module. Checksums do not authenticate a writer.

const std = @import("std");
const A = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
pub const Hash = [34]u8;
pub const genesis: Hash = .{ sha256_code, digest_length } ++ .{0} ** 32;
pub const version: u16 = 2;
/// The envelope version of FORMAT in a store with a pinned administrator key (RU-07). It keeps out
/// every program that would import without the proof. All other files stay at `version`.
pub const pinned_version: u16 = 3;
pub const magic = "RGRV0002";
pub const chain: u8 = 1;
pub const Address = [36]u8;
pub const sha256_code: u8 = 0x12;
pub const blake3_code: u8 = 0x1e;
pub const digest_length: u8 = 32;
pub const ed25519_signature_bytes = 64;
pub const mldsa65_signature_bytes = 3309;
pub const max_payload = 65536;
pub const max_receipt = 32768;
pub const max_repair_events = 128;
pub const max_json_integer: u64 = (1 << 53) - 1;
pub const suffix_receipts = 4096;
pub const suffix_bytes = 16 * 1024 * 1024;
pub const index_page_bytes = 16384;
pub const index_fanout = 128;
pub const index_cache_bytes = 8 * 1024 * 1024;
pub const Kind = enum(u16) {
    format = 1,
    commit = 2,
    index_root = 3,
    repair = 4,
    recovery_proof = 5,
    index_page = 6,
    sealed = 7,
    redaction = 8,
    arena_intent = 9,
    repair_plan = 10,
    _,
    // Keep the frozen 1–10 fixture inventory; 2.1 adds typed wire constants.
    pub const commit_slot: Kind = @enumFromInt(11);
    pub const chunk_root: Kind = @enumFromInt(12);
    pub const rosetta: Kind = @enumFromInt(13);
    pub const decoder: Kind = @enumFromInt(14);
    pub const shape: Kind = @enumFromInt(15);
    pub const grant: Kind = @enumFromInt(16);
    pub const witness: Kind = @enumFromInt(17);
    pub const pipe_decl: Kind = @enumFromInt(18);
    pub const span: Kind = @enumFromInt(19);
    pub const rollup: Kind = @enumFromInt(20);
    // RU-07: the files of replica_store.zig.
    pub const replica_pin: Kind = @enumFromInt(21);
    pub const replica_table: Kind = @enumFromInt(22);
    pub const replica_head: Kind = @enumFromInt(23);
};
/// Wire kind inventory shared by the codecs and the Rosetta generator. New
/// kinds are declarations on the non-exhaustive enum to retain the R-01 golden
/// inventory of tags 1..10. Numeric codes below always come from Kind.
pub const KindGrammar = struct { kind: Kind, name: []const u8, payload: []const u8 };
pub const kind_grammars = [_]KindGrammar{
    .{ .kind = .format, .name = "format", .payload = std.fmt.comptimePrint("Identity; optional complete pair rosetta:addr, decoder:addr ({d} bytes)", .{2 * @sizeOf(Address)}) },
    .{ .kind = .commit, .name = "commit", .payload = "Identity, generation:u64, head:Boundary, index:IndexRoot (legacy file refused)" },
    .{ .kind = .index_root, .name = "index_root", .payload = "Identity, IndexRoot" },
    .{ .kind = .repair, .name = "repair", .payload = "UUID[16], event_id[32], damaged_node_len:u8,node, segment:u32, last_good:Boundary, previous_end:u64, bytes_dropped:u64, local_node_len:u8,node, predecessor:Boundary, at[20], audit_seq:u64, audit_hash[34], receipt_len:u32,receipt, settled:u8(0/1)" },
    .{ .kind = .recovery_proof, .name = "recovery_proof", .payload = "event_id[32], predecessor[34], receipt_len:u32, exact receipt bytes" },
    .{ .kind = .index_page, .name = "index_page", .payload = "Identity, level:u8, count:u16(1..128), rows; level=1 leaf: Boundary,offset:u64,frame_len:u32; level>1 interior: first_seq:u64,last_seq:u64,digest[32]" },
    .{ .kind = .sealed, .name = "sealed", .payload = "address[34], bucketed_size:u64, key_id_len:u16,key_id(1..255 UTF-8)" },
    .{ .kind = .redaction, .name = "redaction", .payload = "address[34], ciphertext[34] (distinct, sealed readable target)" },
    .{ .kind = .arena_intent, .name = "arena_intent", .payload = "UUID[16], op:u8(1 sealed put,2 redact), address[34], ciphertext[34](zero for put), stage_id[16], data_len:u64, sealed_payload_len:u32,sealed_payload(zero length for redact)" },
    .{ .kind = .repair_plan, .name = "repair_plan", .payload = "count:u32(1..128), count*(record_len:u32, kind-4 payload[record_len], target:Boundary); ordered by node then segment; chained audit predecessors" },
    .{ .kind = Kind.commit_slot, .name = "commit_slot", .payload = "Identity, generation:u64, head:Boundary, index:IndexRoot (identical to kind 2 payload)" },
    .{ .kind = Kind.chunk_root, .name = "chunk_root", .payload = "UUID[16], chain:u8=1, total_len:u64, group_log2:u8=22, addr[36], outboard_mode:u8(0 inline,1 address), outboard_len:u32, outboard bytes or addr[36]; Bao preorder outboard with 4 MiB groups" },
    .{ .kind = Kind.rosetta, .name = "rosetta", .payload = "UTF-8 plain text, at most max_payload bytes" },
    .{ .kind = Kind.decoder, .name = "decoder", .payload = std.fmt.comptimePrint("UUID[16], release_version:(len:u8,text), source_commit[32], toolchain:(len:u8,text), source_archive:addr, sbom:addr, release_sig_ed25519[{d}], release_sig_mldsa65[{d}]", .{ ed25519_signature_bytes, mldsa65_signature_bytes }) },
    .{ .kind = Kind.shape, .name = "shape", .payload = "shape_version:u8=1, type term (see section 9)" },
    .{ .kind = Kind.grant, .name = "grant", .payload = "chapter-02 record grant@1 {actions:u64,audit:addr,depth:u64,from_ms:u64,hlc:{logical:u64,ms:u64},issuer:addr,object:one-of{kind:addr,prefix:{key_prefix:bytes,shape:addr},shape:addr},parent:opt<addr>,sig_ed25519:bytes[64],sig_mldsa65:bytes[3309],subject:addr,until_ms:opt<u64>,until_seq:opt<u64>}" },
    .{ .kind = Kind.witness, .name = "witness", .payload = "chapter-02 record witness@1 {hlc:{logical:u64,ms:u64},prev:addr,seq:u64,sig_ed25519:bytes[64],sig_mldsa65:bytes[3309],t_ms:u64,witness:addr}" },
    .{ .kind = Kind.pipe_decl, .name = "pipe_decl", .payload = "chapter-02 record {budget,class,direction,mlkem768_pub:bytes[1184],peer_key:addr,shape:addr,sigs,x25519_pub:bytes[32]}; resolve field types from its shape" },
    .{ .kind = Kind.span, .name = "span", .payload = "chapter-02 record {actors:list<addr>,batch:addr,count:u64,first_hlc,last_hlc,shape}; resolve field types from its shape" },
    .{ .kind = Kind.rollup, .name = "rollup", .payload = "chapter-02 record {aggregates:map<bytes(salted actor),{bytes:u64,count:u64}>,bucket_ms:u64,root:addr,spans:list<addr>}" },
};
/// The kinds of RU-07. They stand apart from `kind_grammars`: the Rosetta page of every new
/// store is made from that list, and a store that is never pinned keeps its bytes.
pub const replica_kind_grammars = [_]KindGrammar{
    .{ .kind = Kind.replica_pin, .name = "replica_pin", .payload = "UUID[16], admin_key[33] (SEC1 compressed P-256), floor:u64(1..2^53-1)" },
    .{ .kind = Kind.replica_table, .name = "replica_table", .payload = "the signed replica table (RU-07 section 4), 172 + 255 * rows bytes" },
    .{ .kind = Kind.replica_head, .name = "replica_head", .payload = "one signed head statement (RU-07 section 5), 204 bytes" },
};
pub const CodecError = error{ Corrupt, UnsupportedVersion, IdentityMismatch, LengthOverflow };
pub const Boundary = struct { seq: u64 = 0, hash: Hash = genesis, segment: u32 = 1, end: u64 = 0 };
pub const IndexRoot = struct { digest: [32]u8 = .{0} ** 32, boundary: Boundary = .{}, height: u8 = 0 };
pub const Format = struct {
    store_id: [16]u8,
    node: []const u8,
    // Both null preserves the frozen FORMAT. A partial pair is never valid.
    rosetta: ?Address = null,
    decoder: ?Address = null,
    /// RU-07: not in the payload but in the version of the envelope. Only `decodeMarker` sets it.
    pinned: bool = false,
    pub fn deinit(self: Format, a: A) void {
        a.free(self.node);
    }
};
pub const Commit = struct {
    store_id: [16]u8,
    node: []const u8,
    generation: u64,
    head: Boundary,
    index: IndexRoot,
    pub fn deinit(self: Commit, a: A) void {
        a.free(self.node);
    }
};
pub const RecoveryEvent = struct { id: [32]u8, node: []const u8, segment: u32, last_good: Boundary, bytes_dropped: u64 };
pub const RepairIntent = struct {
    store_id: [16]u8,
    event: RecoveryEvent,
    previous_end: u64,
    local_node: []const u8,
    predecessor: Boundary,
    at: [20]u8,
    audit_seq: u64,
    audit_hash: Hash,
    receipt: []const u8,
    settled: bool = false,
    pub fn deinit(self: RepairIntent, a: A) void {
        a.free(self.event.node);
        a.free(self.local_node);
        a.free(self.receipt);
    }
};
pub const RecoveryProof = struct {
    event_id: [32]u8,
    predecessor: Hash,
    receipt: []const u8,
    pub fn deinit(self: RecoveryProof, a: A) void {
        a.free(self.receipt);
    }
};

pub fn validateNode(node: []const u8) CodecError!void {
    if (node.len == 0 or node.len > 32) return error.Corrupt;
    for (node) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-' or c == '_')) return error.Corrupt;
}
fn validateId(id: [16]u8) CodecError!void {
    if (std.mem.allEqual(u8, &id, 0)) return error.Corrupt;
}
fn validateHash(h: Hash) CodecError!void {
    if (h[0] != sha256_code or h[1] != digest_length) return error.Corrupt;
}
/// Unknown algorithm codes remain representable; the resolver selects the
/// algorithm. The slot itself must have a nonempty, bounded, zero-padded digest.
pub fn validateAddress(addr: Address) CodecError!void {
    if (addr[1] == 0 or addr[1] > 34 or !std.mem.allEqual(u8, addr[2 + @as(usize, addr[1]) ..], 0)) return error.Corrupt;
}
pub fn validateBoundary(b: Boundary) CodecError!void {
    try validateHash(b.hash);
    if (b.seq > max_json_integer or b.segment == 0 or b.segment > 999999) return error.Corrupt;
    if (b.seq == 0) {
        if (!std.mem.eql(u8, &b.hash, &genesis) or b.segment != 1 or b.end != 0) return error.Corrupt;
    } else if (b.end < 64 or std.mem.eql(u8, &b.hash, &genesis)) return error.Corrupt;
}
pub fn validateIndex(root: IndexRoot) CodecError!void {
    try validateBoundary(root.boundary);
    if (root.boundary.seq == 0) {
        if (root.height != 0 or !std.mem.allEqual(u8, &root.digest, 0)) return error.Corrupt;
    } else if (root.height == 0 or root.height > 16 or std.mem.allEqual(u8, &root.digest, 0)) return error.Corrupt;
}
fn validateCommit(v: Commit) CodecError!void {
    try validateId(v.store_id);
    try validateNode(v.node);
    try validateBoundary(v.head);
    try validateIndex(v.index);
    if (v.generation == 0 or v.index.boundary.seq > v.head.seq) return error.Corrupt;
    if (v.index.boundary.seq == v.head.seq and !sameBoundary(v.index.boundary, v.head)) return error.Corrupt;
    if (v.index.boundary.segment > v.head.segment or (v.index.boundary.segment == v.head.segment and v.index.boundary.end > v.head.end)) return error.Corrupt;
}
pub fn sameBoundary(x: Boundary, y: Boundary) bool {
    return x.seq == y.seq and std.mem.eql(u8, &x.hash, &y.hash) and x.segment == y.segment and x.end == y.end;
}

pub fn encodeEnvelope(a: A, kind: Kind, payload: []const u8) ![]u8 {
    return sealEnvelope(a, version, kind, payload);
}
fn sealEnvelope(a: A, envelope_version: u16, kind: Kind, payload: []const u8) ![]u8 {
    if (payload.len > max_payload) return error.LengthOverflow;
    const out = try a.alloc(u8, 48 + payload.len);
    @memcpy(out[0..8], magic);
    std.mem.writeInt(u16, out[8..10], envelope_version, .little);
    std.mem.writeInt(u16, out[10..12], @intFromEnum(kind), .little);
    std.mem.writeInt(u32, out[12..16], @intCast(payload.len), .little);
    @memcpy(out[16..][0..payload.len], payload);
    Sha256.hash(out[0 .. out.len - 32], out[out.len - 32 ..][0..32], .{});
    return out;
}
/// Borrowed payload; typed decoders below return owned values.
pub fn decodeEnvelope(bytes: []const u8, kind: Kind) CodecError![]const u8 {
    return openEnvelope(bytes, version, kind);
}
fn openEnvelope(bytes: []const u8, envelope_version: u16, kind: Kind) CodecError![]const u8 {
    if (bytes.len < 48 or !std.mem.eql(u8, bytes[0..8], magic)) return error.Corrupt;
    if (std.mem.readInt(u16, bytes[8..10], .little) != envelope_version) return error.UnsupportedVersion;
    if (std.mem.readInt(u16, bytes[10..12], .little) != @intFromEnum(kind)) return error.Corrupt;
    const len = std.mem.readInt(u32, bytes[12..16], .little);
    if (len > max_payload or bytes.len - 48 != len) return error.Corrupt;
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes[0 .. bytes.len - 32], &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.Corrupt;
    return bytes[16 .. bytes.len - 32];
}
const Writer = struct {
    bytes: std.ArrayList(u8) = .empty,
    a: A,
    fn put(w: *Writer, bytes: []const u8) !void {
        try w.bytes.appendSlice(w.a, bytes);
    }
    fn int(w: *Writer, comptime T: type, n: T) !void {
        var b: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &b, n, .little);
        try w.put(&b);
    }
    fn node(w: *Writer, n: []const u8) !void {
        try validateNode(n);
        try w.int(u8, @intCast(n.len));
        try w.put(n);
    }
    fn boundary(w: *Writer, b: Boundary) !void {
        try w.int(u64, b.seq);
        try w.put(&b.hash);
        try w.int(u32, b.segment);
        try w.int(u64, b.end);
    }
    fn index(w: *Writer, r: IndexRoot) !void {
        try w.put(&r.digest);
        try w.boundary(r.boundary);
        try w.int(u8, r.height);
    }
    fn identity(w: *Writer, id: [16]u8, n: []const u8) !void {
        try validateId(id);
        try w.put(&id);
        try w.int(u8, chain);
        try w.node(n);
    }
    fn finish(w: *Writer, k: Kind) ![]u8 {
        return encodeEnvelope(w.a, k, w.bytes.items);
    }
    fn deinit(w: *Writer) void {
        w.bytes.deinit(w.a);
    }
};
const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,
    fn take(r: *Reader, n: usize) CodecError![]const u8 {
        if (n > r.bytes.len - r.pos) return error.Corrupt;
        const b = r.bytes[r.pos..][0..n];
        r.pos += n;
        return b;
    }
    fn int(r: *Reader, comptime T: type) CodecError!T {
        return std.mem.readInt(T, (try r.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
    fn array(r: *Reader, comptime n: usize) CodecError![n]u8 {
        return (try r.take(n))[0..n].*;
    }
    fn node(r: *Reader) CodecError![]const u8 {
        const n = try r.take(try r.int(u8));
        try validateNode(n);
        return n;
    }
    fn boundary(r: *Reader) CodecError!Boundary {
        const b = Boundary{ .seq = try r.int(u64), .hash = try r.array(34), .segment = try r.int(u32), .end = try r.int(u64) };
        try validateBoundary(b);
        return b;
    }
    fn index(r: *Reader) CodecError!IndexRoot {
        const v = IndexRoot{ .digest = try r.array(32), .boundary = try r.boundary(), .height = try r.int(u8) };
        try validateIndex(v);
        return v;
    }
    fn identity(r: *Reader) CodecError![16]u8 {
        const id = try r.array(16);
        try validateId(id);
        if (try r.int(u8) != chain) return error.IdentityMismatch;
        return id;
    }
    fn done(r: Reader) CodecError!void {
        if (r.pos != r.bytes.len) return error.Corrupt;
    }
};
pub fn encodeFormat(a: A, v: Format) ![]u8 {
    var w = Writer{ .a = a };
    defer w.deinit();
    try w.identity(v.store_id, v.node);
    if ((v.rosetta == null) != (v.decoder == null)) return error.Corrupt;
    if (v.rosetta) |addr| {
        try validateAddress(addr);
        try validateAddress(v.decoder.?);
        try w.put(&addr);
        try w.put(&v.decoder.?);
    }
    return sealEnvelope(a, if (v.pinned) pinned_version else version, .format, w.bytes.items);
}
/// FORMAT of a store that is not pinned. A pinned one is `UnsupportedVersion`, as in ABI 1.8: a
/// reader that has not learned what the pin asks of it must not go on, and above all must not write
/// the marker again without it.
pub fn decodeFormat(a: A, bytes: []const u8) !Format {
    return decodeFormatPayload(a, try decodeEnvelope(bytes, .format), false);
}
/// FORMAT of any store, for readers that keep the rules of a pinned one.
pub fn decodeMarker(a: A, bytes: []const u8) !Format {
    const payload = openEnvelope(bytes, pinned_version, .format) catch |err| switch (err) {
        error.UnsupportedVersion => return decodeFormat(a, bytes),
        else => return err,
    };
    return decodeFormatPayload(a, payload, true);
}
fn decodeFormatPayload(a: A, payload: []const u8, pinned: bool) !Format {
    var r = Reader{ .bytes = payload };
    const id = try r.identity();
    const n = try r.node();
    var rosetta: ?Address = null;
    var decoder: ?Address = null;
    if (r.pos != r.bytes.len) {
        rosetta = try r.array(@sizeOf(Address));
        decoder = try r.array(@sizeOf(Address));
        try validateAddress(rosetta.?);
        try validateAddress(decoder.?);
    }
    try r.done();
    return .{ .store_id = id, .node = try a.dupe(u8, n), .rosetta = rosetta, .decoder = decoder, .pinned = pinned };
}
/// Owned UTF-8 text, with the same lifetime contract as the typed codecs.
pub fn encodeRosetta(a: A, text: []const u8) ![]u8 {
    if (text.len > max_payload) return error.LengthOverflow;
    if (!std.unicode.utf8ValidateSlice(text)) return error.Corrupt;
    return encodeEnvelope(a, Kind.rosetta, text);
}
pub fn decodeRosetta(a: A, bytes: []const u8) ![]u8 {
    const text = try decodeEnvelope(bytes, Kind.rosetta);
    if (!std.unicode.utf8ValidateSlice(text)) return error.Corrupt;
    return a.dupe(u8, text);
}
/// Envelope layer only; grove_rosetta's datum codec validates the kind-14 fields.
/// decodeDecoderEnvelope borrows the input, like decodeEnvelope.
pub fn encodeDecoderEnvelope(a: A, payload: []const u8) ![]u8 {
    return encodeEnvelope(a, Kind.decoder, payload);
}
pub fn decodeDecoderEnvelope(bytes: []const u8) CodecError![]const u8 {
    return decodeEnvelope(bytes, Kind.decoder);
}
pub fn encodeCommit(a: A, v: Commit) ![]u8 {
    return encodeCommitKind(a, v, .commit);
}
pub fn encodeCommitSlot(a: A, v: Commit) ![]u8 {
    return encodeCommitKind(a, v, Kind.commit_slot);
}
fn encodeCommitKind(a: A, v: Commit, kind: Kind) ![]u8 {
    try validateCommit(v);
    var w = Writer{ .a = a };
    defer w.deinit();
    try w.identity(v.store_id, v.node);
    try w.int(u64, v.generation);
    try w.boundary(v.head);
    try w.index(v.index);
    return w.finish(kind);
}
pub fn decodeCommit(a: A, bytes: []const u8) !Commit {
    return decodeCommitKind(a, bytes, .commit);
}
pub fn decodeCommitSlot(a: A, bytes: []const u8) !Commit {
    return decodeCommitKind(a, bytes, Kind.commit_slot);
}
fn decodeCommitKind(a: A, bytes: []const u8, kind: Kind) !Commit {
    var r = Reader{ .bytes = try decodeEnvelope(bytes, kind) };
    const id = try r.identity();
    const n = try r.node();
    var v = Commit{ .store_id = id, .node = n, .generation = try r.int(u64), .head = try r.boundary(), .index = try r.index() };
    try r.done();
    try validateCommit(v);
    v.node = try a.dupe(u8, n);
    return v;
}
pub const Checkpoint = struct {
    store_id: [16]u8,
    node: []const u8,
    root: IndexRoot,
    pub fn deinit(self: Checkpoint, a: A) void {
        a.free(self.node);
    }
};
pub fn encodeIndexRoot(a: A, v: Checkpoint) ![]u8 {
    try validateIndex(v.root);
    var w = Writer{ .a = a };
    defer w.deinit();
    try w.identity(v.store_id, v.node);
    try w.index(v.root);
    return w.finish(.index_root);
}
pub fn decodeIndexRoot(a: A, bytes: []const u8) !Checkpoint {
    var r = Reader{ .bytes = try decodeEnvelope(bytes, .index_root) };
    const id = try r.identity();
    const n = try r.node();
    const root = try r.index();
    try r.done();
    return .{ .store_id = id, .node = try a.dupe(u8, n), .root = root };
}
/// expected.node is the node whose COMMIT/index is being opened; for peer
/// streams it is the peer directory name, not FORMAT.local_node.
pub fn requireIdentity(id: [16]u8, node: []const u8, expected: Format) CodecError!void {
    if (!std.mem.eql(u8, &id, &expected.store_id) or !std.mem.eql(u8, node, expected.node)) return error.IdentityMismatch;
}
pub fn legacyRefusalSentinel() [40]u8 {
    var out: [40]u8 = undefined;
    @memcpy(out[0..8], "RHEADS02");
    Sha256.hash(out[0..8], out[8..40], .{});
    return out;
}

pub fn eventId(id: [16]u8, event: RecoveryEvent, previous_end: u64) CodecError![32]u8 {
    try validateId(id);
    try validateNode(event.node);
    try validateBoundary(event.last_good);
    if (event.segment < event.last_good.segment or event.segment > 999999) return error.Corrupt;
    var h = Sha256.init(.{});
    h.update("RURAL-REPAIR-2");
    h.update(&id);
    h.update(&.{@intCast(event.node.len)});
    h.update(event.node);
    var scratch: [74]u8 = undefined;
    std.mem.writeInt(u32, scratch[0..4], event.segment, .little);
    std.mem.writeInt(u64, scratch[4..12], event.last_good.seq, .little);
    @memcpy(scratch[12..46], &event.last_good.hash);
    std.mem.writeInt(u32, scratch[46..50], event.last_good.segment, .little);
    std.mem.writeInt(u64, scratch[50..58], event.last_good.end, .little);
    std.mem.writeInt(u64, scratch[58..66], previous_end, .little);
    std.mem.writeInt(u64, scratch[66..74], event.bytes_dropped, .little);
    h.update(&scratch);
    return h.finalResult();
}
pub const Audit = struct {
    hash: Hash,
    receipt: []u8,
    pub fn deinit(self: Audit, a: A) void {
        a.free(self.receipt);
    }
};
/// The input at must be the preceding LOCAL receipt's at (epoch if empty).
/// This constructs bytes, not deletion authority. The caller anchors the first
/// predecessor in committed history; later predecessors must be exact targets
/// of earlier entries in a validated, durable RepairPlan.
pub fn makeAudit(a: A, event: RecoveryEvent, local_node: []const u8, predecessor: Boundary, at: [20]u8) !Audit {
    try validateNode(event.node);
    try validateNode(local_node);
    try validateBoundary(event.last_good);
    try validateBoundary(predecessor);
    if (event.segment < event.last_good.segment or event.segment > 999999 or event.bytes_dropped > max_json_integer or predecessor.seq == max_json_integer) return error.Corrupt;
    if (predecessor.seq == 0 and !std.mem.eql(u8, &at, "1970-01-01T00:00:00Z")) return error.Corrupt;
    try validateAt(at);
    // A later audit in one reserved plan can follow earlier audits while its
    // damaged-stream boundary remains the original COMMIT.
    if (std.mem.eql(u8, event.node, local_node)) {
        if (event.last_good.seq > predecessor.seq) return error.Corrupt;
        if (event.last_good.seq == predecessor.seq and !sameBoundary(event.last_good, predecessor)) return error.Corrupt;
        if (event.last_good.segment > predecessor.segment or
            (event.last_good.segment == predecessor.segment and event.last_good.end > predecessor.end)) return error.Corrupt;
    }
    const body = try std.fmt.allocPrint(a, "{{\"bytes_dropped\":{d},\"segment\":\"log/{s}/seg-{d:0>6}.log\",\"seq\":{d}}}", .{ event.bytes_dropped, event.node, event.segment, event.last_good.seq });
    defer a.free(body);
    var hex: [64]u8 = undefined;
    hex = std.fmt.bytesToHex(predecessor.hash[2..], .lower);
    const prev: []const u8 = if (predecessor.seq == 0) "GENESIS" else &hex;
    const unhashed = try std.fmt.allocPrint(a, "{{\"at\":\"{s}\",\"body\":{s},\"kind\":\"torn_tail\",\"node\":\"{s}\",\"prev_hash\":\"{s}\",\"seq\":{d}}}", .{ at, body, local_node, prev, predecessor.seq + 1 });
    defer a.free(unhashed);
    var h = Sha256.init(.{});
    h.update(prev);
    h.update(unhashed);
    const hash: Hash = .{ 0x12, 0x20 } ++ h.finalResult();
    const receipt = try std.fmt.allocPrint(a, "{{\"at\":\"{s}\",\"body\":{s},\"hash\":\"{s}\",\"kind\":\"torn_tail\",\"node\":\"{s}\",\"prev_hash\":\"{s}\",\"seq\":{d}}}", .{ at, body, std.fmt.bytesToHex(hash[2..], .lower), local_node, prev, predecessor.seq + 1 });
    return .{ .hash = hash, .receipt = receipt };
}
fn validateAt(at: [20]u8) CodecError!void {
    for (at, 0..) |c, i| {
        const separator: ?u8 = switch (i) {
            4, 7 => '-',
            10 => 'T',
            13, 16 => ':',
            19 => 'Z',
            else => null,
        };
        if (separator) |s| {
            if (c != s) return error.Corrupt;
        } else if (!std.ascii.isDigit(c)) return error.Corrupt;
    }
    const year = std.fmt.parseInt(u16, at[0..4], 10) catch return error.Corrupt;
    const month = std.fmt.parseInt(u8, at[5..7], 10) catch return error.Corrupt;
    const day = std.fmt.parseInt(u8, at[8..10], 10) catch return error.Corrupt;
    if (month < 1 or month > 12) return error.Corrupt;
    const leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0);
    const days = [_]u8{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (day < 1 or day > days[month - 1]) return error.Corrupt;
    if ((std.fmt.parseInt(u8, at[11..13], 10) catch return error.Corrupt) > 23 or (std.fmt.parseInt(u8, at[14..16], 10) catch return error.Corrupt) > 59 or (std.fmt.parseInt(u8, at[17..19], 10) catch return error.Corrupt) > 59) return error.Corrupt;
}
fn validateRepair(a: A, v: RepairIntent) !void {
    try validateId(v.store_id);
    try validateNode(v.event.node);
    try validateNode(v.local_node);
    try validateBoundary(v.event.last_good);
    const cut = if (v.event.segment == v.event.last_good.segment) v.event.last_good.end else 0;
    if (v.previous_end < cut or v.event.bytes_dropped != v.previous_end - cut or !std.mem.eql(u8, &v.event.id, &(try eventId(v.store_id, v.event, v.previous_end)))) return error.Corrupt;
    if (v.audit_seq != v.predecessor.seq +| 1 or v.receipt.len > max_receipt) return error.Corrupt;
    const audit = try makeAudit(a, v.event, v.local_node, v.predecessor, v.at);
    defer audit.deinit(a);
    if (!std.mem.eql(u8, &v.audit_hash, &audit.hash) or !std.mem.eql(u8, v.receipt, audit.receipt)) return error.Corrupt;
}
fn validateSingleton(v: RepairIntent) CodecError!void {
    if (std.mem.eql(u8, v.event.node, v.local_node) and !sameBoundary(v.event.last_good, v.predecessor)) return error.Corrupt;
}
pub fn encodeRepairIntent(a: A, v: RepairIntent) ![]u8 {
    try validateSingleton(v);
    try validateRepair(a, v);
    var w = Writer{ .a = a };
    defer w.deinit();
    try writeRepair(&w, v);
    return w.finish(.repair);
}
fn writeRepair(w: *Writer, v: RepairIntent) !void {
    try w.put(&v.store_id);
    try w.put(&v.event.id);
    try w.node(v.event.node);
    try w.int(u32, v.event.segment);
    try w.boundary(v.event.last_good);
    try w.int(u64, v.previous_end);
    try w.int(u64, v.event.bytes_dropped);
    try w.node(v.local_node);
    try w.boundary(v.predecessor);
    try w.put(&v.at);
    try w.int(u64, v.audit_seq);
    try w.put(&v.audit_hash);
    try w.int(u32, @intCast(v.receipt.len));
    try w.put(v.receipt);
    try w.int(u8, @intFromBool(v.settled));
}
fn readRepair(r: *Reader) !RepairIntent {
    const id = try r.array(16);
    const eid = try r.array(32);
    const node = try r.node();
    const segment = try r.int(u32);
    const good = try r.boundary();
    const previous_end = try r.int(u64);
    const dropped = try r.int(u64);
    const local = try r.node();
    const predecessor = try r.boundary();
    const at = try r.array(20);
    const seq = try r.int(u64);
    const hash = try r.array(34);
    const receipt = try r.take(try r.int(u32));
    const settled = try r.int(u8);
    if (settled > 1) return error.Corrupt;
    return .{ .store_id = id, .event = .{ .id = eid, .node = node, .segment = segment, .last_good = good, .bytes_dropped = dropped }, .previous_end = previous_end, .local_node = local, .predecessor = predecessor, .at = at, .audit_seq = seq, .audit_hash = hash, .receipt = receipt, .settled = settled == 1 };
}
fn ownRepair(a: A, borrowed: RepairIntent) !RepairIntent {
    var v = borrowed;
    v.event.node = try a.dupe(u8, borrowed.event.node);
    errdefer a.free(v.event.node);
    v.local_node = try a.dupe(u8, borrowed.local_node);
    errdefer a.free(v.local_node);
    v.receipt = try a.dupe(u8, borrowed.receipt);
    return v;
}
pub fn decodeRepairIntent(a: A, bytes: []const u8) !RepairIntent {
    var r = Reader{ .bytes = try decodeEnvelope(bytes, .repair) };
    const v = try readRepair(&r);
    try r.done();
    try validateSingleton(v);
    try validateRepair(a, v);
    return ownRepair(a, v);
}
/// One immutable reservation for the entire recovery pass. Entries borrow on
/// encode; decode owns every slice. The settled bit is plan-wide (all entries
/// must agree); no partially settled plan is legal.
pub const PlannedRepair = struct { intent: RepairIntent, target: Boundary };
pub const RepairPlan = struct {
    entries: []const PlannedRepair,
    pub fn deinit(self: RepairPlan, a: A) void {
        for (self.entries) |entry| entry.intent.deinit(a);
        a.free(self.entries);
    }
};

/// Physical boundary of the reserved audit using receipt_log's v1 payload
/// (88 + kind + at + body) and 64-byte frame. A roll is exactly the next segment.
/// The driver must reserve the same placement under its configured roll limit.
pub fn auditTarget(v: RepairIntent, roll: bool) !Boundary {
    var body: [192]u8 = undefined;
    const text = try std.fmt.bufPrint(&body, "{{\"bytes_dropped\":{d},\"segment\":\"log/{s}/seg-{d:0>6}.log\",\"seq\":{d}}}", .{ v.event.bytes_dropped, v.event.node, v.event.segment, v.event.last_good.seq });
    const frame_len: u64 = 64 + 88 + "torn_tail".len + 20 + text.len;
    const segment = if (roll) std.math.add(u32, v.predecessor.segment, 1) catch return error.Corrupt else v.predecessor.segment;
    if (roll and v.predecessor.end == 0) return error.Corrupt;
    const end = std.math.add(u64, if (roll) 0 else v.predecessor.end, frame_len) catch return error.Corrupt;
    const target = Boundary{ .seq = v.audit_seq, .hash = v.audit_hash, .segment = segment, .end = end };
    try validateBoundary(target);
    return target;
}

fn validateRepairPlan(a: A, plan: RepairPlan) !void {
    if (plan.entries.len == 0 or plan.entries.len > max_repair_events) return error.Corrupt;
    const first = plan.entries[0].intent;
    for (plan.entries, 0..) |entry, i| {
        const v = entry.intent;
        try validateRepair(a, v);
        try requireIdentity(v.store_id, v.local_node, .{ .store_id = first.store_id, .node = first.local_node });
        if (!std.mem.eql(u8, &v.at, &first.at) or v.settled != first.settled) return error.Corrupt;
        if (std.mem.eql(u8, v.event.node, first.local_node) and !sameBoundary(v.event.last_good, first.predecessor)) return error.Corrupt;
        if (i > 0) {
            const prev = plan.entries[i - 1];
            if (!sameBoundary(v.predecessor, prev.target)) return error.Corrupt;
            switch (std.mem.order(u8, prev.intent.event.node, v.event.node)) {
                .gt => return error.Corrupt,
                .eq => {
                    if (prev.intent.event.segment >= v.event.segment or !sameBoundary(prev.intent.event.last_good, v.event.last_good)) return error.Corrupt;
                },
                .lt => {},
            }
        }
        const expected = try auditTarget(v, entry.target.segment != v.predecessor.segment);
        if (!sameBoundary(entry.target, expected)) return error.Corrupt;
    }
}

/// Checksums are not authentication. Supply boundaries/at verified from actual
/// committed histories under the writer/TxLog fence, never from the intent.
/// The driver must also enumerate ALL tails, check observed lengths before the
/// first write, and verify any committed audit prefix by exact receipt bytes.
pub const RepairAnchor = struct { node: []const u8, boundary: Boundary };
pub fn requireRepairPlanAnchors(a: A, plan: RepairPlan, expected: Format, local: Boundary, at: [20]u8, damaged: []const RepairAnchor) !void {
    try validateRepairPlan(a, plan);
    const first = plan.entries[0].intent;
    try requireIdentity(first.store_id, first.local_node, expected);
    if (!sameBoundary(first.predecessor, local) or !std.mem.eql(u8, &first.at, &at)) return error.Corrupt;
    for (plan.entries) |entry| {
        var found = false;
        for (damaged) |anchor| {
            if (!std.mem.eql(u8, entry.intent.event.node, anchor.node)) continue;
            if (found or !sameBoundary(entry.intent.event.last_good, anchor.boundary)) return error.Corrupt;
            found = true;
        }
        if (!found) return error.Corrupt;
    }
}

pub fn encodeRepairPlan(a: A, plan: RepairPlan) ![]u8 {
    try validateRepairPlan(a, plan);
    var w = Writer{ .a = a };
    defer w.deinit();
    try w.int(u32, @intCast(plan.entries.len));
    for (plan.entries) |entry| {
        // Records retain the kind-4 payload layout, without nested envelopes.
        var record = Writer{ .a = a };
        defer record.deinit();
        try writeRepair(&record, entry.intent);
        if (w.bytes.items.len + 4 + record.bytes.items.len + 54 > max_payload) return error.LengthOverflow;
        try w.int(u32, @intCast(record.bytes.items.len));
        try w.put(record.bytes.items);
        try w.boundary(entry.target);
    }
    return w.finish(.repair_plan);
}
pub fn decodeRepairPlan(a: A, bytes: []const u8) !RepairPlan {
    var r = Reader{ .bytes = try decodeEnvelope(bytes, .repair_plan) };
    const count = try r.int(u32);
    if (count == 0 or count > max_repair_events) return error.Corrupt;
    var borrowed: [max_repair_events]PlannedRepair = undefined;
    for (borrowed[0..count]) |*entry| {
        var record = Reader{ .bytes = try r.take(try r.int(u32)) };
        entry.intent = try readRepair(&record);
        try record.done();
        entry.target = try r.boundary();
    }
    try r.done();
    try validateRepairPlan(a, .{ .entries = borrowed[0..count] });
    const entries = try a.alloc(PlannedRepair, count);
    errdefer a.free(entries);
    var owned: usize = 0;
    errdefer for (entries[0..owned]) |entry| entry.intent.deinit(a);
    for (entries, borrowed[0..count]) |*entry, source| {
        entry.* = .{ .intent = try ownRepair(a, source.intent), .target = source.target };
        owned += 1;
    }
    return .{ .entries = entries };
}

// Verify the closed torn_tail grammar and canonical receipt/hash. Whether the
// event was authorized and committed remains the caller's anchored-log check.
fn validateProof(a: A, v: RecoveryProof) !void {
    try validateHash(v.predecessor);
    if (v.receipt.len == 0 or v.receipt.len > max_receipt or std.mem.allEqual(u8, &v.event_id, 0)) return error.Corrupt;
    const parsed = std.json.parseFromSlice(std.json.Value, a, v.receipt, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Corrupt,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.Corrupt;
    const obj = parsed.value.object;
    const at_text = try jsonString(obj.get("at"));
    const local = try jsonString(obj.get("node"));
    const kind = try jsonString(obj.get("kind"));
    if (!std.mem.eql(u8, kind, "torn_tail") or at_text.len != 20) return error.Corrupt;
    const seq = try jsonInteger(obj.get("seq"));
    if (seq == 0) return error.Corrupt;
    const body = obj.get("body") orelse return error.Corrupt;
    if (body != .object) return error.Corrupt;
    const dropped = try jsonInteger(body.object.get("bytes_dropped"));
    const good_seq = try jsonInteger(body.object.get("seq"));
    const path = try jsonString(body.object.get("segment"));
    if (!std.mem.startsWith(u8, path, "log/") or !std.mem.endsWith(u8, path, ".log")) return error.Corrupt;
    const slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse return error.Corrupt;
    if (slash < 4 or path.len - slash != 15 or !std.mem.startsWith(u8, path[slash + 1 ..], "seg-")) return error.Corrupt;
    const damaged = path[4..slash];
    const segment = std.fmt.parseInt(u32, path[slash + 5 .. slash + 11], 10) catch return error.Corrupt;
    const pred = Boundary{ .seq = seq - 1, .hash = v.predecessor, .segment = 1, .end = if (seq == 1) 0 else 64 };
    var good = Boundary{ .seq = good_seq, .hash = if (good_seq == 0) genesis else .{ 0x12, 0x20 } ++ .{1} ** 32, .segment = 1, .end = if (good_seq == 0) 0 else 64 };
    if (std.mem.eql(u8, damaged, local)) {
        if (good_seq > pred.seq) return error.Corrupt;
        if (good_seq == pred.seq) good = pred;
    }
    const audit = try makeAudit(a, .{ .id = v.event_id, .node = damaged, .segment = segment, .last_good = good, .bytes_dropped = dropped }, local, pred, at_text[0..20].*);
    defer audit.deinit(a);
    if (!std.mem.eql(u8, audit.receipt, v.receipt)) return error.Corrupt;
}
fn jsonString(v: ?std.json.Value) CodecError![]const u8 {
    const value = v orelse return error.Corrupt;
    return if (value == .string) value.string else error.Corrupt;
}
fn jsonInteger(v: ?std.json.Value) CodecError!u64 {
    const value = v orelse return error.Corrupt;
    if (value != .integer or value.integer < 0 or value.integer > max_json_integer) return error.Corrupt;
    return @intCast(value.integer);
}

pub fn encodeRecoveryProof(a: A, v: RecoveryProof) ![]u8 {
    try validateProof(a, v);
    var w = Writer{ .a = a };
    defer w.deinit();
    try w.put(&v.event_id);
    try w.put(&v.predecessor);
    try w.int(u32, @intCast(v.receipt.len));
    try w.put(v.receipt);
    return w.finish(.recovery_proof);
}
pub fn decodeRecoveryProof(a: A, bytes: []const u8) !RecoveryProof {
    var r = Reader{ .bytes = try decodeEnvelope(bytes, .recovery_proof) };
    const id = try r.array(32);
    const pred = try r.array(34);
    try validateHash(pred);
    const receipt = try r.take(try r.int(u32));
    if (receipt.len == 0 or receipt.len > max_receipt) return error.Corrupt;
    try r.done();
    try validateProof(a, .{ .event_id = id, .predecessor = pred, .receipt = receipt });
    return .{ .event_id = id, .predecessor = pred, .receipt = try a.dupe(u8, receipt) };
}

/// Shared counters are per handle/run, never global; count actual native I/O,
/// including failed attempts. Saturating arithmetic must not mask qualification:
/// overflow itself fails the measuring harness. Production need not attach one.
pub const Counters = struct { frame_reads: u64 = 0, frame_bytes: u64 = 0, index_page_reads: u64 = 0, index_page_writes: u64 = 0, tree_reads: u64 = 0, tree_writes: u64 = 0, syncs: u64 = 0, renames: u64 = 0, peak_cache_bytes: u64 = 0 };
pub const FaultPoint = enum { reserve, parent_create, parent_sync, frame_write, page_write, file_sync, directory_sync, metadata_write, metadata_sync, metadata_rename, publication_sync, memory_publish, acknowledge, intent_write, intent_sync, intent_directory_sync, truncate, truncate_sync, roll_remove, roll_directory_sync, audit_commit, settled_write, settled_sync, settled_directory_sync };
pub const FaultAction = enum { proceed, crash, out_of_memory, no_space, short_write, sync_failure, rename_failure };
/// No injected error is added to a production error set. R-12's I/O wrapper
/// interprets the action using existing I/O failures or child process death.
/// ordinal counts calls to this point starting at 1, per handle, including retry.
pub const FaultHook = struct { context: *anyopaque, visit: *const fn (*anyopaque, FaultPoint, u64) FaultAction };
pub const PublicationStep = enum { reserve, parents, data_write, data_sync, entries_sync, commit_write, commit_sync, commit_rename, commit_directory_sync, memory, ack };
pub const CrashVisibility = enum { old, old_or_whole_new, whole_new };
pub fn crashVisibility(step: PublicationStep) CrashVisibility {
    return switch (step) {
        .reserve, .parents, .data_write, .data_sync, .entries_sync, .commit_write, .commit_sync => .old,
        .commit_rename => .old_or_whole_new,
        .commit_directory_sync, .memory, .ack => .whole_new,
    };
}

/// Names of the parts of format 2 that have tests. Most of them are the name of
/// a file in tests/grove_next. No code reads this list.
///
/// The source files are in `format_sources` below.
pub const format_cases = [_][]const u8{ "format", "heads", "arena", "index", "fsck", "commit", "recovery", "reopen", "map", "scan", "crash" };

/// Candidate checkpoint publication must be serialized with append/import.
/// Check under the node writer lock immediately before replacing COMMIT.
pub fn checkpointMatches(expected: Commit, current: Commit) bool {
    return std.mem.eql(u8, &expected.store_id, &current.store_id) and
        std.mem.eql(u8, expected.node, current.node) and
        expected.generation == current.generation and sameBoundary(expected.head, current.head);
}
/// Domain-separated immutable page address; page itself retains its envelope checksum.
pub fn indexPageDigest(bytes: []const u8) CodecError![32]u8 {
    _ = try decodeEnvelope(bytes, .index_page);
    if (bytes.len > index_page_bytes) return error.Corrupt;
    var h = Sha256.init(.{});
    h.update("RURAL-INDEX-PAGE-2");
    h.update(bytes);
    return h.finalResult();
}
/// Byte codec only; operational enumeration and generation fencing are not here.
pub const ScanRow = struct {
    key: []const u8,
    value: []const u8,
    pub fn deinit(self: ScanRow, allocator: A) void {
        allocator.free(self.key);
        allocator.free(self.value);
    }
};
pub fn encodeScanRow(allocator: A, row: ScanRow) ![]u8 {
    if (row.key.len == 0 or row.key.len > 512 or row.value.len > max_payload + 48) return error.Corrupt;
    var w = Writer{ .a = allocator };
    defer w.deinit();
    try w.int(u32, @intCast(row.key.len));
    try w.put(row.key);
    try w.int(u32, @intCast(row.value.len));
    try w.put(row.value);
    return w.bytes.toOwnedSlice(allocator);
}
pub fn decodeScanRow(allocator: A, bytes: []const u8) !ScanRow {
    var r = Reader{ .bytes = bytes };
    const key = try r.take(try r.int(u32));
    const value = try r.take(try r.int(u32));
    try r.done();
    if (key.len == 0 or key.len > 512 or value.len > max_payload + 48) return error.Corrupt;
    const owned_key = try allocator.dupe(u8, key);
    errdefer allocator.free(owned_key);
    return .{ .key = owned_key, .value = try allocator.dupe(u8, value) };
}
pub fn proofScanKey(seq: u64) CodecError![8]u8 {
    if (seq == 0 or seq > max_json_integer) return error.Corrupt;
    var key: [8]u8 = undefined;
    std.mem.writeInt(u64, &key, seq, .big);
    return key;
}

// The source files of format 2. No code reads this list.
pub const format_sources = [_][]const u8{
    "src/storage/grove_arena_meta.zig", "src/storage/grove_receipt_index.zig",
    "src/storage/grove_fsck.zig",       "src/storage/grove_commit.zig",
    "src/storage/grove_map.zig",        "src/storage/grove_recovery.zig",
    "src/storage/grove_scan.zig",       "src/storage/grove_fault_io.zig",
    "src/storage/grove_upgrade.zig",    "tools/grove/fsck.zig",
};

// Store-relative namespace (all creation/removal under the owner lock):
// FORMAT, log/heads.bin, log/<node>/COMMIT, log/<node>/COMMIT.next,
// log/<node>/seg-NNNNNN.log (1..999999),
// log/<node>/index/<64 lowercase page-digest hex>.page,
// recovery/<64 lowercase event-id hex>.intent (settled bit retains proof),
// recovery/plan.intent (kind10, at most one active whole-pass plan; mutually
// exclusive with singleton intents; retain settled evidence until proof durable),
// recovery/proof/<page digest>.page (R-08 paged local audit-seq index),
// arena/publications/<32 lowercase stage-id hex>.intent and private .data/.sealed
// staging. No directory enumeration order supplies semantic ordering. Reject
// symlinks, unexpected file types, path traversal and duplicate node identities.
// Every newly created directory requires its parent sync. Existing log/heads.bin
// remains the exact RHEADS02 format (no new heads envelope). Atomic replacement
// uses same-directory .next temporary files, exclusive creation and file sync.
// Settled proof index root publication precedes marking repair intent settled;
// retain intent until proof index publication is durable. Interrupted settlement
// derives proof from exact committed audit and idempotently republishes its row.
// FORMAT is required on every production open. A missing marker cannot be
// distinguished from an unconverted legacy store by bytes alone: compatibility
// open never performs automatic conversion; production open_v1 refuses it.

/// Repair-table cuts denote completion of each action. Before truncate there
/// must be a synced intent; only settled-directory-sync permits user operations.
/// This table states what is expected at each cut. It is not a crash test.
pub const RepairStep = enum { intent_write, intent_sync, intent_directory_sync, truncate, truncate_sync, roll_remove, roll_directory_sync, audit_commit, proof_publish, settled_write, settled_sync, settled_directory_sync };
pub const RepairCut = struct { truncation_allowed: bool, audit_may_be_committed: bool, admit_users: bool };
pub fn repairCut(step: RepairStep) RepairCut {
    const ordinal = @intFromEnum(step);
    return .{
        .truncation_allowed = ordinal >= @intFromEnum(RepairStep.intent_directory_sync),
        .audit_may_be_committed = ordinal >= @intFromEnum(RepairStep.audit_commit),
        .admit_users = step == .settled_directory_sync,
    };
}
/// Audit replay comparison is against an actually COMMITTED local receipt.
/// A different receipt at this sequence blocks recovery, never overwrites it.
pub const AuditRetry = enum { append_exact_target, settle_without_append, conflict };
pub fn auditRetry(intent: RepairIntent, committed_seq: u64, committed_hash: Hash, committed_receipt: []const u8) AuditRetry {
    if (committed_seq == intent.predecessor.seq and std.mem.eql(u8, &committed_hash, &intent.predecessor.hash)) return .append_exact_target;
    if (committed_seq == intent.audit_seq and std.mem.eql(u8, &committed_hash, &intent.audit_hash) and std.mem.eql(u8, committed_receipt, intent.receipt)) return .settle_without_append;
    return .conflict;
}

// Arena publication cuts (these orders are requirements):
// Sealed put: exclusive private .data/.sealed creation -> write both -> sync
// both -> sync staging directory -> write/sync intent.next -> rename intent ->
// sync publications directory -> rename data into shard -> sync shard -> rename
// sealed metadata into shard -> sync shard -> remove intent -> sync publications
// directory -> acknowledge. Each rename is same-filesystem. Resolve an intent
// by verifying both staged OR already-final components; never serve half a pair.
// Existing identical immutable components are retained. A missing referenced
// component/digest mismatch is Corrupt, not permission to discard the intent.
// Redact: write/sync private replacement stub -> sync staging -> publish/sync
// intent -> rename stub OVER plaintext -> sync shard -> remove intent -> sync
// publications -> acknowledge. This replaces the plaintext name atomically;
// there is no separate plaintext backup name. A published redact intent is a
// redo decision even if the final rename had not occurred when the process died.
// Unpublished private files have no authority and may be removed under the lock.
// Existing readable sealed target must be distinct; put cannot heal a stub back
// into plaintext. Disk-full leaves a retryable intent and closed/fail-stop handle.

// Arithmetic: lengths are checked before allocation, casts or slicing; all
// offset+frame_len, seq+count, generation+1, counters and page-range arithmetic
// use checked addition (no wrap/saturation). Exhaustion refuses before mutation.
// A receipt hash is SHA256 multihash 1220; a blob/ciphertext address is BLAKE3
// multihash 1e20. No codec confuses these namespaces. An IndexRoot is not a signed
// GROVE checkpoint receipt. Metadata encoders never sign or rewrite receipts.
// Internal budgets above are defaults with test overrides; not PARAMETERs.
// Protocol boundary: §3.4's older last-frame heuristic is narrower than
// the authoritative-COMMIT rule (including complete import prefix
// frames and empty rolls). The authoritative-COMMIT rule is the one used here.
//
// No body-grammar conflict was found: §2.10 explicitly permits torn_tail with
// exactly bytes_dropped/segment/seq; node is the LOCAL envelope node, while
// segment identifies the damaged node's store-relative file. A wrapper that
// retains an intent is compared with this exact receipt.
