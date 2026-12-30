//! FORMAT 2.1 self-description and stored-decoder datum. No I/O, signing,
//! publication, CAS upgrade, SBOM generation, or release trust decisions.
//! Encoded buffers and decoded strings are owned; free with the same allocator.
const std = @import("std");
pub const protocol = @import("grove_format.zig");
const f = protocol;
const A = std.mem.Allocator;

pub const Decoder = struct {
    store_id: [16]u8,
    release_version: []const u8,
    source_commit: [32]u8,
    toolchain: []const u8,
    source_archive: f.Address,
    sbom: f.Address,
    release_sig_ed25519: [f.ed25519_signature_bytes]u8,
    release_sig_mldsa65: [f.mldsa65_signature_bytes]u8,

    pub fn deinit(self: Decoder, a: A) void {
        a.free(self.release_version);
        a.free(self.toolchain);
    }
};

fn validateText(text: []const u8) !void {
    if (text.len > std.math.maxInt(u8)) return error.LengthOverflow;
    if (!std.unicode.utf8ValidateSlice(text)) return error.Corrupt;
}
fn validateDecoder(v: Decoder) !void {
    if (std.mem.allEqual(u8, &v.store_id, 0)) return error.Corrupt;
    try validateText(v.release_version);
    try validateText(v.toolchain);
    try f.validateAddress(v.source_archive);
    try f.validateAddress(v.sbom);
}

pub fn encodeDecoder(a: A, v: Decoder) ![]u8 {
    try validateDecoder(v);
    var w = Text{ .a = a };
    defer w.deinit();
    try w.put(&v.store_id);
    try w.put(&.{@intCast(v.release_version.len)});
    try w.put(v.release_version);
    try w.put(&v.source_commit);
    try w.put(&.{@intCast(v.toolchain.len)});
    try w.put(v.toolchain);
    try w.put(&v.source_archive);
    try w.put(&v.sbom);
    try w.put(&v.release_sig_ed25519);
    try w.put(&v.release_sig_mldsa65);
    return f.encodeDecoderEnvelope(a, w.bytes.items);
}

const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,
    fn take(self: *Reader, n: usize) ![]const u8 {
        if (n > self.bytes.len - self.pos) return error.Corrupt;
        const out = self.bytes[self.pos..][0..n];
        self.pos += n;
        return out;
    }
    fn array(self: *Reader, comptime n: usize) ![n]u8 {
        return (try self.take(n))[0..n].*;
    }
    fn text(self: *Reader) ![]const u8 {
        const len = (try self.take(1))[0];
        const out = try self.take(len);
        try validateText(out);
        return out;
    }
};

/// Checks every field and exact length before allocating either owned string.
/// Signatures are opaque, including all-zero signatures; this is not verification.
pub fn decodeDecoder(a: A, bytes: []const u8) !Decoder {
    var r = Reader{ .bytes = try f.decodeDecoderEnvelope(bytes) };
    var v = Decoder{
        .store_id = try r.array(16),
        .release_version = try r.text(),
        .source_commit = try r.array(32),
        .toolchain = try r.text(),
        .source_archive = try r.array(@sizeOf(f.Address)),
        .sbom = try r.array(@sizeOf(f.Address)),
        .release_sig_ed25519 = try r.array(f.ed25519_signature_bytes),
        .release_sig_mldsa65 = try r.array(f.mldsa65_signature_bytes),
    };
    if (r.pos != r.bytes.len) return error.Corrupt;
    try validateDecoder(v);
    v.release_version = try a.dupe(u8, v.release_version);
    errdefer a.free(v.release_version);
    v.toolchain = try a.dupe(u8, v.toolchain);
    return v;
}

pub const sections = [_][]const u8{
    "1. What this directory is",
    "2. Byte order and integer widths",
    "3. The envelope grammar",
    "4. Every kind code with its payload grammar",
    "5. The multihash codes used",
    "6. The receipt frame grammar",
    "7. The map-tree node grammar",
    "8. The record encoding rules",
    "9. How to find the shapes",
    "10. How to find the decoder",
    "11. A worked decoding of the FORMAT file by hand",
};

pub const Options = struct {
    /// Address of the GROVE 1.0.0 law text stored as a blob by the caller.
    receipt_law: f.Address,
    /// A real, checksummed release-fixture FORMAT envelope for the worked
    /// example. Use a release fixture rather than the containing cell: including
    /// that cell's own Rosetta pin would create a self-address dependency.
    format_bytes: []const u8,
};

const Text = struct {
    a: A,
    bytes: std.ArrayList(u8) = .empty,
    fn deinit(w: *Text) void {
        w.bytes.deinit(w.a);
    }
    fn put(w: *Text, bytes: []const u8) !void {
        // Bound every append, including caller-supplied example data.
        if (bytes.len > f.max_payload - w.bytes.items.len) return error.LengthOverflow;
        try w.bytes.appendSlice(w.a, bytes);
    }
    fn print(w: *Text, comptime fmt: []const u8, args: anytype) !void {
        const bytes = try std.fmt.allocPrint(w.a, fmt, args);
        defer w.a.free(bytes);
        try w.put(bytes);
    }
    fn heading(w: *Text, n: usize) !void {
        try w.print("\n{s}\n", .{sections[n - 1]});
    }
    fn hex(w: *Text, bytes: []const u8) !void {
        const digits = "0123456789abcdef";
        for (bytes) |b| try w.put(&.{ digits[b >> 4], digits[b & 15] });
    }
};

/// Deterministic for the same options and kernel constants. No timestamps,
/// environment, native layouts or external files enter the generated text.
pub fn generate(a: A, options: Options) ![]u8 {
    try f.validateAddress(options.receipt_law);
    const format = try f.decodeFormat(a, options.format_bytes);
    defer format.deinit(a);
    var w = Text{ .a = a };
    defer w.deinit();
    try w.put("RURAL FORMAT 2.1 ROSETTA\n");
    try w.heading(1);
    try w.put(
        "This directory is a RURAL cell: immutable content-addressed arena blobs, " ++
            "per-node receipt segments in log/<node>/seg-NNNNNN.log, CAS heads, and checksummed metadata. " ++
            "FORMAT binds its UUID and local node. Read by opening files and parsing bytes; no database server or OS-specific reader is required. " ++
            "Keep receipts and their reachable objects. Checksums detect damage; they do not authenticate writers.\n",
    );
    try w.heading(2);
    try w.print("u8/u16/u32/u64 occupy 1/2/4/8 bytes, unsigned little-endian; no native structs. " ++
        "i64 is two's complement. Record f64 is IEEE-754 binary64 bits, never metadata arithmetic. " ++
        "Only scan proof keys use big-endian seq:u64 for byte sorting. UUID is 16 opaque bytes, nonzero. " ++
        "Identity = UUID[16], chain:u8={d}, node_len:u8, node[node_len]; node is 1..32 ASCII letters, digits, '-' or '_'.\n", .{f.chain});
    try w.heading(3);
    try w.print("magic[8]=\"{s}\", version:u16={d}, kind:u16, payload_len:u32, payload[payload_len], " ++
        "SHA256(all preceding bytes)[32]. Header=16 bytes, overhead=48 bytes. " ++
        "Exact length = 48 + payload_len; payload_len <= {d}; no reserved, flags, or trailing bytes. " ++
        "Refuse unknown versions, bad magic, kind mismatch, lengths or checksum; never try legacy after FORMAT exists. " ++
        "2.1 names the kind set, not a new envelope version.\n", .{ f.magic, f.version, f.max_payload });
    try w.heading(4);
    try w.put("Each row gives decimal kind | name | payload in byte order. Chapter-02 record fields and variants sort by name; bytes[N] refines bytes. 'addr' means the 36-byte slot in section 5. " ++
        "Boundary = seq:u64, hash[34], segment:u32, end:u64 (54 bytes). " ++
        "IndexRoot = digest[32], boundary:Boundary, height:u8 (87 bytes). " ++
        "Empty Boundary = seq 0, hash 12 20 then 32 zero bytes, segment 1, end 0. " ++
        "Empty IndexRoot = zero digest, empty Boundary, height 0. Nonempty height 1..16.\n");
    for (f.kind_grammars) |entry| try w.print("{d} | {s} | {s}\n", .{ @intFromEnum(entry.kind), entry.name, entry.payload });
    try w.print("Index pages <= {d} bytes, fanout <= {d}; digest = SHA256(\"RURAL-INDEX-PAGE-2\" || complete envelope). " ++
        "Leaf seqs strictly increase, end=offset+frame_len and frame_len>=64; interior inclusive ranges are sorted and nonoverlapping. " ++
        "COMMIT.A and COMMIT.B are separate kind-{d} files: discard damaged/identity-mismatched slots; highest generation wins; equal generations or no valid slots refuse. " ++
        "Nothing beyond the selected boundary is acknowledged. FORMAT is immutable.\n", .{ f.index_page_bytes, f.index_fanout, @intFromEnum(f.Kind.commit_slot) });
    try w.heading(5);
    try w.print("Multihash = code:u8, len:u8, digest[len]. Current codes in decimal: SHA-256={d}, BLAKE3={d}; " ++
        "current digest length={d}. The old 34-byte form is code,len,digest[32]. " ++
        "addr is {d} bytes: code:u8,len:u8,digest[34], unused digest bytes zero. " ++
        "For today's hashes append two zero bytes to the 34-byte form. " ++
        "Envelope/receipt digests use SHA-256; arena whole-file addresses use BLAKE3 over the whole original bytes, " ++
        "including chunked blobs. Shape digest = SHA256(\"RURAL-SHAPE-1\" || shape payload), in a SHA-256 addr slot. " ++
        "An unknown algorithm needs its decoder; never reinterpret it as a known hash.\n", .{ f.sha256_code, f.blake3_code, f.digest_length, @sizeOf(f.Address) });
    try w.heading(6);
    try w.put("GROVE 1.0.0 law text blob addr=");
    try w.hex(&options.receipt_law);
    try w.put(
        "\nRead that blob (docs/v1/02-OBJECTS.md sections 2.3,2.9 and 03-STORE.md). " ++
            "RURAL receipt frame: magic[8]=RURALWAL, version:u16=1, kind:u16=1(transaction), reserved:u32=0, " ++
            "sequence:u64, payload_len:u64, checksum[32], payload. " ++
            "Checksum=SHA256(first 32 header bytes || payload); 64-byte header. " ++
            "Receipt payload = seq:u64, prev_hash[34], hash[34], kind_len:u32,kind, at_len:u32,at, body_len:u32,body. " ++
            "at is 20 ASCII UTC bytes YYYY-MM-DDTHH:MM:SSZ; body is canonical JSON object <=16384 bytes. " ++
            "Receipt text keys are at,body,hash,kind,node,prev_hash,seq; no whitespace. " ++
            "seq starts at 1; prev_hash text is GENESIS at seq 1, otherwise previous hash as 64 lowercase hex digits. " ++
            "hash = SHA256(UTF8(prev_hash text) || canonical JSON receipt without hash). " ++
            "The binary genesis hash is 12 20 followed by 32 zeros. Node comes from the log directory. " ++
            "Frame checksum, receipt chain, and COMMIT boundary are separate checks.\n",
    );
    try w.heading(7);
    try w.put(
        "GROVE map nodes are arena blobs: level:u8, count:u32, count entries. " ++
            "Level 0 entry = path_len:u16,path,leaf[48]. Higher level entry = path_len:u16,last_child_path,child_hash[34],leaves_under_child:u64. " ++
            "Leaf = kind:u8,addr[34],mode:u32,exec:u8,size:u64. Kinds: file=0,symlink=1,gitlink=3; absent=2 is forbidden in a node. " ++
            "File modes 0100644/0100755, symlink 0120000, gitlink 0160000 with size 40; exec 0/1, nonzero only on files. " ++
            "Paths are sorted unique UTF-8, 1..4096 bytes, no NUL, empty component, '.' or '..'. " ++
            "Close a node after a key if LE-u32(first four bytes BLAKE3(level byte || path)) < 67108864 or count reaches 256; " ++
            "the final node closes at end of input. Stop building levels when one node remains. " ++
            "Empty root bytes are 00 00 00 00 00. A node's BLAKE3 whole-file address is its tree hash. " ++
            "Refuse trailing bytes, invalid leaves/children, unsorted paths, and nonzero-level empty nodes. " ++
            "Chapter-02 records use persistent-map leaves keyed by (shape address,key bytes); " ++
            "their map placement is shape-aware, distinct from the GROVE path/48-byte-leaf grammar above.\n",
    );
    try w.heading(8);
    try w.put(
        "Record = head || tail. Head slots follow sorted field names; align each slot as below, with zero padding. " ++
            "All offsets are relative to byte 0 of the OUTERMOST record, including nested records. Head size depends only on shape.\n" ++
            "kind | head slot | alignment | tail\n" ++
            "bool | 1 byte 00/01 | 1 | none\n" ++
            "u64,i64,f64 | 8 bytes | 8 | none\n" ++
            "addr | 36 bytes, zero-padded digest | 1 | none\n" ++
            "bytes,text | off:u32,len:u32 | 8 | raw bytes, alignment 1\n" ++
            "opt<T> | off:u32,len:u32; none=0,0 | 8 | fixed T inline, variable T as its tail item\n" ++
            "list<T> | off:u32,len:u32 | 8 | count:u32,pad to 8,fixed T slots or variable-T (off,len) pairs,then items\n" ++
            "map<K,V> | off:u32,len:u32 | 8 | count:u32,pad to 8,entries sorted by canonical key bytes,K slot || V slot,then referenced bytes\n" ++
            "nested record | off:u32,len:u32 | 8 | nested head || tail, start aligned 8\n" ++
            "one-of | off:u32,len:u32 | 8 | tag_index:u16,pad to 8,value slot,then its tail\n" ++
            "any | off:u32,len:u32 | 8 | value shape addr[36],pad to 40,then value record\n" ++
            "Tail items appear in field order; alignment-8 kinds start on an 8-byte boundary; bytes/text pack without padding. " ++
            "No bytes follow the last item. Refuse nonzero padding, unsorted or duplicate map keys, trailing bytes, overlapping or out-of-range (off,len). " ++
            "Inline records <=65536 bytes; larger values use addr to arena blobs. " ++
            "Text MUST be valid UTF-8, NFC, without BOM. Admission canonicalises every f64 NaN to bits 7FF8000000000000. " ++
            "Zero is a value; null is opt slot (0,0); absent means the field is not in the shape and has no encoding. " ++
            "Canonical on-disk, in-memory and wire encodings are identical: readers use views over bytes.\n",
    );
    try w.heading(9);
    try w.print("A datum names its shape by content address; resolve that address as an arena blob and read kind {d}. " ++
        "Record leaves are keyed by (shape address, key bytes); refs inside shapes name further shape datums. " ++
        "Shape payload = version:u8=1 then a type term, code:u8 followed by:\n" ++
        "01 bool; 02 u64; 03 i64; 04 f64; 05 bytes; 06 text; 07 addr: no further term bytes.\n" ++
        "08 opt,09 list: one term. 0A map: key term then value term (keys bool/u64/i64/bytes/text/addr only).\n" ++
        "0B record: count:u16 then fields(name_len:u8,name,type term).\n" ++
        "0C one-of: count:u8 then variants(tag_len:u8,tag,type term).\n" ++
        "0D ref: addr[36]. 0E any: no further term bytes.\n" ++
        "Names are 1..64 bytes, NFC, no controls, sorted unique unsigned bytes. Refuse empty record/one-of, nesting >32, payload >65536. " ++
        "Refinements are separate linked datums. For example shape hex 010b02000361676502046e616d6506 is {{age:u64,name:text}}; " ++
        "record hex 2900000000000000100000000400000052756e65 means age=41, name=Rune (head 16, total 20). " ++
        "The shape's address uses the domain in section 5. No universal shape-registry CAS key is specified.\n", .{@intFromEnum(f.Kind.shape)});
    try w.heading(10);
    try w.print("Read CAS key decoder, falling back to FORMAT's original decoder addr; resolve its blob as kind {d}. " ++
        "CAS key rosetta likewise overrides FORMAT's rosetta pin. FORMAT is never rewritten during upgrades. " ++
        "Decoder UUID binds the cell, release_version and toolchain are u8-length UTF-8 text; source_commit is opaque 32 bytes. " ++
        "source_archive is the chunked blob of kernel source PLUS build recipe; sbom names the release SBOM. " ++
        "The Ed25519 and ML-DSA-65 signature fields are {d} and {d} opaque bytes here; verify against trusted release keys before trusting code. " ++
        "No proprietary compression: compressed objects carry codec ids, and the stored source supplies their decompressor. " ++
        "Legacy FORMAT has no pins: it cannot alone supply these addresses.\n", .{ @intFromEnum(f.Kind.decoder), f.ed25519_signature_bytes, f.mldsa65_signature_bytes });
    try w.heading(11);
    const bytes = options.format_bytes;
    const node_end = 34 + format.node.len;
    const checksum_start = bytes.len - 32;
    try w.put("Offsets below are decimal, zero-based, half-open ranges. Hex digits encode bytes in file order.\nFORMAT_HEX=");
    try w.hex(bytes);
    try w.print("\n[0,8): ASCII {s}. [8,10): little-endian version {d}. [10,12): kind {d} (FORMAT). " ++
        "[12,16): payload_len={d}; total length={d}=48+{d}.\n[16,32): UUID=", .{ f.magic, f.version, @intFromEnum(f.Kind.format), bytes.len - 48, bytes.len, bytes.len - 48 });
    try w.hex(&format.store_id);
    try w.print(". [32,33): chain={d}. [33,34): node_len={d}. [34,{d}): node ASCII '{s}'.\n", .{ f.chain, format.node.len, node_end, format.node });
    if (format.rosetta) |addr| {
        try w.print("[{d},{d}): rosetta addr=", .{ node_end, node_end + @sizeOf(f.Address) });
        try w.hex(&addr);
        try w.print(". [{d},{d}): decoder addr=", .{ node_end + @sizeOf(f.Address), checksum_start });
        try w.hex(&format.decoder.?);
        try w.put(". Read each as code,len,digest then zero padding.\n");
    } else try w.put("No extension: payload ends immediately after node. An extension must contain BOTH addresses, exactly 72 bytes.\n");
    try w.print("[{d},{d}): stored SHA256=", .{ checksum_start, bytes.len });
    try w.hex(bytes[checksum_start..]);
    try w.print(". Compute SHA256 of bytes [0,{d}) and compare all 32 bytes. " ++
        "Then stop: no trailing bytes. This reproduces every byte of the supplied FORMAT file.\n", .{checksum_start});
    if (!std.unicode.utf8ValidateSlice(w.bytes.items)) return error.Corrupt;
    return w.bytes.toOwnedSlice(a);
}
