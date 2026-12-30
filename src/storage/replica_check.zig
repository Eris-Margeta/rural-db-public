//! RU-07 decisions: which table is in force, which statement is believed, which receipts may
//! come in, how many machines hold a record.
//!
//! Pure: no file, no clock, no lock, no allocation. The caller reads the store under its lock
//! and hands in what is compared. Checks run in the order of section 9, the first failure is
//! the answer, and every refusal is a Zig error with the name of section 9. Nothing is accepted
//! by default. Rural never holds a private key: signing is a call the caller hands in.
const std = @import("std");
const builtin = @import("builtin");
const codec = @import("replica_codec.zig");
const receipts = @import("receipt_log.zig");

const P256 = std.crypto.ecc.P256;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const StoreId = codec.StoreId;
const Key = codec.Key;
const Name = codec.Name;
const Position = codec.Position;
const Row = codec.Row;
const Signature = codec.Signature;
const Receipt = receipts.Receipt;

/// n/2 rounded down, n = the order of P-256.
const half_order = [32]u8{
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
};

pub const KeyError = error{KeyInvalid};
pub const SignatureError = error{ HighS, BadSignature };

/// 33 bytes, `02` or `03`, x below the field prime and on the curve. The library alone would
/// also take the single byte `00`, the point at infinity.
pub fn checkKey(bytes: []const u8) KeyError!void {
    _ = try parseKey(bytes);
}

fn parseKey(bytes: []const u8) KeyError!Ecdsa.PublicKey {
    if (bytes.len != 33 or (bytes[0] != 2 and bytes[0] != 3)) return error.KeyInvalid;
    return Ecdsa.PublicKey.fromSec1(bytes) catch error.KeyInvalid;
}

/// T6 and T7. The library alone would also take a high S. A key that is no key verifies nothing.
pub fn checkSignature(key: Key, message: []const u8, raw: Signature) SignatureError!void {
    if (std.mem.order(u8, raw[32..], &half_order) == .gt) return error.HighS;
    const public_key = parseKey(&key) catch return error.BadSignature;
    Ecdsa.Signature.fromBytes(raw).verify(message, public_key) catch return error.BadSignature;
}

/// Steps 3 and 4 of 7.1: a high S becomes `n - S`, and the result must verify with the
/// signer's own public key before anybody sees it.
pub fn finishSignature(message: []const u8, raw: Signature, public_key: Key) error{ KeyInvalid, SignerWrongKey }!Signature {
    try checkKey(&public_key);
    var low = raw;
    if (std.mem.order(u8, raw[32..], &half_order) == .gt)
        low[32..].* = P256.scalar.neg(raw[32..].*, .big) catch return error.SignerWrongKey;
    checkSignature(public_key, message, low) catch return error.SignerWrongKey;
    return low;
}

/// What the operator of this store pinned by hand (7.2).
pub const Pin = struct {
    admin_key: Key,
    /// The lowest table version that may be accepted, 1 or more.
    floor: u64,
};

/// A table that passed `checkTable` or `tableFromDisk`. Make one in no other way: everything
/// below believes its rows. It borrows the bytes, which must not change.
pub const InForce = struct {
    table: codec.Table,

    pub fn find(in_force: InForce, node: Name) ?Row {
        for (0..in_force.table.len()) |i| {
            const row = in_force.table.row(i) catch return null;
            if (row.node.eql(node)) return row;
        }
        return null;
    }

    fn hasKey(in_force: InForce, key: Key) bool {
        for (0..in_force.table.len()) |i| {
            if (std.mem.eql(u8, in_force.table.rowBytes(i)[59..92], &key)) return true;
        }
        return false;
    }
};

/// Identity of a signed table independent of its valid signature encoding.
pub const TableStamp = struct {
    version: u64,
    digest: [32]u8,

    pub fn fromTable(in_force: InForce) TableStamp {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(in_force.table.message(), &digest, .{});
        return .{ .version = in_force.table.version(), .digest = digest };
    }
};

/// Obtain all fields from the trusted enrollment and current authority, not
/// from the restored store being admitted or from a peer's self-description.
pub const AdmissionTrust = struct {
    store_id: StoreId,
    pin: Pin,
    current: TableStamp,
};

pub const AdmissionError = TableError || error{ NoTable, PinDiffers, PolicyUnsynchronized };

/// Recheck verified-on-disk records against the independent current policy.
/// Each handed-over administrator must be authorized by its predecessor, or
/// by the operator's new pin at its floor. A durable, unpromoted handover
/// prevents exposing the prior table as a ready policy.
pub fn checkAdmission(
    trust: AdmissionTrust,
    disk_pin: ?Pin,
    disk_table: ?InForce,
    handovers: []const InForce,
) AdmissionError!TableStamp {
    const pin = disk_pin orelse return error.NoPin;
    if (pin.floor != trust.pin.floor or !std.mem.eql(u8, &pin.admin_key, &trust.pin.admin_key))
        return error.PinDiffers;
    if (trust.current.version == 0 or trust.current.version > codec.max_sequence) return error.Malformed;
    const held = disk_table orelse return error.NoTable;
    if (!std.mem.eql(u8, &held.table.storeId(), &trust.store_id)) return error.WrongStore;
    const actual = TableStamp.fromTable(held);
    if (actual.version < pin.floor or actual.version < trust.current.version) return error.TableReplayed;
    if (handovers.len != 0 and actual.version < handovers[handovers.len - 1].table.version())
        return error.PolicyUnsynchronized;
    if (actual.version > trust.current.version) return error.PolicyUnsynchronized;
    if (!std.mem.eql(u8, &held.table.signedBy(), &held.table.adminKey()) and
        (handovers.len == 0 or handovers[handovers.len - 1].table.version() != actual.version))
        return error.PolicyUnsynchronized;
    if (!std.mem.eql(u8, &actual.digest, &trust.current.digest)) return error.TableForked;

    var previous: ?InForce = null;
    var last_version: u64 = 0;
    var admin = pin.admin_key;
    for (handovers) |handover| {
        if (!std.mem.eql(u8, &handover.table.storeId(), &trust.store_id)) return error.WrongStore;
        const version = handover.table.version();
        if (version <= last_version) return error.TableForked;
        last_version = version;
        if (version > actual.version) return error.PolicyUnsynchronized;
        if (version == actual.version) {
            if (!std.mem.eql(u8, handover.table.message(), held.table.message())) return error.TableForked;
            continue;
        }
        if (previous) |old| try retainRows(old, handover);
        if (version >= pin.floor) {
            if (!std.mem.eql(u8, &handover.table.signedBy(), &admin)) return error.AdminKeyUnknown;
            admin = handover.table.adminKey();
        }
        previous = handover;
    }
    if (!std.mem.eql(u8, &held.table.signedBy(), &admin)) return error.AdminKeyUnknown;
    if (previous) |old| try retainRows(old, held);
    return actual;
}

/// A provider-authenticated device identity to bind to one enrolled row.
pub const DeviceClaim = struct { node: Name, key: Key, machine: codec.Machine };

pub const DeviceError = error{ NodeNotEnrolled, NodeRetired, KeyNotEnrolled, DeviceMismatch, DuplicateDevice };

fn enrolledDevice(table: InForce, claim: DeviceClaim) DeviceError!Row {
    const row = table.find(claim.node) orelse return error.NodeNotEnrolled;
    if (row.closing != null) return error.NodeRetired;
    if (!std.mem.eql(u8, &row.key, &claim.key)) return error.KeyNotEnrolled;
    if (!std.mem.eql(u8, &row.machine, &claim.machine)) return error.DeviceMismatch;
    return row;
}

/// A table may enroll two names on one machine. Such rows cannot establish
/// two distinct device claims in the same peer admission.
pub fn checkPeerDevices(table: InForce, local: DeviceClaim, remote: DeviceClaim) DeviceError![2]Row {
    const first = try enrolledDevice(table, local);
    const second = try enrolledDevice(table, remote);
    if (std.mem.eql(u8, &first.machine, &second.machine)) return error.DuplicateDevice;
    return .{ first, second };
}

/// A verified successor preserves every name and any prior retirement.
pub fn retainRows(old: InForce, next: InForce) error{ Malformed, UnknownVersion, NodeDropped, RetiredRowChanged }!void {
    for (0..old.table.len()) |i| {
        if (next.find((try old.table.row(i)).node) == null) return error.NodeDropped;
    }
    for (0..old.table.len()) |i| {
        if ((try old.table.row(i)).closing == null) continue;
        // Everything but the table version, bytes 16 to 23.
        const same = for (0..next.table.len()) |j| {
            if (std.mem.eql(u8, next.table.rowBytes(j)[24..], old.table.rowBytes(i)[24..])) break true;
        } else false;
        if (!same) return error.RetiredRowChanged;
    }
}

pub const TableError = error{
    UnknownVersion,
    Malformed,
    WrongStore,
    NoPin,
    AdminKeyUnknown,
    HighS,
    BadSignature,
    TableReplayed,
    TableForked,
    KeyInvalid,
    DuplicateKey,
    BadClosingHead,
    NodeDropped,
    RetiredRowChanged,
};

pub const TableAnswer = union(enum) {
    /// The signed bytes are those of the held table. Keep the held one; the signature that
    /// came with this copy was not looked at.
    unchanged,
    accepted: InForce,
};

pub const HeadError = error{
    UnknownVersion,
    Malformed,
    WrongStore,
    NoTable,
    NodeNotEnrolled,
    NodeRetired,
    KeyOfAnotherNode,
    KeyNotEnrolled,
    HighS,
    BadSignature,
    HeadForked,
    HeadConflict,
};

/// What this store already knows about the log a head speaks of.
pub const Known = struct {
    /// The newest head kept from this node.
    kept: ?Position = null,
    /// The store's own copy of the log at the sequence of this head, null when it has no such
    /// record. A position at another sequence is refused too, so a mistake never accepts.
    own: ?Position = null,
};

pub const HeldError = error{
    UnknownVersion,
    Malformed,
    WrongStore,
    NoTable,
    NodeNotEnrolled,
    NodeRetired,
    KeyOfAnotherNode,
    KeyNotEnrolled,
    HighS,
    BadSignature,
    NotComparable,
};

/// The channel: who says that these receipts are the node's.
pub const Proof = union(enum) {
    none,
    /// A head statement of the node, 204 bytes, from anybody.
    head: struct { bytes: []const u8, known: Known = .{} },
    /// The key that the other side proved in the session.
    session: Key,
};

/// The store's own copy of the log that receives the receipts.
pub const OwnCopy = struct {
    /// Its last record.
    end: Position = .empty,
    /// The hashes of its records from the first sequence of the slice on, as far as both go.
    /// Another number of them is refused.
    overlap: []const codec.Hash = &.{},
};

pub const SliceError = HeadError || error{
    OwnLog,
    SourceNotProven,
    SessionKeyNotEnrolled,
    ChainBroken,
    HeadNotReached,
    BeyondSignedHead,
    HeadMismatch,
};

pub const Accepted = struct {
    /// The records the store does not have yet; may be none.
    new: []const Receipt,
    /// The last record of the slice, the empty log for an empty slice.
    end: Position,
};

/// A statement offered as a copy, and this store's own record at the statement's sequence.
pub const Claim = struct {
    kind: enum { head, held },
    bytes: []const u8,
    own: ?Position,
};

/// The program's signing call (`rural_signer`, 7.1). `sign` returns 0 when it signed.
pub const Signer = struct {
    ctx: ?*anyopaque = null,
    sign: *const fn (ctx: ?*anyopaque, message: []const u8, out: *Signature) i32,
    public_key: Key,
};

/// One log as read under the store's lock.
pub const LogState = struct {
    /// The last record that outlives a crash. Only this one is ever signed.
    durable: Position,
    /// The last record written. It can vanish in a crash, so it is never signed.
    newest: Position,
    /// The handle is fenced after a failed sync.
    fenced: bool,
};

pub const SignError = error{
    NoSigner,
    KeyInvalid,
    WrongStore,
    NodeRetired,
    OutcomeUnknown,
    OwnLog,
    NothingHeld,
    Malformed,
    SignerFailed,
    SignerWrongKey,
};

pub fn Signed(comptime len: usize) type {
    return struct {
        bytes: [len]u8,
        /// False when no peer will accept it yet: the table does not name this key (7.3).
        enrolled: bool,
    };
}

/// The broken variants of formal/RuralSignedHeads.tla. Each leaves out one check, so that a
/// test can show which test notices. They do not compile outside a test build.
pub const Broken = enum {
    none,
    forged_receipt_accepted,
    unenrolled_key_accepted,
    one_machine_counts_twice,
    head_above_durable_mark,
    old_table_replayed,
};

const real = Checks(.none);
pub const checkTable = real.checkTable;
pub const tableFromDisk = real.tableFromDisk;
pub const checkHead = real.checkHead;
pub const checkHeld = real.checkHeld;
pub const checkSlice = real.checkSlice;
pub const countMachines = real.countMachines;
pub const signHead = real.signHead;
pub const signHeld = real.signHeld;

pub fn Checks(comptime broken: Broken) type {
    if (broken != .none and !builtin.is_test) @compileError("a broken variant is for tests only");
    return struct {
        /// T1 to T15: may this table take the place of `held`?
        pub fn checkTable(store_id: StoreId, bytes: []const u8, pin: ?Pin, held: ?InForce) TableError!TableAnswer {
            const table = try codec.Table.decode(bytes);
            if (!std.mem.eql(u8, &table.storeId(), &store_id)) return error.WrongStore;
            if (held) |h| {
                if (!std.mem.eql(u8, &h.table.storeId(), &store_id)) return error.WrongStore;
                if (std.mem.eql(u8, h.table.message(), table.message())) return .unchanged;
            }
            const pinned = pin orelse return error.NoPin;
            // The key in force (7.2).
            const admin_key = if (held) |h|
                (if (h.table.version() < pinned.floor) pinned.admin_key else h.table.adminKey())
            else
                pinned.admin_key;
            if (!std.mem.eql(u8, &table.signedBy(), &admin_key)) return error.AdminKeyUnknown;
            try checkSignature(admin_key, table.message(), table.signature());
            if (broken != .old_table_replayed) {
                if (table.version() < pinned.floor) return error.TableReplayed;
                if (held) |h| if (table.version() < h.table.version()) return error.TableReplayed;
            }
            if (held) |h| if (table.version() == h.table.version()) return error.TableForked;
            try checkContents(table);
            if (held) |h| try retainRows(h, .{ .table = table });
            return .{ .accepted = .{ .table = table } };
        }

        /// The table this store itself accepted and wrote down earlier. The trust comes from the
        /// place it was read from. The checks find damage, not an old or a foreign table: never
        /// call this with bytes that somebody sent.
        pub fn tableFromDisk(store_id: StoreId, bytes: []const u8) TableError!InForce {
            const table = try codec.Table.decode(bytes);
            if (!std.mem.eql(u8, &table.storeId(), &store_id)) return error.WrongStore;
            try checkSignature(table.signedBy(), table.message(), table.signature());
            try checkContents(table);
            return .{ .table = table };
        }

        /// T10 to T13, each over the whole table before the next.
        fn checkContents(table: codec.Table) TableError!void {
            try table.checkRows();
            const signed_by = table.signedBy();
            const admin_key = table.adminKey();
            try checkKey(&admin_key);
            for (0..table.len()) |i| try checkKey(table.rowBytes(i)[59..92]);
            for (0..table.len()) |i| {
                const key = table.rowBytes(i)[59..92];
                if (std.mem.eql(u8, key, &signed_by) or std.mem.eql(u8, key, &admin_key)) return error.DuplicateKey;
                for (0..i) |j| if (std.mem.eql(u8, key, table.rowBytes(j)[59..92])) return error.DuplicateKey;
            }
            for (0..table.len()) |i| {
                const row = try table.row(i);
                const closing = row.closing orelse continue;
                if (closing.at.seq == 0) continue;
                const head: codec.Head = .{ .store_id = table.storeId(), .key = row.key, .node = row.node, .at = closing.at };
                checkSignature(row.key, &try head.message(), closing.signature) catch return error.BadClosingHead;
            }
        }

        fn usable(store_id: StoreId, table: ?InForce) error{ WrongStore, NoTable }!InForce {
            const in_force = table orelse return error.NoTable;
            if (!std.mem.eql(u8, &in_force.table.storeId(), &store_id)) return error.WrongStore;
            return in_force;
        }

        /// H5 to H8: the signer's row is active, the key is the one in it, the signature is by it.
        fn checkSigner(in_force: InForce, row: Row, key: Key, bytes: []const u8) error{ NodeRetired, KeyOfAnotherNode, KeyNotEnrolled, HighS, BadSignature }!void {
            if (row.closing != null) return error.NodeRetired;
            if (broken != .unenrolled_key_accepted and !std.mem.eql(u8, &row.key, &key))
                return if (in_force.hasKey(key)) error.KeyOfAnotherNode else error.KeyNotEnrolled;
            const split = bytes.len - codec.signature_len;
            try checkSignature(key, bytes[0..split], bytes[split..][0..codec.signature_len].*);
        }

        /// H1 to H10. On `HeadForked` the caller has both heads in its hands: they are the proof.
        pub fn checkHead(store_id: StoreId, bytes: []const u8, table: ?InForce, known: Known) HeadError!codec.Head {
            const head = try codec.Head.decode(bytes);
            if (!std.mem.eql(u8, &head.store_id, &store_id)) return error.WrongStore;
            const in_force = try usable(store_id, table);
            const row = in_force.find(head.node) orelse return error.NodeNotEnrolled;
            try checkSigner(in_force, row, head.key, bytes);
            if (known.kept) |kept| if (kept.seq == head.at.seq and !kept.eql(head.at)) return error.HeadForked;
            if (known.own) |own| if (!own.eql(head.at)) return error.HeadConflict;
            return head;
        }

        /// H1 to H8 with the holder's row, then the comparison with this store's own record at
        /// the statement's sequence. No such record, or another one there, is `NotComparable`.
        pub fn checkHeld(store_id: StoreId, bytes: []const u8, table: ?InForce, own: ?Position) HeldError!codec.Held {
            const held = try codec.Held.decode(bytes);
            if (!std.mem.eql(u8, &held.store_id, &store_id)) return error.WrongStore;
            const in_force = try usable(store_id, table);
            const row = in_force.find(held.holder) orelse return error.NodeNotEnrolled;
            if (in_force.find(held.node) == null) return error.NodeNotEnrolled;
            try checkSigner(in_force, row, held.key, bytes);
            const record = own orelse return error.NotComparable;
            if (!record.eql(held.at)) return error.NotComparable;
            return held;
        }

        /// I1 to I8: may these receipts of `node` come into this store? All of them or none.
        /// `records` are in the order of their sequence, without repeats.
        pub fn checkSlice(
            store_id: StoreId,
            local: Name,
            node: Name,
            table: ?InForce,
            proof: Proof,
            records: []const Receipt,
            own: OwnCopy,
        ) SliceError!Accepted {
            if (node.eql(local)) return error.OwnLog;
            const row: ?Row = if (table != null) (try usable(store_id, table)).find(node) else null;
            const closing: ?codec.Closing = if (row) |r| r.closing else null;
            // How far the slice must go and with which hash; null = N itself is talking.
            const limit: ?Position = switch (proof) {
                .none => if (closing) |c| c.at else return error.SourceNotProven,
                .head => |given| if (closing) |c| c.at else head: {
                    const head = try @This().checkHead(store_id, given.bytes, table, given.known);
                    // A true head of somebody else proves nothing about this node.
                    if (!head.node.eql(node)) return error.SourceNotProven;
                    break :head head.at;
                },
                .session => |key| session: {
                    const r = row orelse return error.SessionKeyNotEnrolled;
                    if (closing != null or !std.mem.eql(u8, &r.key, &key)) return error.SessionKeyNotEnrolled;
                    break :session null;
                },
            };
            const accepted = try checkChain(node, records, own);
            if (limit) |head| {
                if (accepted.end.seq < head.seq) return error.HeadNotReached;
                if (accepted.end.seq > head.seq) return error.BeyondSignedHead;
                if (broken != .forged_receipt_accepted and !accepted.end.eql(head)) return error.HeadMismatch;
            }
            return accepted;
        }

        /// I5. Every hash is computed again from the bytes, so an equal hash is an equal record.
        fn checkChain(node: Name, records: []const Receipt, own: OwnCopy) error{ChainBroken}!Accepted {
            if (records.len == 0) return .{ .new = records, .end = .empty };
            const first = records[0].seq;
            if (first == 0 or first > codec.max_sequence or own.end.seq > codec.max_sequence) return error.ChainBroken;
            if (first > own.end.seq + 1) return error.ChainBroken;
            const here: usize = @intCast(@min(records.len, own.end.seq + 1 - first));
            if (own.overlap.len != here) return error.ChainBroken;
            var end: Position = .{ .seq = first - 1, .hash = if (here == 0) own.end.hash else records[0].prev };
            for (records, 0..) |record, i| {
                if (record.seq > codec.max_sequence) return error.ChainBroken;
                if (!receipts.v1.verifyNext(node.slice(), end.seq, end.hash, record)) return error.ChainBroken;
                end = .{ .seq = record.seq, .hash = record.hash };
                if (i < here and !std.mem.eql(u8, &own.overlap[i], &record.hash)) return error.ChainBroken;
                if (record.seq == own.end.seq and !end.eql(own.end)) return error.ChainBroken;
            }
            return .{ .new = records[here..], .end = end };
        }

        /// Section 6: on how many different machines is record `seq` of `node` safe, under the
        /// table held now? `durable` is the local store's own durable mark in that log. Claims
        /// that do not pass, or are about something else, are not counted.
        pub fn countMachines(
            store_id: StoreId,
            table: ?InForce,
            node: Name,
            seq: u64,
            local: Name,
            durable: Position,
            claims: []const Claim,
        ) error{ WrongStore, NoTable }!usize {
            const in_force = try usable(store_id, table);
            if (seq == 0) return 0;
            var signers: std.StaticBitSet(codec.max_rows) = .initEmpty();
            if (durable.seq >= seq) mark(in_force, local, &signers);
            for (claims) |claim| switch (claim.kind) {
                .head => {
                    if (claim.own == null) continue;
                    const head = @This().checkHead(store_id, claim.bytes, table, .{ .own = claim.own }) catch continue;
                    if (head.node.eql(node) and head.at.seq >= seq) mark(in_force, head.node, &signers);
                },
                .held => {
                    const held = @This().checkHeld(store_id, claim.bytes, table, claim.own) catch continue;
                    if (held.node.eql(node) and held.at.seq >= seq) mark(in_force, held.holder, &signers);
                },
            };
            if (broken == .one_machine_counts_twice) return signers.count();
            var machines: usize = 0;
            for (0..in_force.table.len()) |i| {
                if (!signers.isSet(i)) continue;
                const seen = for (0..i) |j| {
                    if (signers.isSet(j) and std.mem.eql(u8, in_force.table.rowBytes(i)[92..108], in_force.table.rowBytes(j)[92..108])) break true;
                } else false;
                if (!seen) machines += 1;
            }
            return machines;
        }

        fn mark(in_force: InForce, node: Name, signers: *std.StaticBitSet(codec.max_rows)) void {
            for (0..in_force.table.len()) |i| {
                const row = in_force.table.row(i) catch return;
                if (row.node.eql(node) and row.closing == null) signers.set(i);
            }
        }

        /// S1 to S6: the head statement of the local node at its durable mark. Call it without
        /// the store's lock; the signer may be slow.
        pub fn signHead(store_id: StoreId, local: Name, table: ?InForce, log: LogState, signer: ?Signer) SignError!Signed(codec.head_len) {
            const ready = try prepare(store_id, local, table, log, signer);
            const at = if (broken == .head_above_durable_mark) log.newest else log.durable;
            const head: codec.Head = .{ .store_id = store_id, .key = ready.signer.public_key, .node = local, .at = at };
            const message = head.message() catch return error.Malformed;
            return .{ .bytes = message ++ try callSigner(ready.signer, &message), .enrolled = ready.enrolled };
        }

        /// S1 to S8: the held statement of the local node for the log of `node`.
        pub fn signHeld(store_id: StoreId, local: Name, node: Name, table: ?InForce, log: LogState, signer: ?Signer) SignError!Signed(codec.held_len) {
            const ready = try prepare(store_id, local, table, log, signer);
            if (node.eql(local)) return error.OwnLog;
            if (log.durable.seq == 0) return error.NothingHeld;
            const held: codec.Held = .{ .store_id = store_id, .key = ready.signer.public_key, .holder = local, .node = node, .at = log.durable };
            const message = held.message() catch return error.Malformed;
            return .{ .bytes = message ++ try callSigner(ready.signer, &message), .enrolled = ready.enrolled };
        }

        /// S1 to S4.
        fn prepare(store_id: StoreId, local: Name, table: ?InForce, log: LogState, signer: ?Signer) SignError!struct { signer: Signer, enrolled: bool } {
            const given = signer orelse return error.NoSigner;
            try checkKey(&given.public_key);
            var enrolled = false;
            if (table) |in_force| {
                if (!std.mem.eql(u8, &in_force.table.storeId(), &store_id)) return error.WrongStore;
                if (in_force.find(local)) |row| {
                    if (row.closing != null) return error.NodeRetired;
                    enrolled = std.mem.eql(u8, &row.key, &given.public_key);
                }
            }
            if (log.fenced) return error.OutcomeUnknown;
            return .{ .signer = given, .enrolled = enrolled };
        }

        fn callSigner(signer: Signer, message: []const u8) error{ KeyInvalid, SignerFailed, SignerWrongKey }!Signature {
            var raw: Signature = @splat(0);
            if (signer.sign(signer.ctx, message, &raw) != 0) return error.SignerFailed;
            return finishSignature(message, raw, signer.public_key);
        }
    };
}
