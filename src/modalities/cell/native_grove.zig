//! Source-native adapter. The named grove module is the one actual ABI engine;
//! do not also link an independently built Grove archive into this composition.
const builtin = @import("builtin");
const cell = @import("cell");
const grove = @import("grove");
const EnginePointer = @typeInfo(@TypeOf(grove.retainReadView)).@"fn".params[0].type.?;
var observer: if (builtin.is_test) ?*const fn (EnginePointer) void else void = if (builtin.is_test) null else {};

/// Test-only fault-seam observer, erased from production instantiations.
pub fn setFixtureObserver(callback: ?*const fn (EnginePointer) void) void {
    if (!builtin.is_test) @compileError("native fixture observer is unavailable in production builds");
    observer = callback;
}
const Backend = struct {
    pub const Lease = grove.NativeReadView;
    pub fn capture(engine: anytype, hash: cell.Hash, scratch: []u8) !Lease {
        const owner: EnginePointer = @ptrCast(@alignCast(engine));
        // Only immutable admitted configuration is used, under CELL's mutex.
        const uuid = owner.arena.options.store_id orelse return error.IdentityMismatch;
        if (builtin.is_test) if (observer) |observe| observe(owner);
        return grove.retainReadView(owner, uuid, hash, scratch);
    }
};
const Adapter = cell.NativeAdapter(Backend);
pub const View = Adapter.View;
pub const Value = Adapter.Value;
pub const Row = Adapter.NativeRow;
pub const Page = Adapter.NativePage;
pub const Scratch = Adapter.Scratch;
pub const Budget = Adapter.Budget;
pub const Cancel = Adapter.Cancel;
pub const capture = Adapter.capture;
