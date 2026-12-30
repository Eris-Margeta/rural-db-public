//! V-P5-REGISTER test root for the V-SCOPE-INVALIDATION tests
//! src/service/vector_binding_scope_test.zig (that file lands with
//! V-SCOPE-INVALIDATION, queued directly after this unit). Import-only, no
//! logic; at src/ for the module path; does NOT import "rural".
test {
    _ = @import("service/vector_binding_scope_test.zig");
}
