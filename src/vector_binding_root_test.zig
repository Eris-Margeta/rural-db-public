//! V-P5-REGISTER test root for the accepted P5-r2 leaf src/service/vector_binding.zig.
//! Import-only, no logic. It sits at src/ so the leaf's relative imports
//! (../query/vector_search.zig, ../model/canonical_value.zig) stay inside the
//! module path (precedent: src/vector_size_gate_measure_test.zig). It does NOT
//! import "rural", so no file is in two modules.
test {
    _ = @import("service/vector_binding.zig");
}
