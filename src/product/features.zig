//! Compile-time product capability declaration. It differentiates planned
//! protocol behavior from route-level implementation status.

pub const Feature = enum {
    ordinary_documents,
    versioned_schemas,
    typed_relations,
    immutable_branches,
    local_intake,
    compass,
    synthetic_credit,
    native_lenses,
    oracle_mcp,
    backup_restore,
};

pub const Stage = enum { specified, implemented, verified };

pub fn stage(feature: Feature) Stage {
    _ = feature;
    return .specified;
}

test "new product features never claim implementation by declaration" {
    try @import("std").testing.expectEqual(Stage.specified, stage(.ordinary_documents));
}
