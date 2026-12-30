//! RURAL's initial storage/protocol building blocks. This is not a database server.
pub const nm2_catalog_codec = @import("storage/nm2_catalog_codec.zig");
pub const kv = @import("kv/root.zig");
pub const paged_store = @import("storage/paged_store.zig");
pub const paged_cache = @import("storage/paged_cache.zig");
pub const paged_manifest = @import("storage/paged_manifest.zig");
pub const receipt_epochs = @import("engine/receipt_epochs.zig");
pub const ram = @import("ram.zig");
pub const work_pipeline = @import("work/pipeline.zig");
pub const contracts = @import("contracts.zig");
pub const product_version = @import("product_version.zig");
pub const performance_contract = @import("performance/contract.zig");
pub const grant_envelope = @import("storage/grant_envelope.zig");
pub const transactions = @import("storage/transaction_commit.zig");
pub const transaction_dispatch = @import("storage/transaction_dispatch.zig");
pub const transaction_server = @import("server/core.zig");
pub const transaction_listener = @import("server/listener.zig");
pub const transaction_client = @import("server/client.zig");
pub const legacy_client = @import("server/legacy_client.zig");
pub const grant_journal = @import("storage/grant_journal.zig");
pub const large_object = @import("storage/large_object.zig");
pub const large_writer = @import("storage/large_writer.zig");
pub const large_upload = @import("storage/large_upload.zig");
pub const large_range = @import("storage/large_range.zig");
pub const store_frame = @import("storage/store_frame.zig");
pub const store_payload = @import("storage/store_payload.zig");
pub const peer_frames = @import("service/peer_frames.zig");
pub const peer_session = @import("service/peer_session.zig");
pub const peer_hello = @import("service/peer_hello.zig");
pub const peer_inbox = @import("service/peer_inbox.zig");
pub const peer_records = @import("service/peer_records.zig");
pub const peer_export = @import("service/peer_export.zig");
pub const peer_pull = @import("service/peer_pull.zig");
pub const peer_objects = @import("service/peer_objects.zig");
pub const object_transfer = @import("service/object_transfer.zig");
pub const peer_policy = @import("service/peer_policy.zig");
pub const peer_policy_channel = @import("service/peer_policy_channel.zig");
pub const peer_rejoin = @import("service/peer_rejoin.zig");
pub const peer_reseed = @import("service/peer_reseed.zig");
/// Opt-in development API. No listener, installed service or stable wire
/// contract. Use only with explicitly configured test peers.
pub const experimental_pipe = struct {
    pub const grants = @import("storage/authority_grant.zig");
    pub const adapter = @import("service/peer_pipe.zig");
    pub const declaration = @import("service/pipe_declaration.zig");
    pub const Identity = @import("transport/pipe_handshake.zig").Identity;
    pub const Direction = @import("transport/pipe_frame.zig").Direction;
    pub const Journal = @import("service/pipe_counters.zig").Journal;
    pub const Meter = @import("service/pipe_meter.zig").Meter;
    pub const Registry = @import("service/pipe_registry.zig").Registry;
    pub const Confirmation = @import("service/pipe_confirmation.zig").Confirmation;
    pub const stream = @import("transport/pipe_tcp.zig");
};
pub const sealed_object = @import("security/sealed_object.zig");
pub const rotation = @import("storage/rotation_journal.zig");
pub const rotation_plan = @import("security/rotation_plan.zig");
pub const rotation_verify = @import("security/rotation_verify.zig");
pub const custody_placement = @import("storage/custody_placement.zig");
pub const custody_record = @import("storage/custody_record.zig");
pub const custody_journal = @import("storage/custody_journal.zig");
pub const custody_receipts = @import("storage/custody_receipts.zig");
pub const custody_marks = @import("storage/custody_marks.zig");
pub const coded_custody = @import("storage/coded_custody.zig");
pub const scrub = @import("storage/scrub.zig");
pub const repair = @import("storage/repair.zig");
pub const derived_rebuild = @import("storage/derived_rebuild.zig");
pub const collection = @import("storage/collection.zig");
pub const replica_import = @import("storage/replica_import.zig");
pub const grove_arena = @import("storage/arena.zig");
pub const grove_tree_seal = @import("storage/tree_seal.zig");
pub const grove_receipt_log = @import("storage/receipt_log.zig");
pub const persistent_map = @import("storage/persistent_map.zig");
pub const log_frame = @import("storage/frame.zig");
pub const journal = @import("storage/journal.zig");
pub const store_limits = @import("storage/store_limits.zig");
pub const state_engine = @import("engine/state.zig");
pub const checkpoint = @import("storage/checkpoint.zig");
pub const checkpoint_image = @import("engine/checkpoint_image.zig");
pub const intent_codec = @import("engine/intent_codec.zig");
pub const database = @import("engine/database.zig");
pub const embedded = @import("embedded.zig");
pub const mcp_framing = @import("mcp/framing.zig");
pub const http_transport = @import("transport/http.zig");
pub const receipt_feed_policy = @import("product/receipt_feed_policy.zig");
pub const cell_profile = @import("product/cell_profile.zig");
pub const product_contracts = @import("product/contracts.zig");
pub const product_wire = @import("product/wire.zig");
pub const product_limits = @import("product/limits.zig");
pub const product_features = @import("product/features.zig");
pub const service_wiring = @import("service/wiring.zig");
pub const service_application_port = @import("service/application_port.zig");
pub const service_authority = @import("service/authority.zig");
pub const service_runtime = @import("service/runtime.zig");
pub const service_server = @import("service/server.zig");
pub const service_loopback = @import("transport/loopback.zig");
pub const document = @import("model/document.zig");
pub const document_schema = @import("model/schema.zig");
pub const document_index = @import("model/index.zig");
pub const documents = @import("commands/documents.zig");
pub const client = @import("client/client.zig");
pub const client_connection = @import("client/connection.zig");
pub const vector_search = @import("query/vector_search.zig");
pub const vector_formats = @import("query/vector_formats.zig");
pub const vector_merkle = @import("query/vector_merkle.zig");
pub const canopy_vector_definition2 = @import("modalities/canopy/vector/definition2.zig");
pub const canopy_vector_truth_segment = @import("modalities/canopy/vector/truth_segment.zig");
pub const canopy_vector_merkle_threads = @import("modalities/canopy/vector/merkle_threads.zig");
pub const canopy_vector_manifest = @import("modalities/canopy/vector/manifest.zig");
pub const canopy_vector_derived_catalog = @import("modalities/canopy/vector/derived_catalog.zig");
pub const canopy_vector_q8 = @import("modalities/canopy/vector/q8.zig");
pub const canopy_vector_kernels = @import("modalities/canopy/vector/kernels.zig");
pub const canopy_vector_ports = @import("modalities/canopy/vector/ports.zig");
pub const canopy_vector_port_arena = @import("modalities/canopy/vector/port_arena.zig");
pub const canopy_vector_store = @import("modalities/canopy/vector/store.zig");
pub const canopy_vector_interval_lanes = @import("modalities/canopy/vector/interval_lanes.zig");
pub const canopy_vector_search_exact = @import("modalities/canopy/vector/search_exact.zig");
pub const canopy_vector_prng = @import("modalities/canopy/vector/prng.zig");
pub const canopy_vector_rotation = @import("modalities/canopy/vector/rotation.zig");
pub const canopy_vector_graph_build = @import("modalities/canopy/vector/graph_build.zig");
pub const canopy_vector_shard_merge = @import("modalities/canopy/vector/shard_merge.zig");
pub const service_vector_ops = @import("service/vector_ops.zig");
pub const canopy_vector_bits = @import("modalities/canopy/vector/bits.zig");
pub const hnsw_counted_experiment = @import("query/hnsw_counted_experiment.zig");
pub const hnsw_counted_query = @import("query/hnsw_counted_query.zig");
pub const hnsw_counted_builder = @import("query/hnsw_counted_builder.zig");
pub const hnsw_counted_source = @import("query/hnsw_counted_source.zig");
pub const hnsw_counted_codec = @import("query/hnsw_counted_codec.zig");
pub const hnsw = @import("query/hnsw.zig");
pub const sql_select = @import("query/sql_select.zig");
pub const query_plan = @import("query/plan.zig");
pub const query_execute = @import("query/execute.zig");
pub const query_cursor = @import("query/cursor.zig");
pub const graph_relations = @import("graph/relations.zig");
pub const graph_compact_experiment = @import("graph/compact_experiment.zig");
pub const backup = @import("storage/backup.zig");
pub const restore = @import("storage/restore.zig");
pub const replacement = @import("storage/replacement.zig");
pub const writer_witness = @import("storage/writer_witness.zig");
pub const register_handover = @import("storage/register_handover.zig");
pub const upgrade_readiness = @import("service/upgrade_readiness.zig");
pub const upgrade_conversion = @import("storage/upgrade_conversion.zig");
pub const register_consensus = @import("service/register_consensus.zig");
pub const compact = @import("storage/compact.zig");
pub const visual_platform = @import("visual/platform.zig");
pub const visual_app_state = @import("visual/app_state.zig");
pub const visual_io_worker = @import("visual/io_worker.zig");
pub const visual_input = @import("visual/input.zig");
pub const visual_telemetry = @import("visual/telemetry.zig");
pub const visual_render2d = @import("visual/render2d.zig");
pub const visual_inspector = @import("visual/inspector.zig");
pub const visual_forms = @import("visual/forms.zig");
pub const visual_theme = @import("visual/theme.zig");
pub const visual_lens3d = @import("visual/lens3d.zig");
pub const visual_record_lens = @import("visual/record_lens.zig");
pub const branch_catalog = @import("branches/catalog.zig");
pub const branch_pins = @import("branches/pins.zig");
pub const branch_merge = @import("branches/merge.zig");
pub const visual_branches = @import("visual/branches.zig");
pub const intent_records = @import("intent/records.zig");
pub const intent_compass = @import("intent/compass.zig");
pub const intent_mandate = @import("intent/mandate.zig");
pub const intent_templates = @import("intent/templates.zig");
pub const mcp_server = @import("mcp/server.zig");
pub const mcp_tools = @import("mcp/tools.zig");
pub const mcp_stdio = @import("mcp/stdio.zig");
pub const economy_ledger = @import("economy/ledger.zig");
pub const economy_intent = @import("economy/intent.zig");
pub const economy_simulator = @import("economy/simulator.zig");
pub const visual_live = @import("visual/live.zig");
pub const visual_sky = @import("visual/sky.zig");
pub const visual_compass = @import("visual/compass.zig");
pub const visual_economy = @import("visual/economy.zig");
pub const intake = @import("sky/intake.zig");
pub const durable_intake = @import("sky/durable.zig");
pub const outbox = @import("sky/outbox.zig");
pub const analytics = @import("sky/analytics.zig");
pub const analytics_metrics = @import("sky/metrics.zig");
pub const analytics_windows = @import("sky/windows.zig");
pub const project_import = @import("import/project.zig");

test {
    _ = @import("service/entry_test.zig");
    _ = @import("u1118_documents_crud_test.zig");
    _ = @import("u1118_ledger_promise_test.zig");
    _ = @import("u1118_snapshot_leases_test.zig");
    @import("std").testing.refAllDecls(@This());
}

pub const schema_catalog = @import("model/catalog.zig");
pub const snapshot_inventory = @import("model/inventory.zig");
pub const service_profile = @import("service/profile.zig");
pub const control_catalog = @import("service/control_catalog.zig");
pub const service_intent = @import("service/intent.zig");
pub const service_application = @import("service/application.zig");
pub const service_snapshot_leases = @import("service/snapshot_leases.zig");
pub const service_commit_queue = @import("service/commit_queue.zig");

pub const client_session = @import("client/session.zig");
pub const client_view = @import("client/view.zig");
pub const visual_service_worker = @import("visual/service_worker.zig");

pub const client_mutation = @import("client/mutation.zig");
pub const visual_mutation_worker = @import("visual/mutation_worker.zig");

pub const client_pending = @import("client/pending.zig");

pub const mcp_local = @import("mcp/local.zig");

pub const visual_editor = @import("visual/editor.zig");

pub const client_relations = @import("client/relations.zig");
pub const visual_relations = @import("visual/relations.zig");

pub const sky_catalog = @import("sky/catalog.zig");
pub const sky_events = @import("sky/events.zig");
pub const event_segments = @import("storage/event_segments.zig");
pub const event_manifest = @import("storage/event_manifest.zig");
pub const sky_partition = @import("sky/partition.zig");
pub const request_hash = @import("product/request_hash.zig");
pub const sky_producer = @import("client/producer.zig");

pub const engine_history = @import("engine/history.zig");
pub const client_branches = @import("client/branches.zig");
pub const client_sky = @import("client/sky.zig");

pub const document_merge = @import("branches/documents.zig");
pub const client_merge = @import("client/merge.zig");

pub const visual_merge = @import("visual/merge.zig");

pub const service_recovery = @import("service/recovery.zig");
pub const launcher = @import("launcher/main.zig");

pub const client_compass = @import("client/compass.zig");
pub const visual_compass_panel = @import("visual/compass_panel.zig");

pub const intent_consent = @import("intent/consent.zig");
pub const service_mandates = @import("service/mandates.zig");

pub const client_mandates = @import("client/mandates.zig");
pub const visual_mandate_panel = @import("visual/mandate_panel.zig");

pub const economy_records = @import("economy/records.zig");
pub const service_wallet = @import("service/wallet.zig");

pub const client_wallet = @import("client/wallet.zig");
pub const visual_wallet_panel = @import("visual/wallet_panel.zig");

pub const intent_proposals = @import("intent/proposals.zig");
pub const service_proposals = @import("service/proposals.zig");

pub const client_proposals = @import("client/proposals.zig");
pub const visual_proposal_panel = @import("visual/proposal_panel.zig");

pub const work_types = @import("work/types.zig");
pub const work_authority = @import("work/authority.zig");
pub const work_lifecycle = @import("work/lifecycle.zig");
pub const work_contribution = @import("work/contribution.zig");
pub const work_records = @import("work/records.zig");
pub const service_work = @import("service/work.zig");

pub const security_envelope = @import("security/envelope.zig");
pub const key_lifecycle = @import("security/key_lifecycle.zig");
pub const sealed_session = @import("security/sealed_session.zig");

pub const numeric_kv = @import("model/numeric_kv.zig");

pub const read_view = @import("engine/read_view.zig");

pub const paged_history = @import("storage/paged_history.zig");
pub const paged_receipts = @import("storage/paged_receipts.zig");

pub const index_custody = @import("service/index_custody.zig");

pub const native_backend = @import("storage/native_backend.zig");

pub const pq_provider = @import("security/pq_provider.zig");

pub const work_maintenance = @import("work/maintenance.zig");

pub const selective_replication = @import("model/selective_replication.zig");
