"""Shared telemetry event type constants."""

KEY_GENERATED = "key_generated"
SUBORDINATES_INITIALIZED = "subordinates_initialized"
CADDY_STARTED = "caddy_started"
ENTITY_CONFIG_SERVED = "entity_config_served"
SUBORDINATE_STATEMENT_SERVED = "subordinate_statement_served"
SUBORDINATE_LIST_SERVED = "subordinate_list_served"
TRUST_CHAIN_ASSEMBLED = "trust_chain_assembled"
TRUST_CHAIN_VERIFIED = "trust_chain_verified"
TRUST_CHAIN_FAILED = "trust_chain_failed"
METADATA_POLICY_APPLIED = "metadata_policy_applied"
OPA_POLICY_EVALUATED = "opa_policy_evaluated"
LEAF_PROVISIONED = "leaf_provisioned"
CADDY_ROUTE_ADDED = "caddy_route_added"
ARTIFACT_PUSH_REQUESTED = "artifact_push_requested"
ARTIFACT_PUSH_COMPLETED = "artifact_push_completed"
ARTIFACT_PUSH_DENIED = "artifact_push_denied"
DEMO_PHASE_STARTED = "demo_phase_started"
ERROR = "error"

PHASES = {
    "startup": "Startup",
    "phase1": "Phase 1: Static Federation Entities",
    "phase2": "Phase 2: Dynamic Leaf Provisioning",
    "phase3": "Phase 3: Cross-Organizational Authentication",
}
