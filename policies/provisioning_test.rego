package provisioning

import rego.v1

# Test: Alice can provision under her namespace
test_alice_provisions_registry_alice if {
    allow with input as {
        "requester": "https://alice.federation.chadig.com",
        "leaf_hostname": "registry.alice",
        "entity_types": ["federation_entity", "oauth_resource"],
        "trust_chain_claims": {"iss": "https://alice.federation.chadig.com"},
    }
}

# Test: Bob can provision under his namespace
test_bob_provisions_builders_bob if {
    allow with input as {
        "requester": "https://bob.federation.chadig.com",
        "leaf_hostname": "builders.bob",
        "entity_types": ["federation_entity", "openid_relying_party"],
        "trust_chain_claims": {"iss": "https://bob.federation.chadig.com"},
    }
}

# Test: Alice cannot provision under Bob's namespace
test_alice_cannot_provision_under_bob if {
    not allow with input as {
        "requester": "https://alice.federation.chadig.com",
        "leaf_hostname": "evil.bob",
        "entity_types": ["federation_entity"],
        "trust_chain_claims": {"iss": "https://alice.federation.chadig.com"},
    }
}

# Test: Bob cannot provision under Alice's namespace
test_bob_cannot_provision_under_alice if {
    not allow with input as {
        "requester": "https://bob.federation.chadig.com",
        "leaf_hostname": "registry.alice",
        "entity_types": ["federation_entity"],
        "trust_chain_claims": {"iss": "https://bob.federation.chadig.com"},
    }
}

# Test: Random entity cannot provision anything
test_unknown_entity_denied if {
    not allow with input as {
        "requester": "https://mallory.federation.chadig.com",
        "leaf_hostname": "evil.mallory",
        "entity_types": ["federation_entity"],
        "trust_chain_claims": {"iss": "https://mallory.federation.chadig.com"},
    }
}

# Test: Deeply nested leaf hostname
test_alice_nested_leaf if {
    allow with input as {
        "requester": "https://alice.federation.chadig.com",
        "leaf_hostname": "api.registry.alice",
        "entity_types": ["federation_entity"],
        "trust_chain_claims": {"iss": "https://alice.federation.chadig.com"},
    }
}
