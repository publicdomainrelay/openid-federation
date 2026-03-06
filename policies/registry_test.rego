package registry

import rego.v1

# Test: Bob's builder can push artifacts
test_bob_builder_push_allowed if {
    allow with input as {
        "requester": "https://builders.bob.federation.chadig.com",
        "audience": "https://registry.alice.federation.chadig.com",
        "trust_chain_subject": {
            "iss": "https://builders.bob.federation.chadig.com",
            "authority_hints": ["https://bob.federation.chadig.com"],
        },
        "action": "push_artifact",
    }
}

# Test: Alice's entity cannot push (wrong organization)
test_alice_entity_push_denied if {
    not allow with input as {
        "requester": "https://registry.alice.federation.chadig.com",
        "audience": "https://registry.alice.federation.chadig.com",
        "trust_chain_subject": {
            "iss": "https://registry.alice.federation.chadig.com",
            "authority_hints": ["https://alice.federation.chadig.com"],
        },
        "action": "push_artifact",
    }
}

# Test: Wrong action denied
test_delete_action_denied if {
    not allow with input as {
        "requester": "https://builders.bob.federation.chadig.com",
        "audience": "https://registry.alice.federation.chadig.com",
        "trust_chain_subject": {
            "iss": "https://builders.bob.federation.chadig.com",
            "authority_hints": ["https://bob.federation.chadig.com"],
        },
        "action": "delete_artifact",
    }
}

# Test: Bob's builder with read action denied
test_read_action_denied if {
    not allow with input as {
        "requester": "https://builders.bob.federation.chadig.com",
        "audience": "https://registry.alice.federation.chadig.com",
        "trust_chain_subject": {
            "iss": "https://builders.bob.federation.chadig.com",
            "authority_hints": ["https://bob.federation.chadig.com"],
        },
        "action": "read_artifact",
    }
}

# Test: Unknown entity denied
test_unknown_entity_denied if {
    not allow with input as {
        "requester": "https://mallory.evil.com",
        "audience": "https://registry.alice.federation.chadig.com",
        "trust_chain_subject": {
            "iss": "https://mallory.evil.com",
            "authority_hints": ["https://evil.com"],
        },
        "action": "push_artifact",
    }
}

# Test: Bob's direct entity (not under .bob subdomain) -- edge case
test_bob_direct_push_denied if {
    not allow with input as {
        "requester": "https://bob.federation.chadig.com",
        "audience": "https://registry.alice.federation.chadig.com",
        "trust_chain_subject": {
            "iss": "https://bob.federation.chadig.com",
            "authority_hints": ["https://trust-anchor-1.federation.chadig.com"],
        },
        "action": "push_artifact",
    }
}
