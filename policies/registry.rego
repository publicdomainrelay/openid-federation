package registry

import rego.v1

default allow := false

allow if {
    valid_organization
    valid_action
}

valid_organization if {
    contains(input.requester, ".bob.federation.chadig.com")
}

valid_organization if {
    some hint in input.trust_chain_subject.authority_hints
    contains(hint, "bob.federation.chadig.com")
}

valid_action if {
    input.action == "push_artifact"
}
