package provisioning

import rego.v1

default allow := false

allow if {
    requester_org := extract_org(input.requester)
    trusted_org(requester_org)
    leaf_in_org(input.leaf_hostname, requester_org)
}

trusted_org(org) if {
    org == "alice"
}

trusted_org(org) if {
    org == "bob"
}

leaf_in_org(leaf_hostname, org) if {
    parts := split(leaf_hostname, ".")
    count(parts) >= 2
    parts[count(parts) - 1] == org
}

extract_org(entity_id) = org if {
    without_scheme := trim_prefix(entity_id, "https://")
    parts := split(without_scheme, ".")
    count(parts) > 0
    org := parts[0]
}
