import pytest

from federation.metadata_policy import MetadataPolicyError, apply_metadata_policy


def test_value_operator():
    metadata = {"openid_relying_party": {"token_endpoint_auth_method": "client_secret_basic"}}
    policies = [
        {
            "openid_relying_party": {
                "token_endpoint_auth_method": {"value": "private_key_jwt"}
            }
        }
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["token_endpoint_auth_method"] == "private_key_jwt"


def test_add_operator():
    metadata = {"openid_relying_party": {"grant_types": ["authorization_code"]}}
    policies = [{"openid_relying_party": {"grant_types": {"add": ["client_credentials"]}}}]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["grant_types"] == [
        "authorization_code",
        "client_credentials",
    ]


def test_default_operator_absent():
    metadata = {"openid_relying_party": {}}
    policies = [
        {"openid_relying_party": {"token_endpoint_auth_method": {"default": "private_key_jwt"}}}
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["token_endpoint_auth_method"] == "private_key_jwt"


def test_default_operator_present():
    metadata = {"openid_relying_party": {"token_endpoint_auth_method": "tls_client_auth"}}
    policies = [
        {"openid_relying_party": {"token_endpoint_auth_method": {"default": "private_key_jwt"}}}
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["token_endpoint_auth_method"] == "tls_client_auth"


def test_one_of_valid():
    metadata = {"openid_relying_party": {"token_endpoint_auth_method": "private_key_jwt"}}
    policies = [
        {
            "openid_relying_party": {
                "token_endpoint_auth_method": {"one_of": ["private_key_jwt", "tls_client_auth"]}
            }
        }
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["token_endpoint_auth_method"] == "private_key_jwt"


def test_one_of_invalid():
    metadata = {"openid_relying_party": {"token_endpoint_auth_method": "client_secret_post"}}
    policies = [
        {
            "openid_relying_party": {
                "token_endpoint_auth_method": {"one_of": ["private_key_jwt", "tls_client_auth"]}
            }
        }
    ]
    with pytest.raises(MetadataPolicyError):
        apply_metadata_policy(metadata, policies)


def test_subset_of_valid():
    metadata = {"openid_relying_party": {"grant_types": ["authorization_code"]}}
    policies = [
        {
            "openid_relying_party": {
                "grant_types": {"subset_of": ["authorization_code", "refresh_token"]}
            }
        }
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["grant_types"] == ["authorization_code"]


def test_subset_of_invalid():
    metadata = {"openid_relying_party": {"grant_types": ["authorization_code", "implicit"]}}
    policies = [
        {
            "openid_relying_party": {
                "grant_types": {"subset_of": ["authorization_code", "refresh_token"]}
            }
        }
    ]
    with pytest.raises(MetadataPolicyError):
        apply_metadata_policy(metadata, policies)


def test_superset_of_valid():
    metadata = {"openid_relying_party": {"grant_types": ["authorization_code", "refresh_token"]}}
    policies = [{"openid_relying_party": {"grant_types": {"superset_of": ["authorization_code"]}}}]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["grant_types"] == ["authorization_code", "refresh_token"]


def test_superset_of_invalid():
    metadata = {"openid_relying_party": {"grant_types": ["refresh_token"]}}
    policies = [{"openid_relying_party": {"grant_types": {"superset_of": ["authorization_code"]}}}]
    with pytest.raises(MetadataPolicyError):
        apply_metadata_policy(metadata, policies)


def test_essential_true_present():
    metadata = {"openid_relying_party": {"token_endpoint_auth_method": "private_key_jwt"}}
    policies = [{"openid_relying_party": {"token_endpoint_auth_method": {"essential": True}}}]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["token_endpoint_auth_method"] == "private_key_jwt"


def test_essential_true_absent():
    metadata = {"openid_relying_party": {}}
    policies = [{"openid_relying_party": {"token_endpoint_auth_method": {"essential": True}}}]
    with pytest.raises(MetadataPolicyError):
        apply_metadata_policy(metadata, policies)


def test_merge_two_policies():
    metadata = {"openid_relying_party": {"grant_types": ["authorization_code"]}}
    policies = [
        {
            "openid_relying_party": {
                "grant_types": {"add": ["refresh_token"]},
                "token_endpoint_auth_method": {"default": "private_key_jwt"},
            }
        },
        {
            "openid_relying_party": {
                "grant_types": {"subset_of": ["authorization_code", "refresh_token"]},
                "token_endpoint_auth_method": {"one_of": ["private_key_jwt"]},
            }
        },
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["grant_types"] == ["authorization_code", "refresh_token"]
    assert result["openid_relying_party"]["token_endpoint_auth_method"] == "private_key_jwt"


def test_merge_restrictive_only():
    metadata = {"openid_relying_party": {"token_endpoint_auth_method": "private_key_jwt"}}
    policies = [
        {
            "openid_relying_party": {
                "token_endpoint_auth_method": {"one_of": ["private_key_jwt", "tls_client_auth"]}
            }
        },
        {"openid_relying_party": {"token_endpoint_auth_method": {"one_of": ["private_key_jwt"]}}},
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result["openid_relying_party"]["token_endpoint_auth_method"] == "private_key_jwt"


def test_merge_conflict():
    metadata = {"openid_relying_party": {"token_endpoint_auth_method": "private_key_jwt"}}
    policies = [
        {"openid_relying_party": {"token_endpoint_auth_method": {"value": "private_key_jwt"}}},
        {"openid_relying_party": {"token_endpoint_auth_method": {"value": "tls_client_auth"}}},
    ]
    with pytest.raises(MetadataPolicyError):
        apply_metadata_policy(metadata, policies)


def test_empty_policy():
    metadata = {"openid_relying_party": {"grant_types": ["authorization_code"]}}
    assert apply_metadata_policy(metadata, []) == metadata


def test_empty_metadata():
    metadata = {}
    policies = [
        {"openid_relying_party": {"token_endpoint_auth_method": {"default": "private_key_jwt"}}},
    ]
    result = apply_metadata_policy(metadata, policies)
    assert result == {"openid_relying_party": {"token_endpoint_auth_method": "private_key_jwt"}}

    with pytest.raises(MetadataPolicyError):
        apply_metadata_policy({}, [{"openid_relying_party": {"issuer": {"essential": True}}}])
