import pytest

from scope_authorization import (
    authorize_target,
    validate_scope,
    ScopeAuthorizationError,
)


def test_authorized_target():
    result = authorize_target(
        "192.0.2.10",
        ["192.0.2.0/24"],
    )
    assert result["authorized"] is True
    assert result["target"] == "192.0.2.10"


def test_unauthorized_target():
    with pytest.raises(ScopeAuthorizationError):
        authorize_target(
            "198.51.100.10",
            ["192.0.2.0/24"],
        )


def test_invalid_target():
    with pytest.raises(ScopeAuthorizationError):
        authorize_target(
            "not-an-ip",
            ["192.0.2.0/24"],
        )


def test_empty_scope():
    with pytest.raises(ScopeAuthorizationError):
        validate_scope([])


def test_invalid_network():
    with pytest.raises(ScopeAuthorizationError):
        validate_scope(["invalid-network"])


def test_ipv6_authorization():
    result = authorize_target(
        "2001:db8::10",
        ["2001:db8::/32"],
    )
    assert result["authorized"] is True


def test_ipv6_outside_scope():
    with pytest.raises(ScopeAuthorizationError):
        authorize_target(
            "2001:db9::10",
            ["2001:db8::/32"],
        )
