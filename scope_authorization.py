"""Authorization and scope controls for ASAT."""

import ipaddress
from datetime import datetime, timezone


class ScopeAuthorizationError(ValueError):
    """Raised when a target is outside authorized scope."""


def validate_scope(networks):
    """Validate an explicit list of authorized networks."""
    if not isinstance(networks, list) or not networks:
        raise ScopeAuthorizationError(
            "At least one authorized network is required."
        )

    validated = []

    for network in networks:
        try:
            parsed = ipaddress.ip_network(
                network, strict=True
            )
        except (ValueError, TypeError) as exc:
            raise ScopeAuthorizationError(
                f"Invalid network: {network}"
            ) from exc

        validated.append(parsed)

    return validated


def authorize_target(target, authorized_networks):
    """Confirm that a target belongs to authorized scope."""
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ScopeAuthorizationError(
            f"Invalid target address: {target}"
        ) from exc

    networks = validate_scope(authorized_networks)

    if not any(
        address in network for network in networks
    ):
        raise ScopeAuthorizationError(
            f"Target {target} is outside authorized scope."
        )

    return {
        "target": str(address),
        "authorized": True,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
    }
