from ipaddress import ip_address, ip_network


def validate_hosts(hosts):
    if not isinstance(hosts, list):
        raise ValueError("Hosts must be a list")

    if len(hosts) > 1000:
        raise ValueError("Too many host records")

    validated = []

    for host in hosts:
        if not isinstance(host, dict):
            raise ValueError("Host must be an object")

        try:
            ip = ip_address(host["ip"])
            port = host["port"]
            service = host["service"]
        except (KeyError, ValueError, TypeError) as exc:
            raise ValueError("Invalid host record") from exc

        if ip.version != 4:
            raise ValueError("Only IPv4 is supported")

        if ip not in ip_network("192.0.2.0/24"):
            raise ValueError(
                "Only fictional demonstration IPs are allowed"
            )

        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid TCP port")

        if not isinstance(service, str) or not service.strip():
            raise ValueError("Invalid service name")

        if len(service) > 80:
            raise ValueError("Service name is too long")

        validated.append({
            "ip": str(ip),
            "port": port,
            "service": service.strip()
        })

    return validated
