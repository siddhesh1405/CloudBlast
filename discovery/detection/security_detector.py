
"""Read-only detection of risky AWS Security Group inbound rules."""


WORLD_OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


def _world_open_sources(rule):
    sources = []

    for item in rule.get("IpRanges", []):
        cidr = item.get("CidrIp")
        if cidr in WORLD_OPEN_CIDRS:
            sources.append(cidr)

    for item in rule.get("Ipv6Ranges", []):
        cidr = item.get("CidrIpv6")
        if cidr in WORLD_OPEN_CIDRS:
            sources.append(cidr)

    return sorted(set(sources))


def _is_all_protocols(protocol):
    return str(protocol) == "-1"


def _is_port_exposed(rule, port):
    # SSH and RDP use TCP. Do not classify UDP rules as SSH/RDP.
    if str(rule.get("IpProtocol", "")).lower() != "tcp":
        return False

    from_port = rule.get("FromPort")
    to_port = rule.get("ToPort")

    if from_port is None or to_port is None:
        return False

    try:
        return int(from_port) <= port <= int(to_port)
    except (TypeError, ValueError):
        return False


def _finding(code, severity, group, title, description,
             evidence, recommendation):
    return {
        "finding_id": f"SECURITY-{code}-{group['id']}",
        "category": "security",
        "code": code,
        "severity": severity,
        "resource_id": group["id"],
        "resource_type": "SecurityGroup",
        "title": title,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation
    }


def detect_security_issues(dependency_map):
    """
    Detect world-open inbound Security Group rules.

    Checks IPv4 and IPv6 sources. This initial detector focuses on
    unrestricted inbound access, not every possible security weakness.
    """
    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    resources = dependency_map.get("resources")

    if not isinstance(resources, list):
        raise ValueError("Dependency map must contain a resources list.")

    findings = []

    for group in resources:
        if group.get("type") != "SecurityGroup":
            continue

        for rule in group.get("inbound_rules", []):
            open_sources = _world_open_sources(rule)

            if not open_sources:
                continue

            protocol = str(rule.get("IpProtocol", "unknown"))
            from_port = rule.get("FromPort")
            to_port = rule.get("ToPort")

            evidence = {
                "sources": open_sources,
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port
            }

            if _is_all_protocols(protocol):
                findings.append(_finding(
                    code="WORLD_OPEN_ALL_TRAFFIC",
                    severity="CRITICAL",
                    group=group,
                    title="Security Group allows all inbound traffic publicly",
                    description=(
                        "An inbound rule permits all protocols from a "
                        "public IPv4 or IPv6 source."
                    ),
                    evidence=evidence,
                    recommendation=(
                        "Restrict the rule to the minimum required "
                        "protocols, ports and trusted source ranges. "
                        "Verify application dependencies before changing it."
                    )
                ))
                continue

            if _is_port_exposed(rule, 22):
                findings.append(_finding(
                    code="PUBLIC_SSH_ACCESS",
                    severity="HIGH",
                    group=group,
                    title="SSH access is open to the public internet",
                    description=(
                        "An inbound rule allows TCP port 22 from a "
                        "world-open IPv4 or IPv6 source."
                    ),
                    evidence=evidence,
                    recommendation=(
                        "Restrict SSH access to approved administrative "
                        "IP ranges or use a managed access solution such "
                        "as AWS Systems Manager Session Manager."
                    )
                ))

            if _is_port_exposed(rule, 3389):
                findings.append(_finding(
                    code="PUBLIC_RDP_ACCESS",
                    severity="HIGH",
                    group=group,
                    title="RDP access is open to the public internet",
                    description=(
                        "An inbound rule allows TCP port 3389 from a "
                        "world-open IPv4 or IPv6 source."
                    ),
                    evidence=evidence,
                    recommendation=(
                        "Restrict RDP access to approved administrative "
                        "IP ranges or use a managed access solution."
                    )
                ))

            if not (
                _is_port_exposed(rule, 22)
                or _is_port_exposed(rule, 3389)
            ):
                findings.append(_finding(
                    code="PUBLIC_INBOUND_PORT",
                    severity="MEDIUM",
                    group=group,
                    title="Inbound port is open to the public internet",
                    description=(
                        "An inbound rule permits a port range from a "
                        "world-open IPv4 or IPv6 source."
                    ),
                    evidence=evidence,
                    recommendation=(
                        "Confirm that public access is required and "
                        "restrict the source CIDRs and port range "
                        "to the minimum necessary."
                    )
                ))

    return findings
