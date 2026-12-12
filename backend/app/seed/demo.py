"""Clearly-labelled DEMONSTRATION data. Everything created here has source='demo' and uses RFC 5737 documentation IPs.

It exists so the interface can be evaluated without a real environment. It is never mixed into verified results
without the UI/report marking provenance.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.agents.tools import (
    DetectArgs,
    NoArgs,
    TimelineArgs,
    ToolCtx,
    t_build_timeline,
    t_evaluate_compliance,
    t_run_detection,
    t_score_vulns,
)
from app.models import (
    CloudEnvironment,
    EvidenceRecord,
    Incident,
    InfrastructureAsset,
    RemediationProposal,
    SecurityFinding,
    ThreatAlert,
    Vulnerability,
)
from app.services.ingest import ingest_events, ingest_scan, upsert_assets

DEMO_ENV = "demo-aws-sandbox"

ASSETS = [
    {"name": "web-alb", "asset_type": "load_balancer", "exposure": "public", "criticality": "high", "region": "eu-west-1",
     "configuration": {}, "relationships": [{"type": "routes_to", "target": "app-server-1"}, {"type": "routes_to", "target": "app-server-2"}]},
    {"name": "sg-web", "asset_type": "security_group", "exposure": "public", "criticality": "high", "region": "eu-west-1",
     "configuration": {"ingress": [{"port": 443, "cidr": "0.0.0.0/0"}, {"port": 22, "cidr": "0.0.0.0/0"}]}, "relationships": []},
    {"name": "app-server-1", "asset_type": "compute_instance", "exposure": "internal", "criticality": "high", "region": "eu-west-1",
     "configuration": {"imds_v2_required": False, "disk_encrypted": True, "public_ip": False},
     "relationships": [{"type": "attached_to", "target": "sg-web"}, {"type": "connects_to", "target": "orders-db"}]},
    {"name": "app-server-2", "asset_type": "compute_instance", "exposure": "internal", "criticality": "medium", "region": "eu-west-1",
     "configuration": {"imds_v2_required": True, "disk_encrypted": False, "public_ip": False},
     "relationships": [{"type": "attached_to", "target": "sg-web"}, {"type": "connects_to", "target": "orders-db"}]},
    {"name": "orders-db", "asset_type": "database", "exposure": "internal", "criticality": "critical", "region": "eu-west-1",
     "configuration": {"publicly_accessible": False, "encryption_at_rest": True, "backup_retention_days": 3}, "relationships": []},
    {"name": "customer-exports", "asset_type": "storage_bucket", "exposure": "public", "criticality": "critical", "region": "eu-west-1",
     "configuration": {"public_access_blocked": False, "encryption_at_rest": False, "logging_enabled": False}, "relationships": []},
    {"name": "audit-logs", "asset_type": "storage_bucket", "exposure": "internal", "criticality": "medium", "region": "eu-west-1",
     "configuration": {"public_access_blocked": True, "encryption_at_rest": True, "logging_enabled": True}, "relationships": []},
    {"name": "ci-deploy-policy", "asset_type": "iam_policy", "exposure": "internal", "criticality": "high", "region": "global",
     "configuration": {"statements": [{"effect": "Allow", "actions": ["*"], "resources": ["*"]}]}, "relationships": []},
    {"name": "admin.user", "asset_type": "iam_user", "exposure": "internal", "criticality": "critical", "region": "global",
     "configuration": {"mfa_enabled": False, "access_key_age_days": 214}, "relationships": []},
    {"name": "analytics-worker", "asset_type": "container", "exposure": "internal", "criticality": "medium", "region": "eu-west-1",
     "configuration": {"privileged": True, "run_as_root": True, "image": "registry.example.com/analytics:latest"}, "relationships": [{"type": "connects_to", "target": "orders-db"}]},
    {"name": "payments-api", "asset_type": "kubernetes_workload", "exposure": "public", "criticality": "critical", "region": "eu-west-1",
     "configuration": {"privileged": False, "run_as_non_root": True, "host_network": False, "resource_limits": True, "image": "registry.example.com/payments:1.8.2", "service_type": "LoadBalancer"},
     "relationships": [{"type": "connects_to", "target": "orders-db"}]},
    {"name": "bastion-01", "asset_type": "linux_host", "exposure": "public", "criticality": "high", "region": "eu-west-1",
     "configuration": {"ssh_permit_root_login": True, "ssh_password_auth": True, "firewall_enabled": True, "public_ip": True}, "relationships": [{"type": "connects_to", "target": "app-server-1"}]},
]

TRIVY = {"ArtifactName": "app-server-1", "Results": [
    {"Target": "app-server-1 (java)", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core", "InstalledVersion": "2.14.1", "FixedVersion": "2.17.1", "Severity": "CRITICAL",
         "Title": "Apache Log4j2 JNDI lookup remote code execution", "CVSS": {"nvd": {"V3Score": 10.0, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}},
        {"VulnerabilityID": "CVE-2022-22965", "PkgName": "spring-beans", "InstalledVersion": "5.3.17", "FixedVersion": "5.3.18", "Severity": "CRITICAL",
         "Title": "Spring Framework RCE via data binding on JDK 9+", "CVSS": {"nvd": {"V3Score": 9.8}}}]},
    {"Target": "app-server-2 (node)", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2019-10744", "PkgName": "lodash", "InstalledVersion": "4.17.11", "FixedVersion": "4.17.12", "Severity": "CRITICAL",
         "Title": "lodash prototype pollution in defaultsDeep", "CVSS": {"nvd": {"V3Score": 9.1}}},
        {"VulnerabilityID": "CVE-2022-24999", "PkgName": "qs", "InstalledVersion": "6.5.2", "FixedVersion": "6.5.3", "Severity": "HIGH",
         "Title": "qs prototype pollution", "CVSS": {"nvd": {"V3Score": 7.5}}}]},
    {"Target": "payments-api (os)", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2023-44487", "PkgName": "nghttp2", "InstalledVersion": "1.43.0", "FixedVersion": "1.57.0", "Severity": "HIGH",
         "Title": "HTTP/2 rapid reset denial of service", "CVSS": {"nvd": {"V3Score": 7.5}}},
        {"VulnerabilityID": "CVE-2023-4863", "PkgName": "libwebp", "InstalledVersion": "1.2.0", "FixedVersion": "1.3.2", "Severity": "HIGH",
         "Title": "libwebp heap buffer overflow", "CVSS": {"nvd": {"V3Score": 8.8}}}]},
    {"Target": "bastion-01 (os)", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2023-38545", "PkgName": "curl", "InstalledVersion": "8.3.0", "FixedVersion": "8.4.0", "Severity": "HIGH",
         "Title": "curl SOCKS5 heap buffer overflow", "CVSS": {"nvd": {"V3Score": 9.8}}},
        {"VulnerabilityID": "CVE-2022-0778", "PkgName": "openssl", "InstalledVersion": "1.1.1m", "FixedVersion": "1.1.1n", "Severity": "HIGH",
         "Title": "OpenSSL infinite loop in BN_mod_sqrt", "CVSS": {"nvd": {"V3Score": 7.5}}}]},
    {"Target": "analytics-worker (os)", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-3449", "PkgName": "openssl", "InstalledVersion": "1.1.1j", "FixedVersion": "1.1.1k", "Severity": "MEDIUM",
         "Title": "OpenSSL NULL pointer dereference in renegotiation", "CVSS": {"nvd": {"V3Score": 5.9}}}]},
]}

KNOWN_EXPLOITED = {"CVE-2021-44228", "CVE-2022-22965", "CVE-2023-44487", "CVE-2023-4863"}  # listed in CISA KEV at time of writing

SEMGREP = {"results": [
    {"check_id": "python.django.security.injection.sql.sql-injection", "path": "app-server-1/orders/views.py", "start": {"line": 88},
     "extra": {"severity": "ERROR", "message": "User input flows into raw SQL query", "fix": "Use parameterised queries"}},
    {"check_id": "generic.secrets.security.detected-generic-api-key", "path": "app-server-2/config/settings.js", "start": {"line": 12},
     "extra": {"severity": "WARNING", "message": "Hard-coded API key detected"}}]}


def _events(now: datetime) -> list[dict]:
    t = lambda mins: now - timedelta(minutes=mins)  # noqa: E731
    ev: list[dict] = []
    add = lambda time, type_, actor, ip, outcome, target="", **p: ev.append(  # noqa: E731
        {"time": time, "type": type_, "actor": actor, "src_ip": ip, "outcome": outcome, "target": target, "source": "demo-idp", "payload": p})
    # benign baseline
    for i, who in enumerate(["alice", "bob", "carol", "dave"] * 3):
        add(t(600 - i * 17), "auth.login", who, f"192.0.2.{10 + i % 4}", "success", "console")
    # brute force against admin.user then success, escalation, bulk read
    for i in range(14):
        add(t(190 - i * 0.7), "auth.login", "admin.user", "203.0.113.45", "failure", "console")
    add(t(176), "auth.login", "admin.user", "203.0.113.45", "success", "console", privileged=True)
    add(t(172), "iam.role_assign", "admin.user", "203.0.113.45", "success", "svc-deploy", grants_admin=True)
    add(t(168), "data.access", "admin.user", "203.0.113.45", "success", "customer-exports", bytes_out=2_400_000_000)
    # password spray
    for i, who in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]):
        add(t(95 - i * 1.2), "auth.login", who, "198.51.100.23", "failure", "console")
    # port scan
    for i in range(30):
        add(t(60 - i * 0.1), "net.connection", "", "192.0.2.77", "denied", "bastion-01", dst_port=20 + i * 7)
    return ev


def seed_demo(db: Session) -> dict:
    if db.scalar(select(CloudEnvironment).where(CloudEnvironment.name == DEMO_ENV)):
        return {"seeded": False, "reason": "demo environment already exists"}
    env = CloudEnvironment(name=DEMO_ENV, provider="aws", account_ref="DEMO-000000000000", authorized=True, source="demo",
                           description="DEMONSTRATION DATA — synthetic environment for evaluating the interface. Not a real account.")
    db.add(env)
    db.commit()
    upsert_assets(db, env, [{**a} for a in ASSETS], source="demo")
    from app.adapters.parsers import parse_semgrep, parse_trivy
    parsed = parse_trivy(TRIVY)
    for v in parsed["vulnerabilities"]:
        v["exploit_known"] = v["cve_id"] in KNOWN_EXPLOITED
    ingest_scan(db, env, parsed, source="demo")
    ingest_scan(db, env, parse_semgrep(SEMGREP), source="demo")
    from app.analysis.common import parse_time  # noqa: F401
    ingest_events(db, env, _events(datetime.now(UTC)), provenance="demo")
    ctx = ToolCtx(db, [env.id], None, "seed")
    t_evaluate_compliance(ctx, NoArgs())
    t_score_vulns(ctx, NoArgs())
    t_run_detection(ctx, DetectArgs())
    t_build_timeline(ctx, TimelineArgs())
    return {"seeded": True, "environment_id": env.id}


def remove_demo(db: Session) -> dict:
    env = db.scalar(select(CloudEnvironment).where(CloudEnvironment.name == DEMO_ENV, CloudEnvironment.source == "demo"))
    if not env:
        return {"removed": False}
    for model in (RemediationProposal,):
        db.execute(delete(model).where(model.environment_id == env.id))
    db.execute(delete(ThreatAlert).where(ThreatAlert.environment_id == env.id))
    db.execute(delete(Incident).where(Incident.environment_id == env.id))
    db.execute(delete(EvidenceRecord).where(EvidenceRecord.environment_id == env.id))
    db.execute(delete(Vulnerability).where(Vulnerability.environment_id == env.id))
    db.execute(delete(SecurityFinding).where(SecurityFinding.environment_id == env.id))
    db.execute(delete(InfrastructureAsset).where(InfrastructureAsset.environment_id == env.id))
    db.delete(env)
    db.commit()
    return {"removed": True}
