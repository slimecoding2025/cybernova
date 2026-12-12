from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base
from app.models.base import IdMixin, TimestampMixin, utcnow


class CloudEnvironment(Base, IdMixin, TimestampMixin):
    """An operator-registered, authorized environment. Nothing outside these is analysed."""

    __tablename__ = "cloud_environments"
    name: Mapped[str] = mapped_column(String(120), unique=True)
    provider: Mapped[str] = mapped_column(String(20))  # aws|azure|gcp|docker|kubernetes|linux|other
    account_ref: Mapped[str] = mapped_column(String(160), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    authorized: Mapped[bool] = mapped_column(Boolean, default=True)
    source: Mapped[str] = mapped_column(String(12), default="scan")  # scan|demo
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    assets: Mapped[list[InfrastructureAsset]] = relationship(
        back_populates="environment", cascade="all, delete-orphan"
    )


class InfrastructureAsset(Base, IdMixin, TimestampMixin):
    __tablename__ = "infrastructure_assets"
    environment_id: Mapped[str] = mapped_column(
        ForeignKey("cloud_environments.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(200))
    asset_type: Mapped[str] = mapped_column(String(40), index=True)
    external_id: Mapped[str] = mapped_column(String(200), default="")
    region: Mapped[str] = mapped_column(String(40), default="")
    exposure: Mapped[str] = mapped_column(String(16), default="unknown")  # public|internal|unknown
    criticality: Mapped[str] = mapped_column(String(10), default="medium")
    configuration: Mapped[dict] = mapped_column(JSON, default=dict)
    tags: Mapped[dict] = mapped_column(JSON, default=dict)
    relationships: Mapped[list] = mapped_column(JSON, default=list)  # [{type, target_asset_name}]
    source: Mapped[str] = mapped_column(String(12), default="scan")
    quarantined: Mapped[bool] = mapped_column(Boolean, default=False)

    environment: Mapped[CloudEnvironment] = relationship(back_populates="assets")
    __table_args__ = (Index("ux_asset_env_name", "environment_id", "name", unique=True),)


class SecurityFinding(Base, IdMixin, TimestampMixin):
    """Generic finding: misconfiguration / code issue / compliance gap from a scanner or agent."""

    __tablename__ = "security_findings"
    environment_id: Mapped[str | None] = mapped_column(
        ForeignKey("cloud_environments.id", ondelete="CASCADE"), index=True, nullable=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("infrastructure_assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    category: Mapped[str] = mapped_column(String(24), index=True)  # misconfiguration|compliance|code|secret|exposure
    rule_id: Mapped[str] = mapped_column(String(80), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open|resolved|accepted|failed|passed
    target: Mapped[str] = mapped_column(String(300), default="")
    scanner: Mapped[str] = mapped_column(String(40), default="")
    framework: Mapped[str] = mapped_column(String(60), default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[str] = mapped_column(String(12), default="scan")


class Vulnerability(Base, IdMixin, TimestampMixin):
    __tablename__ = "vulnerabilities"
    environment_id: Mapped[str | None] = mapped_column(
        ForeignKey("cloud_environments.id", ondelete="CASCADE"), index=True, nullable=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("infrastructure_assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    cve_id: Mapped[str] = mapped_column(String(40), index=True)
    package: Mapped[str] = mapped_column(String(200), default="")
    installed_version: Mapped[str] = mapped_column(String(80), default="")
    fixed_version: Mapped[str] = mapped_column(String(80), default="")
    title: Mapped[str] = mapped_column(String(300), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), index=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(120), default="")
    exploit_known: Mapped[bool] = mapped_column(Boolean, default=False)
    priority_score: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    scanner: Mapped[str] = mapped_column(String(40), default="")
    target: Mapped[str] = mapped_column(String(300), default="")
    references: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(12), default="scan")

    __table_args__ = (Index("ix_vuln_cve_target", "cve_id", "target", "package"),)


class ThreatAlert(Base, IdMixin, TimestampMixin):
    __tablename__ = "threat_alerts"
    environment_id: Mapped[str | None] = mapped_column(
        ForeignKey("cloud_environments.id", ondelete="CASCADE"), index=True, nullable=True
    )
    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    rule: Mapped[str] = mapped_column(String(60), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), index=True)
    status: Mapped[str] = mapped_column(String(16), default="new", index=True)  # new|investigating|resolved|false_positive
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    related_assets: Mapped[list] = mapped_column(JSON, default=list)
    indicators: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    detected_by: Mapped[str] = mapped_column(String(32), default="phantom")
    source: Mapped[str] = mapped_column(String(12), default="scan")


class Incident(Base, IdMixin, TimestampMixin):
    __tablename__ = "incidents"
    environment_id: Mapped[str | None] = mapped_column(
        ForeignKey("cloud_environments.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(300))
    summary: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open|investigating|contained|closed
    timeline: Mapped[list] = mapped_column(JSON, default=list)
    hypotheses: Mapped[list] = mapped_column(JSON, default=list)
    report: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    workflow_id: Mapped[str | None] = mapped_column(ForeignKey("workflows.id", ondelete="SET NULL"), nullable=True)
    source: Mapped[str] = mapped_column(String(12), default="scan")

    alerts: Mapped[list[ThreatAlert]] = relationship(lazy="select")


class EvidenceRecord(Base, IdMixin):
    __tablename__ = "evidence_records"
    environment_id: Mapped[str | None] = mapped_column(
        ForeignKey("cloud_environments.id", ondelete="CASCADE"), index=True, nullable=True
    )
    kind: Mapped[str] = mapped_column(String(24), index=True)  # log_event|scanner_output|note
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True, nullable=True)
    source: Mapped[str] = mapped_column(String(60), default="")
    event_type: Mapped[str] = mapped_column(String(60), default="", index=True)
    actor: Mapped[str] = mapped_column(String(120), default="", index=True)
    src_ip: Mapped[str] = mapped_column(String(64), default="", index=True)
    outcome: Mapped[str] = mapped_column(String(16), default="")
    target: Mapped[str] = mapped_column(String(200), default="")
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    provenance: Mapped[str] = mapped_column(String(12), default="scan")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RemediationProposal(Base, IdMixin, TimestampMixin):
    __tablename__ = "remediation_proposals"
    environment_id: Mapped[str | None] = mapped_column(
        ForeignKey("cloud_environments.id", ondelete="SET NULL"), nullable=True
    )
    workflow_id: Mapped[str | None] = mapped_column(ForeignKey("workflows.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(300))
    rationale: Mapped[str] = mapped_column(Text, default="")
    action_type: Mapped[str] = mapped_column(String(48), index=True)
    action_args: Mapped[dict] = mapped_column(JSON, default=dict)
    target_ref: Mapped[str] = mapped_column(String(300), default="")
    risk_level: Mapped[str] = mapped_column(String(10), default="medium")
    risk_notes: Mapped[str] = mapped_column(Text, default="")
    consequential: Mapped[bool] = mapped_column(Boolean, default=True)
    generated_patch: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(32), default="proposed", index=True)
    # proposed|dry_run_done|approved|rejected|executed|awaiting_manual|rolled_back|failed
    dry_run_result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    execution_result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    rollback_info: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_by: Mapped[str] = mapped_column(String(32), default="guardian")
    source: Mapped[str] = mapped_column(String(12), default="scan")

    approvals: Mapped[list[ApprovalRecord]] = relationship(
        back_populates="proposal", cascade="all, delete-orphan", order_by="ApprovalRecord.created_at"
    )


class ApprovalRecord(Base, IdMixin):
    __tablename__ = "approval_records"
    proposal_id: Mapped[str] = mapped_column(ForeignKey("remediation_proposals.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    decision: Mapped[str] = mapped_column(String(12))  # approve|reject|execute|rollback|manual_applied
    comment: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    proposal: Mapped[RemediationProposal] = relationship(back_populates="approvals")
