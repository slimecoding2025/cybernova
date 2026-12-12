"""Provider-independent cloud adapter interface.

Adapters report truthfully whether they are usable. Only `inventory_upload` is functional out of the box;
live provider adapters require credentials and an implementation of `discover()` that has not been enabled.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class AdapterStatus:
    key: str
    label: str
    configured: bool
    functional: bool
    requires: list[str]
    note: str


class CloudAdapter(ABC):
    key: str
    label: str
    env_vars: list[str] = []

    def status(self) -> AdapterStatus:
        present = [v for v in self.env_vars if os.getenv(v)]
        configured = bool(self.env_vars) and len(present) == len(self.env_vars)
        return AdapterStatus(self.key, self.label, configured, False, self.env_vars,
                             "Credentials detected but live discovery is not implemented in this release; use inventory upload."
                             if configured else "Not configured. Provide credentials via environment variables and use inventory upload meanwhile.")

    @abstractmethod
    def discover(self, environment_ref: str) -> list[dict]:
        ...


class _NotImplemented(CloudAdapter):
    def discover(self, environment_ref: str) -> list[dict]:
        raise NotImplementedError(f"{self.label} live discovery is not implemented; upload an inventory JSON instead")


class AwsAdapter(_NotImplemented):
    key, label, env_vars = "aws", "Amazon Web Services", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]


class AzureAdapter(_NotImplemented):
    key, label, env_vars = "azure", "Microsoft Azure", ["AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_SECRET"]


class GcpAdapter(_NotImplemented):
    key, label, env_vars = "gcp", "Google Cloud", ["GOOGLE_APPLICATION_CREDENTIALS"]


class DockerAdapter(_NotImplemented):
    key, label, env_vars = "docker", "Docker", ["DOCKER_HOST"]


class KubernetesAdapter(_NotImplemented):
    key, label, env_vars = "kubernetes", "Kubernetes", ["KUBECONFIG"]


class LinuxAdapter(_NotImplemented):
    key, label, env_vars = "linux", "Linux servers (SSH)", ["CYBERNOVA_SSH_KEY_PATH"]


class InventoryUploadAdapter(CloudAdapter):
    key, label, env_vars = "inventory_upload", "Inventory / scanner upload", []

    def status(self) -> AdapterStatus:
        return AdapterStatus(self.key, self.label, True, True, [], "Functional: upload inventory JSON, scanner reports and log events.")

    def discover(self, environment_ref: str) -> list[dict]:
        return []


ADAPTERS: list[CloudAdapter] = [InventoryUploadAdapter(), AwsAdapter(), AzureAdapter(), GcpAdapter(),
                                 DockerAdapter(), KubernetesAdapter(), LinuxAdapter()]


def adapter_statuses() -> list[AdapterStatus]:
    return [a.status() for a in ADAPTERS]
