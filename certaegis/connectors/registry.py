"""Connector registry."""

from __future__ import annotations

from certaegis.connectors.base import Connector
from certaegis.connectors.impl import (
    ADCSConnector,
    ApacheConnector,
    CiscoConnector,
    EntraConnector,
    ExchangeConnector,
    F5Connector,
    FilesystemConnector,
    FortiGateConnector,
    HAProxyConnector,
    IISConnector,
    KubernetesConnector,
    NetworkDeviceConnector,
    NginxConnector,
    PaloAltoConnector,
    TomcatConnector,
    VaultConnector,
    WebhookConnector,
    WindowsStoreConnector,
)

CONNECTORS: dict[str, Connector] = {
    c.id: c
    for c in (
        FilesystemConnector(),
        NginxConnector(),
        ApacheConnector(),
        IISConnector(),
        HAProxyConnector(),
        F5Connector(),
        KubernetesConnector(),
        EntraConnector(),
        NetworkDeviceConnector(),
        PaloAltoConnector(),
        FortiGateConnector(),
        CiscoConnector(),
        TomcatConnector(),
        ExchangeConnector(),
        VaultConnector(),
        WebhookConnector(),
        WindowsStoreConnector(),
        ADCSConnector(),
    )
}


def get_connector(connector_id: str) -> Connector:
    if connector_id not in CONNECTORS:
        raise KeyError(f"Unknown connector: {connector_id}")
    return CONNECTORS[connector_id]


def list_connectors() -> list[dict[str, str]]:
    return [
        {
            "id": c.id,
            "name": c.name,
            "category": c.category,
            "description": c.description,
        }
        for c in CONNECTORS.values()
    ]
