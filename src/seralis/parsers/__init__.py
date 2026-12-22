"""Multi-vendor offline network configuration parsers for Seralis."""

from __future__ import annotations

from seralis.parsers.cisco_ios import CiscoIosAdapter
from seralis.parsers.huawei_vrp import HuaweiVrpAdapter
from seralis.parsers.juniper_junos import JuniperJunosAdapter
from seralis.parsers.mikrotik_routeros import MikroTikRouterOsAdapter
from seralis.parsers.reference import ReferenceManifestAdapter
from seralis.parsers.zte_zxros import ZteZxrosAdapter

__all__ = [
    "CiscoIosAdapter",
    "HuaweiVrpAdapter",
    "JuniperJunosAdapter",
    "MikroTikRouterOsAdapter",
    "ReferenceManifestAdapter",
    "ZteZxrosAdapter",
]
