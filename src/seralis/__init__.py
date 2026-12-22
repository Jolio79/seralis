"""Seralis offline network security & PQC audit engine."""

from __future__ import annotations

import os
import platform
import sys

if sys.platform == "win32" and getattr(platform, "_uname_cache", None) is None:
    # Avoid CPython 3.13/3.14 _wmi_query() hang when Windows WMI (winmgmt) is stalled
    # during early imports (e.g. argon2 -> platform.machine()).
    _wv = sys.getwindowsversion()
    _rel = "11" if (_wv.major == 10 and _wv.build >= 22000) else str(_wv.major)
    _ver = f"{_wv.major}.{_wv.minor}.{_wv.build}"
    _arch = os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get(
        "PROCESSOR_ARCHITECTURE", "AMD64"
    )
    platform._uname_cache = platform.uname_result(  # type: ignore[attr-defined]  # noqa: SLF001
        "Windows",
        os.environ.get("COMPUTERNAME", ""),
        _rel,
        _ver,
        _arch,
    )

__version__ = "4.0.0"
__all__ = ["__version__"]
