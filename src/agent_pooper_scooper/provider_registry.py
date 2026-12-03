"""Version-aware provider discovery. Observation confers no deletion authority."""
from __future__ import annotations

import os
from pathlib import Path
import stat

PROVIDER_JUALM_EVENTS = {
    'claude': {
        'supported': ('SessionStart', 'PostToolUse', 'SubagentStop', 'Stop', 'SessionEnd'),
        'wrapper_required': (),
    },
    'codex': {
        'supported': ('SessionStart', 'PostToolUse', 'Stop'),
        'wrapper_required': ('SubagentStop', 'SessionEnd'),
    },
    'gemini': {
        'supported': ('SessionStart', 'AfterTool', 'AfterAgent'),
        'wrapper_required': ('SubagentStop', 'SessionEnd'),
    },
    'antigravity': {
        'supported': ('SessionStart', 'PreInvocation', 'PostToolUse', 'PostInvocation', 'Stop'),
        'wrapper_required': ('SubagentStop', 'SessionEnd'),
    },
}


# Documented candidates for exact observed versions; all require native canaries.
# Unknown/newer versions deliberately retain the existing conservative fallback.
VERSIONED_EVENT_PROFILES = {
    ("codex", "0.172.0"): {
        "supported": ("SessionStart", "PostToolUse", "SubagentStart", "SubagentStop", "Stop", "SessionEnd", "Interrupt"),
        "wrapper_required": (),
    },
    ("claude", "2.1.332"): {
        "supported": ("SessionStart", "PostToolUse", "PostToolUseFailure", "SubagentStart", "SubagentStop", "Stop", "StopFailure", "SessionEnd"),
        "wrapper_required": ("Interrupt",),
    },
    ("gemini", "0.66.0"): {
        "supported": ("SessionStart", "AfterTool", "AfterAgent", "SessionEnd"),
        "wrapper_required": ("SubagentStop", "Interrupt"),
    },
}


def event_profile(provider, version=None):
    """Configuration candidate, not native verification; exact-version match only."""
    return VERSIONED_EVENT_PROFILES.get((provider, version), PROVIDER_JUALM_EVENTS[provider])


def capability_preview(provider, version=None):
    profile = event_profile(provider, version)
    return {
        "provider_version": version,
        "profile": "documented_candidate" if (provider, version) in VERSIONED_EVENT_PROFILES else "legacy_fallback",
        "supported_hooks": list(profile["supported"]),
        "wrapper_required_events": list(profile["wrapper_required"]),
        "runtime_verified": False,
        "auto_cleanup_ready": False,
    }



PROVIDER_EXECUTABLES = {
    "codex": ("codex",), "claude": ("claude",), "gemini": ("gemini",),
    "antigravity": ("agy", "antigravity"), "aider": ("aider",),
    "opencode": ("opencode",), "cursor": ("cursor", "cursor-agent"),
}
PROVIDER_APPLICATIONS = {
    "codex": ("Codex.app",), "claude": ("Claude.app",),
    "antigravity": ("Antigravity.app",), "cursor": ("Cursor.app",),
}


def discover_providers(*, home=None, search_path=None, application_dirs=None, observed_versions=None):
    """Read-only bounded detection; never execute discovered binaries or read credentials.

    Versions may be supplied by the caller from an explicit version probe. They
    are not authenticated native evidence. Unknown versions retain fallback.
    """
    home = Path.home() if home is None else Path(home)
    if not home.is_absolute():
        raise ValueError("absolute home required")
    search_path = os.environ.get("PATH", "") if search_path is None else search_path
    if not isinstance(search_path, str):
        raise ValueError("search path must be text")
    dirs = []
    for part in search_path.split(os.pathsep) + [str(home / ".local" / "bin")]:
        if part and os.path.isabs(part) and part not in dirs:
            dirs.append(part)
        if len(dirs) >= 64:
            break
    apps = ["/Applications", str(home / "Applications")] if application_dirs is None else list(application_dirs)[:8]
    versions = {} if observed_versions is None else observed_versions
    result = []
    for provider, commands in PROVIDER_EXECUTABLES.items():
        cli_detected = False
        app_detected = False
        for directory in dirs:
            for name in commands:
                candidate = os.path.join(directory, name)
                try:
                    st = os.stat(candidate)
                    if stat.S_ISREG(st.st_mode) and os.access(candidate, os.X_OK):
                        cli_detected = True
                except OSError:
                    pass
        for directory in apps:
            if not isinstance(directory, (str, os.PathLike)) or not os.path.isabs(directory):
                continue
            for name in PROVIDER_APPLICATIONS.get(provider, ()):
                try:
                    if stat.S_ISDIR(os.stat(os.path.join(directory, name)).st_mode):
                        app_detected = True
                except OSError:
                    pass
        detected = cli_detected or app_detected
        available = provider in PROVIDER_JUALM_EVENTS
        version = versions.get(provider) if detected else None
        if not isinstance(version, str) or len(version) > 80:
            version = None
        profile = capability_preview(provider, version) if available else None
        result.append({
            "provider": provider, "detected": detected,
            "detected_cli": cli_detected, "detected_application": app_detected,
            "provider_version": version,
            "version_evidence": "caller_reported" if version else "not_probed",
            "adapter_available": available, "adapter_installed": None,
            "runtime_connected": None, "lifecycle_verified": False,
            "auto_cleanup_ready": False,
            "status": "adapter_available" if detected and available else "observation_only" if detected else "not_detected",
            "profile": profile, "cleanup_authority": "none",
        })
    return {"providers": result, "observation_only_for_unknown_apps": True,
            "coverage": "known executable and application names; no automatic version execution or runtime claims"}
