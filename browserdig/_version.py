"""
Version information for BrowserDig with git integration.

This module provides version information that can be stamped during build time
with git describe output for deterministic builds.
"""

import subprocess
import sys
from pathlib import Path
from typing import Optional


def get_git_version() -> Optional[str]:
    """
    Get version from git describe if available.
    
    Returns:
        str: Git version string (e.g., "v1.0.0-5-g1234567") or None if not available
    """
    try:
        # Try to get git describe output
        result = subprocess.run(
            ['git', 'describe', '--tags', '--dirty', '--always'],
            capture_output=True,
            text=True,
            cwd=Path(__file__).parent.parent,
            timeout=5
        )
        
        if result.returncode == 0:
            return result.stdout.strip()
    except (subprocess.SubprocessError, FileNotFoundError, subprocess.TimeoutExpired):
        pass
    
    return None


def get_version() -> str:
    """
    Get the current version string.
    
    Returns version from git if available, otherwise falls back to __init__.py version.
    
    Returns:
        str: Version string
    """
    # Try git version first
    git_version = get_git_version()
    if git_version:
        return git_version
    
    # Fall back to package version
    try:
        from . import __version__
        return __version__
    except ImportError:
        return "unknown"


def get_build_info() -> dict:
    """
    Get comprehensive build information.
    
    Returns:
        dict: Build information including version, git hash, Python version, etc.
    """
    git_version = get_git_version()
    
    # Extract git hash if available
    git_hash = None
    if git_version:
        # Extract hash from git describe output (last part after 'g')
        parts = git_version.split('-')
        for part in reversed(parts):
            if part.startswith('g') and len(part) > 1:
                git_hash = part[1:]  # Remove 'g' prefix
                break
    
    return {
        'version': get_version(),
        'git_version': git_version,
        'git_hash': git_hash,
        'python_version': sys.version,
        'platform': sys.platform,
    }


# Module-level version for easy import
__version__ = get_version()

if __name__ == '__main__':
    # Print version info when run as script
    import json
    print(json.dumps(get_build_info(), indent=2))