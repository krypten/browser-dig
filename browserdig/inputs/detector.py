"""
Browser profile detection for BrowserDig

Auto-detects browser types and profiles from directory structures.
"""

import os
from pathlib import Path
from typing import List, Dict, Set, Optional
from ..core.exceptions import InputError


class BrowserProfile:
    """Represents a detected browser profile"""
    
    def __init__(self, browser_type: str, profile_name: str, profile_path: Path):
        self.browser_type = browser_type
        self.profile_name = profile_name
        self.profile_path = profile_path
    
    def __repr__(self):
        return f"BrowserProfile(type='{self.browser_type}', name='{self.profile_name}', path='{self.profile_path}')"
    
    def __eq__(self, other):
        if not isinstance(other, BrowserProfile):
            return False
        return (self.browser_type == other.browser_type and 
                self.profile_name == other.profile_name and 
                self.profile_path == other.profile_path)


class BrowserDetector:
    """
    Detects browser types and profiles from directory structures.
    """
    
    # Browser signatures for detection - files that must be present
    BROWSER_SIGNATURES = {
        'chrome': ['History', 'Cookies', 'Login Data'],
        'chromium': ['History', 'Cookies', 'Login Data'],
        'edge': ['History', 'Cookies', 'Login Data'],
        'firefox': ['places.sqlite', 'cookies.sqlite'],
        'safari': ['History.db', 'Downloads.plist']
    }
    
    # Common profile directory patterns for different browsers
    PROFILE_PATTERNS = {
        'chrome': ['Default', 'Profile *', 'Person *'],
        'chromium': ['Default', 'Profile *', 'Person *'],
        'edge': ['Default', 'Profile *', 'Person *'],
        'firefox': ['*.default*', 'default-release*'],
        'safari': []  # Safari typically doesn't have multiple profiles
    }
    
    # Minimum number of signature files that must match
    MIN_SIGNATURE_MATCH = 2
    
    def detect_browsers(self, path: Path) -> List[BrowserProfile]:
        """
        Scan directory structure for browser signatures.
        
        Args:
            path: Root path to scan
            
        Returns:
            List[BrowserProfile]: Detected browser profiles
        """
        if not path.exists():
            raise InputError(f"Path does not exist: {path}")
        
        if not path.is_dir():
            raise InputError(f"Path is not a directory: {path}")
        
        profiles = []
        
        # Recursively scan directory structure
        try:
            for root, dirs, files in os.walk(path):
                root_path = Path(root)
                
                # Check if current directory matches any browser signature
                browser_type = self._detect_browser_type(root_path, files)
                if browser_type:
                    # Found a browser directory, now detect profiles
                    detected_profiles = self.detect_profiles(root_path, browser_type)
                    profiles.extend(detected_profiles)
                    
                    # Don't recurse into browser directories we've already processed
                    dirs.clear()
        
        except (PermissionError, OSError) as e:
            raise InputError(f"Error scanning directory {path}: {e}")
        
        return profiles
    
    def detect_profiles(self, browser_path: Path, browser_type: str) -> List[BrowserProfile]:
        """
        Find individual profiles within browser directory.
        
        Args:
            browser_path: Path to browser directory
            browser_type: Type of browser
            
        Returns:
            List[BrowserProfile]: Browser profiles found
        """
        if browser_type not in self.BROWSER_SIGNATURES:
            raise InputError(f"Unknown browser type: {browser_type}")
        
        profiles = []
        
        # Check if the browser_path itself is a profile
        if self._is_profile_directory(browser_path, browser_type):
            profile_name = browser_path.name
            profiles.append(BrowserProfile(browser_type, profile_name, browser_path))
        
        # Look for profile subdirectories
        try:
            for item in browser_path.iterdir():
                if item.is_dir() and self._is_profile_directory(item, browser_type):
                    profile_name = item.name
                    profiles.append(BrowserProfile(browser_type, profile_name, item))
        
        except (PermissionError, OSError) as e:
            raise InputError(f"Error scanning browser directory {browser_path}: {e}")
        
        return profiles
    
    def _detect_browser_type(self, directory: Path, files: List[str]) -> Optional[str]:
        """
        Detect browser type based on signature files in directory.
        
        Args:
            directory: Directory to check
            files: List of files in directory
            
        Returns:
            Browser type if detected, None otherwise
        """
        file_set = set(files)
        
        # Find all browser types that match the signature
        matching_browsers = []
        
        for browser_type, signature_files in self.BROWSER_SIGNATURES.items():
            matches = sum(1 for sig_file in signature_files if sig_file in file_set)
            
            # Require minimum number of signature files to match
            if matches >= min(self.MIN_SIGNATURE_MATCH, len(signature_files)):
                matching_browsers.append((browser_type, matches))
        
        if not matching_browsers:
            return None
        
        # If multiple browsers match, prefer the one with more matches
        # or use directory name hints to disambiguate
        if len(matching_browsers) == 1:
            return matching_browsers[0][0]
        
        # Sort by number of matches (descending) and then by browser name for consistency
        matching_browsers.sort(key=lambda x: (-x[1], x[0]))
        
        # Use directory name hints to disambiguate between similar browsers
        dir_name_lower = directory.name.lower()
        
        # Check for specific browser name hints in directory path
        for browser_type, _ in matching_browsers:
            if browser_type.lower() in dir_name_lower:
                return browser_type
        
        # If no directory hints, return the browser with most matches
        return matching_browsers[0][0]
    
    def _is_profile_directory(self, directory: Path, browser_type: str) -> bool:
        """
        Check if directory contains a valid browser profile.
        
        Args:
            directory: Directory to check
            browser_type: Type of browser to check for
            
        Returns:
            True if directory contains a valid profile
        """
        if not directory.is_dir():
            return False
        
        signature_files = self.BROWSER_SIGNATURES.get(browser_type, [])
        if not signature_files:
            return False
        
        # Check if signature files exist in directory
        try:
            files_in_dir = [f.name for f in directory.iterdir() if f.is_file()]
            matches = sum(1 for sig_file in signature_files if sig_file in files_in_dir)
            
            # Require minimum number of signature files
            return matches >= min(self.MIN_SIGNATURE_MATCH, len(signature_files))
        
        except (PermissionError, OSError):
            return False
    
    def get_supported_browsers(self) -> List[str]:
        """
        Get list of supported browser types.
        
        Returns:
            List of supported browser type names
        """
        return list(self.BROWSER_SIGNATURES.keys())
    
    def get_browser_signature(self, browser_type: str) -> List[str]:
        """
        Get signature files for a specific browser type.
        
        Args:
            browser_type: Browser type to get signature for
            
        Returns:
            List of signature files
            
        Raises:
            InputError: If browser type is not supported
        """
        if browser_type not in self.BROWSER_SIGNATURES:
            raise InputError(f"Unsupported browser type: {browser_type}")
        
        return self.BROWSER_SIGNATURES[browser_type].copy()