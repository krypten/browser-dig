"""
Tests for BrowserDetector class

Tests browser profile detection with sample browser profile fixtures.
"""

import tempfile
from pathlib import Path
import pytest
from browserdig.inputs.detector import BrowserDetector, BrowserProfile
from browserdig.core.exceptions import InputError


class TestBrowserDetector:
    """Test cases for BrowserDetector class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = Path(tempfile.mkdtemp())
        self.detector = BrowserDetector()
    
    def teardown_method(self):
        """Clean up test fixtures."""
        if self.temp_dir.exists():
            import shutil
            shutil.rmtree(self.temp_dir)
    
    def create_browser_profile(self, browser_type: str, profile_name: str, 
                             signature_files: list = None) -> Path:
        """
        Create a mock browser profile directory with signature files.
        
        Args:
            browser_type: Type of browser (chrome, firefox, etc.)
            profile_name: Name of the profile directory
            signature_files: Optional list of signature files to create
            
        Returns:
            Path to created profile directory
        """
        if signature_files is None:
            signature_files = self.detector.BROWSER_SIGNATURES.get(browser_type, [])
        
        profile_dir = self.temp_dir / profile_name
        profile_dir.mkdir(parents=True, exist_ok=True)
        
        # Create signature files
        for sig_file in signature_files:
            (profile_dir / sig_file).touch()
        
        return profile_dir
    
    def test_detect_chrome_profile(self):
        """Test detection of Chrome browser profile."""
        profile_dir = self.create_browser_profile('chrome', 'Chrome_Profile')
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 1
        assert profiles[0].browser_type == 'chrome'
        assert profiles[0].profile_name == 'Chrome_Profile'
        assert profiles[0].profile_path == profile_dir
    
    def test_detect_firefox_profile(self):
        """Test detection of Firefox browser profile."""
        profile_dir = self.create_browser_profile('firefox', 'Firefox_Profile')
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 1
        assert profiles[0].browser_type == 'firefox'
        assert profiles[0].profile_name == 'Firefox_Profile'
        assert profiles[0].profile_path == profile_dir
    
    def test_detect_safari_profile(self):
        """Test detection of Safari browser profile."""
        profile_dir = self.create_browser_profile('safari', 'Safari_Profile')
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 1
        assert profiles[0].browser_type == 'safari'
        assert profiles[0].profile_name == 'Safari_Profile'
        assert profiles[0].profile_path == profile_dir
    
    def test_detect_multiple_browsers(self):
        """Test detection of multiple different browser types."""
        chrome_dir = self.create_browser_profile('chrome', 'Chrome')
        firefox_dir = self.create_browser_profile('firefox', 'Firefox')
        safari_dir = self.create_browser_profile('safari', 'Safari')
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 3
        
        # Sort profiles by browser type for consistent testing
        profiles.sort(key=lambda p: p.browser_type)
        
        assert profiles[0].browser_type == 'chrome'
        assert profiles[1].browser_type == 'firefox'
        assert profiles[2].browser_type == 'safari'
    
    def test_detect_multiple_chrome_profiles(self):
        """Test detection of multiple Chrome profiles."""
        default_dir = self.create_browser_profile('chrome', 'Default')
        profile1_dir = self.create_browser_profile('chrome', 'Profile 1')
        profile2_dir = self.create_browser_profile('chrome', 'Profile 2')
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 3
        
        # All should be Chrome profiles
        for profile in profiles:
            assert profile.browser_type == 'chrome'
        
        # Check profile names
        profile_names = {p.profile_name for p in profiles}
        assert profile_names == {'Default', 'Profile 1', 'Profile 2'}
    
    def test_detect_nested_profiles(self):
        """Test detection of profiles in nested directory structure."""
        # Create nested structure: browsers/chrome/Default/
        browsers_dir = self.temp_dir / 'browsers'
        chrome_dir = browsers_dir / 'chrome'
        profile_dir = chrome_dir / 'Default'
        profile_dir.mkdir(parents=True)
        
        # Create signature files in the profile directory
        for sig_file in self.detector.BROWSER_SIGNATURES['chrome']:
            (profile_dir / sig_file).touch()
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 1
        assert profiles[0].browser_type == 'chrome'
        assert profiles[0].profile_name == 'Default'
        assert profiles[0].profile_path == profile_dir
    
    def test_incomplete_signature_no_detection(self):
        """Test that incomplete signatures are not detected."""
        # Create directory with only one signature file (below minimum)
        incomplete_dir = self.temp_dir / 'incomplete'
        incomplete_dir.mkdir()
        (incomplete_dir / 'History').touch()  # Only one Chrome signature file
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 0
    
    def test_minimum_signature_detection(self):
        """Test detection with minimum required signature files."""
        # Create directory with exactly the minimum number of signature files
        min_dir = self.temp_dir / 'minimum'
        min_dir.mkdir()
        
        chrome_sigs = self.detector.BROWSER_SIGNATURES['chrome']
        min_required = min(self.detector.MIN_SIGNATURE_MATCH, len(chrome_sigs))
        
        # Create minimum required signature files
        for i in range(min_required):
            (min_dir / chrome_sigs[i]).touch()
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 1
        assert profiles[0].browser_type == 'chrome'
    
    def test_detect_profiles_specific_browser(self):
        """Test detecting profiles within a specific browser directory."""
        # Create browser directory with multiple profiles
        browser_dir = self.temp_dir / 'chrome_browser'
        browser_dir.mkdir()
        
        # Create multiple profile subdirectories
        for profile_name in ['Default', 'Profile 1', 'Profile 2']:
            profile_dir = browser_dir / profile_name
            profile_dir.mkdir()
            for sig_file in self.detector.BROWSER_SIGNATURES['chrome']:
                (profile_dir / sig_file).touch()
        
        profiles = self.detector.detect_profiles(browser_dir, 'chrome')
        
        assert len(profiles) == 3
        profile_names = {p.profile_name for p in profiles}
        assert profile_names == {'Default', 'Profile 1', 'Profile 2'}
    
    def test_detect_profiles_browser_dir_is_profile(self):
        """Test when the browser directory itself is a profile."""
        # Create browser directory that is also a profile
        browser_dir = self.temp_dir / 'chrome_profile'
        browser_dir.mkdir()
        
        # Add signature files directly to browser directory
        for sig_file in self.detector.BROWSER_SIGNATURES['chrome']:
            (browser_dir / sig_file).touch()
        
        profiles = self.detector.detect_profiles(browser_dir, 'chrome')
        
        assert len(profiles) == 1
        assert profiles[0].profile_name == 'chrome_profile'
        assert profiles[0].profile_path == browser_dir
    
    def test_nonexistent_directory(self):
        """Test handling of nonexistent directory."""
        nonexistent = self.temp_dir / 'nonexistent'
        
        with pytest.raises(InputError, match="Path does not exist"):
            self.detector.detect_browsers(nonexistent)
    
    def test_file_instead_of_directory(self):
        """Test handling when path is a file instead of directory."""
        file_path = self.temp_dir / 'not_a_directory.txt'
        file_path.touch()
        
        with pytest.raises(InputError, match="Path is not a directory"):
            self.detector.detect_browsers(file_path)
    
    def test_unknown_browser_type(self):
        """Test handling of unknown browser type in detect_profiles."""
        browser_dir = self.temp_dir / 'unknown_browser'
        browser_dir.mkdir()
        
        with pytest.raises(InputError, match="Unknown browser type"):
            self.detector.detect_profiles(browser_dir, 'unknown_browser')
    
    def test_get_supported_browsers(self):
        """Test getting list of supported browsers."""
        supported = self.detector.get_supported_browsers()
        
        assert isinstance(supported, list)
        assert 'chrome' in supported
        assert 'firefox' in supported
        assert 'safari' in supported
        assert len(supported) >= 3
    
    def test_get_browser_signature(self):
        """Test getting signature files for specific browser."""
        chrome_sig = self.detector.get_browser_signature('chrome')
        
        assert isinstance(chrome_sig, list)
        assert 'History' in chrome_sig
        assert 'Cookies' in chrome_sig
        assert 'Login Data' in chrome_sig
    
    def test_get_browser_signature_unknown(self):
        """Test getting signature for unknown browser type."""
        with pytest.raises(InputError, match="Unsupported browser type"):
            self.detector.get_browser_signature('unknown_browser')
    
    def test_browser_profile_equality(self):
        """Test BrowserProfile equality comparison."""
        profile1 = BrowserProfile('chrome', 'Default', Path('/path/to/profile'))
        profile2 = BrowserProfile('chrome', 'Default', Path('/path/to/profile'))
        profile3 = BrowserProfile('firefox', 'Default', Path('/path/to/profile'))
        
        assert profile1 == profile2
        assert profile1 != profile3
        assert profile1 != "not a profile"
    
    def test_browser_profile_repr(self):
        """Test BrowserProfile string representation."""
        profile = BrowserProfile('chrome', 'Default', Path('/path/to/profile'))
        repr_str = repr(profile)
        
        assert 'chrome' in repr_str
        assert 'Default' in repr_str
        assert '/path/to/profile' in repr_str
    
    def test_chromium_family_detection(self):
        """Test detection of Chromium-family browsers using directory name hints."""
        # Create directories with browser-specific names
        chromium_dir = self.temp_dir / 'chromium'
        chromium_dir.mkdir()
        for sig_file in self.detector.BROWSER_SIGNATURES['chromium']:
            (chromium_dir / sig_file).touch()
        
        edge_dir = self.temp_dir / 'edge'
        edge_dir.mkdir()
        for sig_file in self.detector.BROWSER_SIGNATURES['edge']:
            (edge_dir / sig_file).touch()
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        assert len(profiles) == 2
        
        browser_types = {p.browser_type for p in profiles}
        # Should detect based on directory name hints
        assert 'chromium' in browser_types
        assert 'edge' in browser_types
    
    def test_empty_directory(self):
        """Test scanning empty directory."""
        empty_dir = self.temp_dir / 'empty'
        empty_dir.mkdir()
        
        profiles = self.detector.detect_browsers(empty_dir)
        
        assert len(profiles) == 0
    
    def test_directory_with_non_browser_files(self):
        """Test directory with random files that don't match any browser signature."""
        random_dir = self.temp_dir / 'random_files'
        random_dir.mkdir()
        
        # Create some random files
        (random_dir / 'document.txt').touch()
        (random_dir / 'image.jpg').touch()
        (random_dir / 'config.ini').touch()
        
        profiles = self.detector.detect_browsers(random_dir)
        
        assert len(profiles) == 0
    
    def test_mixed_valid_invalid_directories(self):
        """Test scanning directory with mix of valid and invalid browser directories."""
        # Create valid Chrome profile
        chrome_dir = self.create_browser_profile('chrome', 'Valid_Chrome')
        
        # Create invalid directory (incomplete signature)
        invalid_dir = self.temp_dir / 'Invalid_Browser'
        invalid_dir.mkdir()
        (invalid_dir / 'random_file.txt').touch()
        
        # Create another valid Firefox profile
        firefox_dir = self.create_browser_profile('firefox', 'Valid_Firefox')
        
        profiles = self.detector.detect_browsers(self.temp_dir)
        
        # Should only detect the valid profiles
        assert len(profiles) == 2
        browser_types = {p.browser_type for p in profiles}
        assert browser_types == {'chrome', 'firefox'}