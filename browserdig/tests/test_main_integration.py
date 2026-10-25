"""
Integration tests for main dispatcher and workflow orchestration.
"""

import pytest
import tempfile
import json
from pathlib import Path
from unittest.mock import patch, MagicMock

from browserdig.main import BrowserDig, WorkflowConfig, ProcessingResult
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.exceptions import BaseError, InputError


class TestWorkflowConfig:
    """Test WorkflowConfig dataclass."""
    
    def test_default_config(self):
        """Test default configuration values."""
        config = WorkflowConfig()
        
        assert config.max_workers is not None
        assert config.enable_findings is True
        assert config.rules_path is None
        assert config.enable_yaml is False
        assert config.output_formats == ['json']
        assert config.verbose == 0
        assert config.quiet is False
    
    def test_custom_config(self):
        """Test custom configuration values."""
        config = WorkflowConfig(
            max_workers=8,
            enable_findings=False,
            rules_path=Path('rules.yaml'),
            enable_yaml=True,
            output_formats=['html', 'csv'],
            verbose=2,
            quiet=True
        )
        
        assert config.max_workers == 8
        assert config.enable_findings is False
        assert config.rules_path == Path('rules.yaml')
        assert config.enable_yaml is True
        assert config.output_formats == ['html', 'csv']
        assert config.verbose == 2
        assert config.quiet is True


class TestProcessingResult:
    """Test ProcessingResult dataclass."""
    
    def test_processing_result_creation(self):
        """Test ProcessingResult creation."""
        profile_path = Path('/test/profile')
        events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit'
            )
        ]
        
        result = ProcessingResult(
            profile_path=profile_path,
            browser_type='chrome',
            events=events,
            findings=[],
            errors=[],
            success=True
        )
        
        assert result.profile_path == profile_path
        assert result.browser_type == 'chrome'
        assert len(result.events) == 1
        assert result.success is True


class TestBrowserDigInitialization:
    """Test BrowserDig initialization."""
    
    def test_default_initialization(self):
        """Test initialization with default config."""
        browserdig = BrowserDig()
        
        assert browserdig.config is not None
        assert browserdig.timeline_engine is not None
        assert browserdig.output_manager is not None
        assert browserdig.detector is not None
        assert browserdig.unzipper is not None
        assert browserdig.logger is not None
    
    def test_custom_config_initialization(self):
        """Test initialization with custom config."""
        config = WorkflowConfig(verbose=2, quiet=False)
        browserdig = BrowserDig(config)
        
        assert browserdig.config == config
        assert browserdig.config.verbose == 2
    
    def test_parser_registry_initialization(self):
        """Test that parser registry is properly initialized."""
        browserdig = BrowserDig()
        
        # Should have at least the basic parsers
        expected_parsers = ['chrome', 'firefox', 'edge', 'brave', 'opera', 'vivaldi']
        
        for parser_name in expected_parsers:
            assert parser_name in browserdig._parser_registry
    
    def test_get_parser_valid_browser(self):
        """Test getting parser for valid browser type."""
        browserdig = BrowserDig()
        
        parser = browserdig._get_parser('chrome')
        assert parser is not None
    
    def test_get_parser_invalid_browser(self):
        """Test getting parser for invalid browser type."""
        browserdig = BrowserDig()
        
        with pytest.raises(InputError):
            browserdig._get_parser('invalid_browser')


class TestWorkflowMethods:
    """Test workflow orchestration methods."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.config = WorkflowConfig(quiet=True)  # Suppress output during tests
        self.browserdig = BrowserDig(self.config)
    
    def test_extract_input_directory(self):
        """Test extracting input when it's a directory."""
        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir)
            result = self.browserdig._extract_input(input_path)
            assert result == input_path
    
    def test_extract_input_invalid_path(self):
        """Test extracting input with invalid path."""
        invalid_path = Path('/nonexistent/path')
        
        with pytest.raises(InputError):
            self.browserdig._extract_input(invalid_path)
    
    @patch('browserdig.main.BrowserDig._get_parser')
    def test_process_profile_success(self, mock_get_parser):
        """Test successful profile processing."""
        # Mock parser
        mock_parser = MagicMock()
        mock_events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit'
            )
        ]
        mock_parser.parse_profile.return_value = mock_events
        mock_get_parser.return_value = mock_parser
        
        # Test processing
        profile_info = (Path('/test/profile'), 'chrome')
        result = self.browserdig._process_profile(profile_info)
        
        assert result.success is True
        assert len(result.events) == 1
        assert result.browser_type == 'chrome'
        assert len(result.errors) == 0
    
    @patch('browserdig.main.BrowserDig._get_parser')
    def test_process_profile_failure(self, mock_get_parser):
        """Test profile processing failure."""
        # Mock parser that raises exception
        mock_parser = MagicMock()
        mock_parser.parse_profile.side_effect = Exception("Parse error")
        mock_get_parser.return_value = mock_parser
        
        # Test processing
        profile_info = (Path('/test/profile'), 'chrome')
        result = self.browserdig._process_profile(profile_info)
        
        assert result.success is False
        assert len(result.events) == 0
        assert len(result.errors) == 1
        assert "Parse error" in result.errors[0]
    
    def test_selftest_workflow(self):
        """Test selftest workflow execution."""
        success = self.browserdig.run_selftest_workflow(quick=True)
        
        # Should succeed with basic functionality check
        assert success is True


class TestWorkflowIntegration:
    """Integration tests for complete workflows."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.config = WorkflowConfig(quiet=True)
        self.browserdig = BrowserDig(self.config)
    
    @patch('browserdig.main.BrowserDetector.detect_browsers')
    @patch('browserdig.main.BrowserDig._get_parser')
    def test_scan_workflow_basic(self, mock_get_parser, mock_detect_browsers):
        """Test basic scan workflow execution."""
        # Mock browser detection
        mock_detect_browsers.return_value = [(Path('/test/profile'), 'chrome')]
        
        # Mock parser
        mock_parser = MagicMock()
        mock_events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit'
            )
        ]
        mock_parser.parse_profile.return_value = mock_events
        mock_get_parser.return_value = mock_parser
        
        # Test scan workflow
        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir)
            output_dir = Path(temp_dir) / 'output'
            
            events = self.browserdig.run_scan_workflow(input_path, output_dir)
            
            assert len(events) == 1
            assert events[0].browser == 'chrome'
            assert output_dir.exists()
    
    @patch('browserdig.main.BrowserDetector.detect_browsers')
    def test_scan_workflow_no_profiles(self, mock_detect_browsers):
        """Test scan workflow with no detected profiles."""
        # Mock no browser detection
        mock_detect_browsers.return_value = []
        
        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir)
            output_dir = Path(temp_dir) / 'output'
            
            with pytest.raises(InputError):
                self.browserdig.run_scan_workflow(input_path, output_dir)
    
    @patch('browserdig.main.BrowserDig._get_parser')
    def test_parse_workflow_basic(self, mock_get_parser):
        """Test basic parse workflow execution."""
        # Mock parser
        mock_parser = MagicMock()
        mock_events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit'
            )
        ]
        mock_parser.parse_profile.return_value = mock_events
        mock_get_parser.return_value = mock_parser
        
        # Test parse workflow
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            output_dir = Path(temp_dir) / 'output'
            
            events = self.browserdig.run_parse_workflow(
                profile_path=profile_path,
                browser_type='chrome',
                artifacts=['all'],
                output_dir=output_dir
            )
            
            assert len(events) == 1
            assert events[0].browser == 'chrome'
            assert output_dir.exists()
    
    def test_report_workflow_basic(self):
        """Test basic report workflow execution."""
        # Create test events file
        with tempfile.TemporaryDirectory() as temp_dir:
            events_file = Path(temp_dir) / 'events.jsonl'
            output_file = Path(temp_dir) / 'report.html'
            
            # Create sample events
            test_event = UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit',
                url='https://example.com'
            )
            
            # Write events to JSONL
            with open(events_file, 'w') as f:
                f.write(json.dumps(test_event.to_dict()) + '\n')
            
            # Test report generation
            self.browserdig.run_report_workflow(
                events_file=events_file,
                output_file=output_file,
                report_format='html'
            )
            
            assert output_file.exists()
            assert output_file.stat().st_size > 0


class TestErrorHandling:
    """Test error handling in workflows."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.config = WorkflowConfig(quiet=True)
        self.browserdig = BrowserDig(self.config)
    
    def test_invalid_input_path(self):
        """Test handling of invalid input paths."""
        invalid_path = Path('/nonexistent/path')
        output_dir = Path('/tmp/output')
        
        with pytest.raises(InputError):
            self.browserdig.run_scan_workflow(invalid_path, output_dir)
    
    def test_invalid_browser_type(self):
        """Test handling of invalid browser types."""
        with tempfile.TemporaryDirectory() as temp_dir:
            profile_path = Path(temp_dir)
            output_dir = Path(temp_dir) / 'output'
            
            with pytest.raises(InputError):
                self.browserdig.run_parse_workflow(
                    profile_path=profile_path,
                    browser_type='invalid_browser',
                    artifacts=['all'],
                    output_dir=output_dir
                )
    
    def test_missing_events_file(self):
        """Test handling of missing events file in report workflow."""
        with tempfile.TemporaryDirectory() as temp_dir:
            events_file = Path(temp_dir) / 'nonexistent.jsonl'
            output_file = Path(temp_dir) / 'report.html'
            
            with pytest.raises(Exception):  # Should raise IOError or similar
                self.browserdig.run_report_workflow(
                    events_file=events_file,
                    output_file=output_file,
                    report_format='html'
                )


class TestParallelProcessing:
    """Test parallel processing functionality."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.config = WorkflowConfig(max_workers=2, quiet=True)
        self.browserdig = BrowserDig(self.config)
    
    @patch('browserdig.main.BrowserDetector.detect_browsers')
    @patch('browserdig.main.BrowserDig._get_parser')
    def test_parallel_profile_processing(self, mock_get_parser, mock_detect_browsers):
        """Test that multiple profiles are processed in parallel."""
        # Mock multiple browser profiles
        mock_detect_browsers.return_value = [
            (Path('/test/profile1'), 'chrome'),
            (Path('/test/profile2'), 'firefox'),
            (Path('/test/profile3'), 'chrome')
        ]
        
        # Mock parser
        mock_parser = MagicMock()
        mock_events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit'
            )
        ]
        mock_parser.parse_profile.return_value = mock_events
        mock_get_parser.return_value = mock_parser
        
        # Test parallel processing
        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir)
            output_dir = Path(temp_dir) / 'output'
            
            events = self.browserdig.run_scan_workflow(input_path, output_dir)
            
            # Should process all profiles
            assert len(events) == 3  # 3 profiles * 1 event each
            
            # Verify parser was called for each profile
            assert mock_parser.parse_profile.call_count == 3


class TestOutputGeneration:
    """Test output generation functionality."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.config = WorkflowConfig(quiet=True)
        self.browserdig = BrowserDig(self.config)
    
    def test_generate_outputs_json(self):
        """Test JSON output generation."""
        events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit'
            )
        ]
        
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            
            self.browserdig.config.output_formats = ['json']
            self.browserdig._generate_outputs(events, [], output_dir)
            
            events_file = output_dir / 'events.jsonl'
            assert events_file.exists()
    
    def test_generate_outputs_all_formats(self):
        """Test generation of all output formats."""
        events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='default',
                artifact='history',
                event_type='visit'
            )
        ]
        
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            
            self.browserdig.config.output_formats = ['all']
            self.browserdig._generate_outputs(events, [], output_dir)
            
            # Check all expected files exist
            assert (output_dir / 'events.jsonl').exists()
            assert (output_dir / 'events.csv').exists()
            assert (output_dir / 'timeline.csv').exists()
            assert (output_dir / 'report.html').exists()