"""
Tests for terminal output functionality.
"""

import os
import sys
from io import StringIO
from unittest.mock import patch, MagicMock

import pytest

from browserdig.core.output import TerminalOutput
from browserdig.core.timeline import UnifiedEvent
from browserdig.core.rules import Finding


class TestTerminalOutput:
    """Test cases for TerminalOutput class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.terminal = TerminalOutput()
        
        # Create sample events
        self.sample_events = [
            UnifiedEvent(
                timestamp_utc='2024-01-01T10:00:00Z',
                browser='chrome',
                profile='Default',
                artifact='history',
                event_type='visit',
                url='https://example.com',
                domain='example.com',
                title='Example Site',
                src_path='/path/to/History',
                rowid=1,
                rule_hits=['suspicious_domain']
            ),
            UnifiedEvent(
                timestamp_utc='2024-01-01T11:00:00Z',
                browser='firefox',
                profile='default-release',
                artifact='downloads',
                event_type='download',
                url='https://malware.example.com/file.exe',
                domain='malware.example.com',
                download_path='/Downloads/file.exe',
                file_name='file.exe',
                file_hash_sha256='abc123',
                src_path='/path/to/places.sqlite',
                rowid=2,
                rule_hits=['malicious_download', 'executable_file']
            ),
            UnifiedEvent(
                timestamp_utc='2024-01-01T12:00:00Z',
                browser='chrome',
                profile='Default',
                artifact='cookies',
                event_type='cookie',
                cookie_name='session_id',
                cookie_domain='.example.com',
                src_path='/path/to/Cookies',
                rowid=3
            )
        ]
        
        # Create sample findings
        self.sample_findings = [
            Finding(
                rule_id='suspicious_domain',
                rule_name='Suspicious Domain Access',
                level='HIGH',
                event=self.sample_events[0],
                rationale='Domain matches known malicious pattern'
            ),
            Finding(
                rule_id='malicious_download',
                rule_name='Malicious File Download',
                level='CRITICAL',
                event=self.sample_events[1],
                rationale='Downloaded file from known malware domain'
            ),
            Finding(
                rule_id='info_finding',
                rule_name='Information Finding',
                level='INFO',
                event=self.sample_events[2],
                rationale='Cookie created for tracking analysis'
            )
        ]
    
    def test_color_detection_with_tty(self):
        """Test color detection when stdout is a TTY."""
        with patch('sys.stdout.isatty', return_value=True):
            with patch.dict(os.environ, {'TERM': 'xterm-256color'}):
                terminal = TerminalOutput()
                assert terminal.supports_color is True
    
    def test_color_detection_without_tty(self):
        """Test color detection when stdout is not a TTY (redirected)."""
        with patch('sys.stdout.isatty', return_value=False):
            terminal = TerminalOutput()
            assert terminal.supports_color is False
    
    def test_color_detection_various_terms(self):
        """Test color detection with various TERM values."""
        color_terms = [
            'xterm', 'xterm-color', 'xterm-256color',
            'screen', 'screen-256color',
            'tmux', 'tmux-256color',
            'rxvt', 'rxvt-unicode',
            'linux', 'cygwin'
        ]
        
        with patch('sys.stdout.isatty', return_value=True):
            for term in color_terms:
                with patch.dict(os.environ, {'TERM': term}, clear=True):
                    terminal = TerminalOutput()
                    assert terminal.supports_color is True, f"Failed for TERM={term}"
    
    def test_color_detection_no_color_terms(self):
        """Test color detection with non-color terminals."""
        no_color_terms = ['dumb', 'unknown', '']
        
        with patch('sys.stdout.isatty', return_value=True):
            for term in no_color_terms:
                with patch.dict(os.environ, {'TERM': term}, clear=True):
                    terminal = TerminalOutput()
                    assert terminal.supports_color is False, f"Failed for TERM={term}"
    
    def test_color_detection_colorterm_env(self):
        """Test color detection with COLORTERM environment variable."""
        with patch('sys.stdout.isatty', return_value=True):
            with patch.dict(os.environ, {'COLORTERM': 'truecolor', 'TERM': 'dumb'}):
                terminal = TerminalOutput()
                assert terminal.supports_color is True
    
    def test_colorize_with_color_support(self):
        """Test text colorization when color is supported."""
        with patch('sys.stdout.isatty', return_value=True):
            with patch.dict(os.environ, {'TERM': 'xterm-256color'}):
                terminal = TerminalOutput()
                
                result = terminal.colorize('test', 'red')
                assert result == '\033[31mtest\033[0m'
                
                result = terminal.colorize('bold text', 'bold')
                assert result == '\033[1mbold text\033[0m'
    
    def test_colorize_without_color_support(self):
        """Test text colorization when color is not supported."""
        with patch('sys.stdout.isatty', return_value=False):
            terminal = TerminalOutput()
            
            result = terminal.colorize('test', 'red')
            assert result == 'test'  # No color codes
            
            result = terminal.colorize('bold text', 'bold')
            assert result == 'bold text'  # No color codes
    
    def test_colorize_invalid_color(self):
        """Test colorization with invalid color name."""
        with patch('sys.stdout.isatty', return_value=True):
            with patch.dict(os.environ, {'TERM': 'xterm-256color'}):
                terminal = TerminalOutput()
                
                result = terminal.colorize('test', 'invalid_color')
                assert result == 'test'  # No color applied for invalid color
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_header(self, mock_stdout):
        """Test header printing."""
        with patch('sys.stdout.isatty', return_value=True):
            with patch.dict(os.environ, {'TERM': 'xterm-256color'}):
                terminal = TerminalOutput()
                terminal.print_header('Test Header')
                
                output = mock_stdout.getvalue()
                assert 'Test Header' in output
                assert '=' in output  # Separator
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_section(self, mock_stdout):
        """Test section printing."""
        terminal = TerminalOutput()
        terminal.print_section('Test Section')
        
        output = mock_stdout.getvalue()
        assert 'Test Section' in output
        assert '-' in output  # Separator
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_summary_with_findings(self, mock_stdout):
        """Test summary printing with findings."""
        terminal = TerminalOutput()
        terminal.print_summary(self.sample_events, self.sample_findings)
        
        output = mock_stdout.getvalue()
        
        # Check basic statistics
        assert 'Total Events: 3' in output
        assert 'Total Findings: 3' in output
        
        # Check risk level breakdown
        assert 'Risk Level Breakdown' in output
        assert 'CRITICAL' in output
        assert 'HIGH' in output
        assert 'INFO' in output
        
        # Check top findings
        assert 'Top Security Findings' in output
        assert 'Malicious File Download' in output
        assert 'Suspicious Domain Access' in output
        
        # Check browser breakdown
        assert 'Browser Activity' in output
        assert 'Chrome' in output
        assert 'Firefox' in output
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_summary_no_findings(self, mock_stdout):
        """Test summary printing with no findings."""
        terminal = TerminalOutput()
        terminal.print_summary(self.sample_events, [])
        
        output = mock_stdout.getvalue()
        
        # Check basic statistics
        assert 'Total Events: 3' in output
        assert 'Total Findings: 0' in output
        
        # Check no findings message
        assert 'No security findings detected' in output
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_summary_empty_data(self, mock_stdout):
        """Test summary printing with empty data."""
        terminal = TerminalOutput()
        terminal.print_summary([], [])
        
        output = mock_stdout.getvalue()
        
        # Check basic statistics
        assert 'Total Events: 0' in output
        assert 'Total Findings: 0' in output
        assert 'No security findings detected' in output
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_progress_with_total(self, mock_stdout):
        """Test progress printing with total count."""
        terminal = TerminalOutput()
        terminal.print_progress('Processing files', 5, 10)
        
        output = mock_stdout.getvalue()
        assert 'Processing files' in output
        assert '5/10' in output
        assert '50.0%' in output
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_progress_without_total(self, mock_stdout):
        """Test progress printing without total count."""
        terminal = TerminalOutput()
        terminal.print_progress('Processing files')
        
        output = mock_stdout.getvalue()
        assert 'Processing files' in output
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_print_status_messages(self, mock_stdout):
        """Test various status message types."""
        terminal = TerminalOutput()
        
        terminal.print_info('Info message')
        terminal.print_success('Success message')
        terminal.print_warning('Warning message')
        terminal.print_error('Error message')
        
        output = mock_stdout.getvalue()
        assert 'Info message' in output
        assert 'Success message' in output
        assert 'Warning message' in output
        assert 'Error message' in output
    
    def test_create_progress_bar_various_percentages(self):
        """Test progress bar creation with various percentages."""
        terminal = TerminalOutput()
        
        # Test different percentages
        bar_0 = terminal._create_progress_bar(0)
        assert '░' in bar_0  # Should be mostly empty
        
        bar_50 = terminal._create_progress_bar(50)
        assert '█' in bar_50 and '░' in bar_50  # Should be half filled
        
        bar_100 = terminal._create_progress_bar(100)
        assert '█' in bar_100  # Should be mostly filled
    
    def test_create_progress_bar_custom_width(self):
        """Test progress bar creation with custom width."""
        terminal = TerminalOutput()
        
        bar = terminal._create_progress_bar(50, width=10)
        # Should contain brackets and be appropriate length
        assert '[' in bar and ']' in bar
        # Total length should account for brackets and content
        assert len(bar.replace('\033[', '').replace('m', '')) >= 10
    
    def test_progress_bar_colors_with_color_support(self):
        """Test progress bar colors when color is supported."""
        with patch('sys.stdout.isatty', return_value=True):
            with patch.dict(os.environ, {'TERM': 'xterm-256color'}):
                terminal = TerminalOutput()
                
                # Low percentage should use red
                bar_low = terminal._create_progress_bar(20)
                assert '\033[31m' in bar_low  # Red color code
                
                # Medium percentage should use yellow
                bar_medium = terminal._create_progress_bar(50)
                assert '\033[33m' in bar_medium  # Yellow color code
                
                # High percentage should use green
                bar_high = terminal._create_progress_bar(80)
                assert '\033[32m' in bar_high  # Green color code
    
    def test_progress_bar_no_colors_without_support(self):
        """Test progress bar without colors when color is not supported."""
        with patch('sys.stdout.isatty', return_value=False):
            terminal = TerminalOutput()
            
            bar = terminal._create_progress_bar(50)
            # Should not contain ANSI color codes
            assert '\033[' not in bar
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_clear_line_with_color_support(self, mock_stdout):
        """Test line clearing with color support."""
        with patch('sys.stdout.isatty', return_value=True):
            with patch.dict(os.environ, {'TERM': 'xterm-256color'}):
                terminal = TerminalOutput()
                terminal.clear_line()
                
                output = mock_stdout.getvalue()
                assert '\033[K' in output  # ANSI clear line sequence
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_clear_line_without_color_support(self, mock_stdout):
        """Test line clearing without color support."""
        with patch('sys.stdout.isatty', return_value=False):
            terminal = TerminalOutput()
            terminal.clear_line()
            
            output = mock_stdout.getvalue()
            # Should use spaces to clear line
            assert ' ' in output
            assert '\033[K' not in output
    
    @patch('sys.stdout', new_callable=StringIO)
    def test_finish_progress(self, mock_stdout):
        """Test finishing progress display."""
        terminal = TerminalOutput()
        terminal.finish_progress()
        
        output = mock_stdout.getvalue()
        assert '\n' in output  # Should move to next line
    
    def test_risk_color_mapping(self):
        """Test that risk levels are mapped to appropriate colors."""
        expected_colors = {
            'CRITICAL': 'bright_red',
            'HIGH': 'red',
            'MEDIUM': 'yellow',
            'LOW': 'green',
            'INFO': 'blue'
        }
        
        for risk_level, expected_color in expected_colors.items():
            assert TerminalOutput.RISK_COLORS[risk_level] == expected_color
    
    def test_color_codes_defined(self):
        """Test that all required color codes are defined."""
        required_colors = [
            'reset', 'bold', 'dim',
            'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white',
            'bright_red', 'bright_green', 'bright_yellow', 'bright_blue',
            'bright_magenta', 'bright_cyan', 'bright_white'
        ]
        
        for color in required_colors:
            assert color in TerminalOutput.COLORS
            assert TerminalOutput.COLORS[color].startswith('\033[')
    
    def test_findings_sorting_in_summary(self):
        """Test that findings are sorted by severity in summary."""
        # Create findings with mixed severity levels
        mixed_findings = [
            Finding('low_rule', 'Low Risk', 'LOW', self.sample_events[0], 'Low risk'),
            Finding('critical_rule', 'Critical Risk', 'CRITICAL', self.sample_events[1], 'Critical'),
            Finding('medium_rule', 'Medium Risk', 'MEDIUM', self.sample_events[2], 'Medium risk'),
            Finding('high_rule', 'High Risk', 'HIGH', self.sample_events[0], 'High risk'),
        ]
        
        with patch('sys.stdout', new_callable=StringIO) as mock_stdout:
            terminal = TerminalOutput()
            terminal.print_summary(self.sample_events, mixed_findings)
            
            output = mock_stdout.getvalue()
            
            # Find positions of findings in output
            critical_pos = output.find('Critical Risk')
            high_pos = output.find('High Risk')
            medium_pos = output.find('Medium Risk')
            low_pos = output.find('Low Risk')
            
            # Should be sorted by severity (CRITICAL first, then HIGH, etc.)
            assert critical_pos < high_pos < medium_pos < low_pos