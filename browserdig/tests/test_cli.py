"""
Tests for CLI argument parsing and subcommand handling.
"""

import pytest
import argparse
from unittest.mock import patch, MagicMock
from browserdig.cli import BrowserDigCLI


class TestBrowserDigCLI:
    """Test cases for BrowserDigCLI class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.cli = BrowserDigCLI()
        self.parser = self.cli.create_parser()
    
    def test_parser_creation(self):
        """Test that parser is created with correct structure."""
        assert isinstance(self.parser, argparse.ArgumentParser)
        assert self.parser.prog == 'browserdig'
        assert 'Cross-platform browser forensics sweeper' in self.parser.description
    
    def test_global_options(self):
        """Test global command line options."""
        # Test version option
        with pytest.raises(SystemExit):
            self.parser.parse_args(['--version'])
        
        # Test verbose option
        args = self.parser.parse_args(['--verbose', 'scan', 'test_input'])
        assert args.verbose == 1
        
        args = self.parser.parse_args(['-vvv', 'scan', 'test_input'])
        assert args.verbose == 3
        
        # Test quiet option
        args = self.parser.parse_args(['--quiet', 'scan', 'test_input'])
        assert args.quiet is True
        
        # Test no-color option
        args = self.parser.parse_args(['--no-color', 'scan', 'test_input'])
        assert args.no_color is True
    
    def test_scan_subcommand(self):
        """Test scan subcommand argument parsing."""
        # Basic scan command
        args = self.parser.parse_args(['scan', '/path/to/profiles'])
        assert args.command == 'scan'
        assert args.input == '/path/to/profiles'
        assert args.output_dir == './browserdig_output'
        assert args.format == 'all'
        assert args.browser is None
        assert args.rules is None
        assert args.enable_yaml is False
        assert args.threads is None
        assert args.no_findings is False
        
        # Scan with all options
        args = self.parser.parse_args([
            'scan', 'evidence.zip',
            '--output-dir', './results',
            '--browser', 'chrome',
            '--format', 'html',
            '--rules', 'custom_rules.yaml',
            '--enable-yaml',
            '--threads', '4',
            '--no-findings'
        ])
        assert args.input == 'evidence.zip'
        assert args.output_dir == './results'
        assert args.browser == 'chrome'
        assert args.format == 'html'
        assert args.rules == 'custom_rules.yaml'
        assert args.enable_yaml is True
        assert args.threads == 4
        assert args.no_findings is True
    
    def test_scan_browser_choices(self):
        """Test that scan subcommand accepts valid browser choices."""
        valid_browsers = ['chrome', 'firefox', 'safari', 'edge', 'brave', 'opera', 'vivaldi']
        
        for browser in valid_browsers:
            args = self.parser.parse_args(['scan', 'input', '--browser', browser])
            assert args.browser == browser
        
        # Test invalid browser choice
        with pytest.raises(SystemExit):
            self.parser.parse_args(['scan', 'input', '--browser', 'invalid'])
    
    def test_scan_format_choices(self):
        """Test that scan subcommand accepts valid format choices."""
        valid_formats = ['json', 'csv', 'html', 'all']
        
        for format_type in valid_formats:
            args = self.parser.parse_args(['scan', 'input', '--format', format_type])
            assert args.format == format_type
        
        # Test invalid format choice
        with pytest.raises(SystemExit):
            self.parser.parse_args(['scan', 'input', '--format', 'invalid'])
    
    def test_parse_subcommand(self):
        """Test parse subcommand argument parsing."""
        # Basic parse command
        args = self.parser.parse_args(['parse', '/path/to/profile', '--browser', 'chrome'])
        assert args.command == 'parse'
        assert args.input == '/path/to/profile'
        assert args.browser == 'chrome'
        assert args.artifact == 'all'
        assert args.output_dir == './browserdig_output'
        assert args.format == 'json'
        
        # Parse with all options
        args = self.parser.parse_args([
            'parse', '/path/to/profile',
            '--browser', 'firefox',
            '--artifact', 'history',
            '--output-dir', './parse_results',
            '--format', 'csv'
        ])
        assert args.browser == 'firefox'
        assert args.artifact == 'history'
        assert args.output_dir == './parse_results'
        assert args.format == 'csv'
    
    def test_parse_requires_browser(self):
        """Test that parse subcommand requires browser argument."""
        with pytest.raises(SystemExit):
            self.parser.parse_args(['parse', '/path/to/profile'])
    
    def test_parse_artifact_choices(self):
        """Test that parse subcommand accepts valid artifact choices."""
        valid_artifacts = ['history', 'cookies', 'logins', 'bookmarks', 'preferences', 'downloads', 'all']
        
        for artifact in valid_artifacts:
            args = self.parser.parse_args(['parse', 'input', '--browser', 'chrome', '--artifact', artifact])
            assert args.artifact == artifact
        
        # Test invalid artifact choice
        with pytest.raises(SystemExit):
            self.parser.parse_args(['parse', 'input', '--browser', 'chrome', '--artifact', 'invalid'])
    
    def test_report_subcommand(self):
        """Test report subcommand argument parsing."""
        # Basic report command
        args = self.parser.parse_args(['report', '--input', 'events.jsonl', '--format', 'html'])
        assert args.command == 'report'
        assert args.input == 'events.jsonl'
        assert args.format == 'html'
        assert args.output is None
        assert args.findings is None
        assert args.title == 'BrowserDig Analysis Report'
        
        # Report with all options
        args = self.parser.parse_args([
            'report',
            '--input', 'events.jsonl',
            '--format', 'csv',
            '--output', 'report.csv',
            '--findings', 'findings.json',
            '--title', 'Custom Report Title'
        ])
        assert args.output == 'report.csv'
        assert args.findings == 'findings.json'
        assert args.title == 'Custom Report Title'
    
    def test_report_requires_input_and_format(self):
        """Test that report subcommand requires input and format arguments."""
        with pytest.raises(SystemExit):
            self.parser.parse_args(['report'])
        
        with pytest.raises(SystemExit):
            self.parser.parse_args(['report', '--input', 'events.jsonl'])
        
        with pytest.raises(SystemExit):
            self.parser.parse_args(['report', '--format', 'html'])
    
    def test_report_format_choices(self):
        """Test that report subcommand accepts valid format choices."""
        valid_formats = ['html', 'csv', 'timeline']
        
        for format_type in valid_formats:
            args = self.parser.parse_args(['report', '--input', 'events.jsonl', '--format', format_type])
            assert args.format == format_type
        
        # Test invalid format choice
        with pytest.raises(SystemExit):
            self.parser.parse_args(['report', '--input', 'events.jsonl', '--format', 'invalid'])
    
    def test_rules_test_subcommand(self):
        """Test rules test subcommand argument parsing."""
        # Basic rules test command
        args = self.parser.parse_args(['rules', 'test', 'rules.yaml'])
        assert args.command == 'rules'
        assert args.rules_command == 'test'
        assert args.rules_file == 'rules.yaml'
        assert args.enable_yaml is False
        assert args.verbose is False
        
        # Rules test with options
        args = self.parser.parse_args([
            'rules', 'test', 'rules.yaml',
            '--enable-yaml',
            '--verbose'
        ])
        assert args.enable_yaml is True
        assert args.verbose is True
    
    def test_selftest_subcommand(self):
        """Test selftest subcommand argument parsing."""
        # Basic selftest command
        args = self.parser.parse_args(['selftest'])
        assert args.command == 'selftest'
        assert args.quick is False
        assert args.output_dir is None
        
        # Selftest with options
        args = self.parser.parse_args([
            'selftest',
            '--quick',
            '--output-dir', './selftest_results'
        ])
        assert args.quick is True
        assert args.output_dir == './selftest_results'
    
    def test_no_subcommand_shows_help(self):
        """Test that running without subcommand shows help."""
        with patch('sys.stdout') as mock_stdout:
            result = self.cli.run([])
            assert result == 1
    
    def test_unknown_subcommand(self):
        """Test handling of unknown subcommands."""
        with pytest.raises(SystemExit):
            self.parser.parse_args(['unknown_command'])
    
    @patch('browserdig.cli.BrowserDig')
    def test_handle_scan(self, mock_browserdig_class):
        """Test scan command handler."""
        # Mock the BrowserDig instance and its methods
        mock_browserdig = MagicMock()
        mock_browserdig.run_scan_workflow.return_value = []
        mock_browserdig_class.return_value = mock_browserdig
        
        args = self.parser.parse_args(['scan', '/path/to/profiles', '--browser', 'chrome', '--output-dir', './results'])
        result = self.cli.handle_scan(args)
        
        assert result == 0
        
        # Validate BrowserDig was initialized with correct config
        mock_browserdig_class.assert_called_once()
        config_arg = mock_browserdig_class.call_args[0][0]  # First positional argument
        assert config_arg.enable_findings is True  # --no-findings not specified
        assert config_arg.enable_yaml is False
        assert config_arg.output_formats == ['json', 'csv', 'html']  # 'all' format
        
        # Validate run_scan_workflow was called with correct arguments
        mock_browserdig.run_scan_workflow.assert_called_once()
        call_args = mock_browserdig.run_scan_workflow.call_args
        assert str(call_args.kwargs['input_path']) == '/path/to/profiles'
        assert str(call_args.kwargs['output_dir']) == 'results'
        assert call_args.kwargs['browser_filter'] == 'chrome'
    
    @patch('browserdig.cli.BrowserDig')
    def test_handle_parse(self, mock_browserdig_class):
        """Test parse command handler."""
        # Mock the BrowserDig instance and its methods
        mock_browserdig = MagicMock()
        mock_browserdig.run_parse_workflow.return_value = []
        mock_browserdig_class.return_value = mock_browserdig
        
        args = self.parser.parse_args(['parse', '/path/to/profile', '--browser', 'firefox', '--artifact', 'history', '--output-dir', './parse_output'])
        result = self.cli.handle_parse(args)
        
        assert result == 0
        
        # Validate BrowserDig was initialized with correct config
        mock_browserdig_class.assert_called_once()
        config_arg = mock_browserdig_class.call_args[0][0]
        assert config_arg.output_formats == ['json']  # default format
        
        # Validate run_parse_workflow was called with correct arguments
        mock_browserdig.run_parse_workflow.assert_called_once()
        call_args = mock_browserdig.run_parse_workflow.call_args
        assert str(call_args.kwargs['profile_path']) == '/path/to/profile'
        assert call_args.kwargs['browser_type'] == 'firefox'
        assert call_args.kwargs['artifacts'] == ['history']
        assert str(call_args.kwargs['output_dir']) == 'parse_output'
    
    @patch('browserdig.cli.BrowserDig')
    def test_handle_report(self, mock_browserdig_class):
        """Test report command handler."""
        # Mock the BrowserDig instance and its methods
        mock_browserdig = MagicMock()
        mock_browserdig.run_report_workflow.return_value = None
        mock_browserdig_class.return_value = mock_browserdig
        
        args = self.parser.parse_args(['report', '--input', 'events.jsonl', '--format', 'csv', '--output', 'custom_report.csv', '--findings', 'findings.json', '--title', 'Custom Title'])
        result = self.cli.handle_report(args)
        
        assert result == 0
        
        # Validate BrowserDig was initialized
        mock_browserdig_class.assert_called_once()
        
        # Validate run_report_workflow was called with correct arguments
        mock_browserdig.run_report_workflow.assert_called_once()
        call_args = mock_browserdig.run_report_workflow.call_args
        assert str(call_args.kwargs['events_file']) == 'events.jsonl'
        assert str(call_args.kwargs['output_file']) == 'custom_report.csv'
        assert call_args.kwargs['report_format'] == 'csv'
        assert str(call_args.kwargs['findings_file']) == 'findings.json'
        assert call_args.kwargs['title'] == 'Custom Title'
    
    @patch('builtins.print')
    def test_handle_rules_test(self, mock_print):
        """Test rules test command handler."""
        args = self.parser.parse_args(['rules', 'test', 'rules.yaml', '--enable-yaml', '--verbose'])
        result = self.cli.handle_rules_test(args)
        
        assert result == 0
        mock_print.assert_called()
        # Check that rules test info is printed with correct arguments
        calls = [call[0][0] for call in mock_print.call_args_list]
        assert any('Testing rules file: rules.yaml' in call for call in calls)
        assert any('YAML support enabled' in call for call in calls)
        
        # Validate the parsed arguments
        assert args.rules_file == 'rules.yaml'
        assert args.enable_yaml is True
        assert args.verbose is True
    
    @patch('browserdig.cli.BrowserDig')
    def test_handle_selftest(self, mock_browserdig_class):
        """Test selftest command handler."""
        # Mock the BrowserDig instance and its methods
        mock_browserdig = MagicMock()
        mock_browserdig.run_selftest_workflow.return_value = True
        mock_browserdig_class.return_value = mock_browserdig
        
        args = self.parser.parse_args(['selftest', '--quick', '--output-dir', './selftest_results'])
        result = self.cli.handle_selftest(args)
        
        assert result == 0
        
        # Validate BrowserDig was initialized
        mock_browserdig_class.assert_called_once()
        
        # Validate run_selftest_workflow was called with correct arguments
        mock_browserdig.run_selftest_workflow.assert_called_once()
        call_args = mock_browserdig.run_selftest_workflow.call_args
        assert str(call_args.kwargs['output_dir']) == 'selftest_results'
        assert call_args.kwargs['quick'] is True
    
    def test_run_method_dispatches_correctly(self):
        """Test that run method dispatches to correct handlers."""
        with patch.object(self.cli, 'handle_scan', return_value=0) as mock_scan:
            result = self.cli.run(['scan', 'input'])
            assert result == 0
            mock_scan.assert_called_once()
        
        with patch.object(self.cli, 'handle_parse', return_value=0) as mock_parse:
            result = self.cli.run(['parse', 'input', '--browser', 'chrome'])
            assert result == 0
            mock_parse.assert_called_once()
        
        with patch.object(self.cli, 'handle_report', return_value=0) as mock_report:
            result = self.cli.run(['report', '--input', 'events.jsonl', '--format', 'html'])
            assert result == 0
            mock_report.assert_called_once()
        
        with patch.object(self.cli, 'handle_rules_test', return_value=0) as mock_rules:
            result = self.cli.run(['rules', 'test', 'rules.yaml'])
            assert result == 0
            mock_rules.assert_called_once()
        
        with patch.object(self.cli, 'handle_selftest', return_value=0) as mock_selftest:
            result = self.cli.run(['selftest'])
            assert result == 0
            mock_selftest.assert_called_once()
    
    @patch('builtins.print')
    def test_unknown_command_in_run(self, mock_print):
        """Test handling of unknown command in run method."""
        # This shouldn't happen due to argparse validation, but test the fallback
        with patch.object(self.cli, 'create_parser') as mock_parser:
            mock_args = MagicMock()
            mock_args.command = 'unknown'
            mock_parser.return_value.parse_args.return_value = mock_args
            
            result = self.cli.run(['unknown'])
            assert result == 1
    
    def test_help_text_contains_examples(self):
        """Test that help text contains usage examples."""
        help_text = self.parser.format_help()
        assert 'browserdig scan /path/to/browser/profiles' in help_text
        assert 'browserdig parse --browser chrome' in help_text
        assert 'browserdig report --input results.jsonl' in help_text
        assert 'browserdig rules test rules.yaml' in help_text
        assert 'browserdig selftest' in help_text


    @patch('browserdig.cli.BrowserDig')
    def test_scan_config_mapping(self, mock_browserdig_class):
        """Test that scan arguments are correctly mapped to WorkflowConfig."""
        mock_browserdig = MagicMock()
        mock_browserdig.run_scan_workflow.return_value = []
        mock_browserdig_class.return_value = mock_browserdig
        
        # Test with various scan options
        args = self.parser.parse_args([
            'scan', 'input.zip',
            '--threads', '8',
            '--no-findings',
            '--rules', 'custom.yaml',
            '--enable-yaml',
            '--format', 'csv'
        ])
        
        result = self.cli.handle_scan(args)
        assert result == 0
        
        # Validate config was created correctly
        config_arg = mock_browserdig_class.call_args[0][0]
        assert config_arg.max_workers == 8
        assert config_arg.enable_findings is False  # --no-findings specified
        assert str(config_arg.rules_path) == 'custom.yaml'
        assert config_arg.enable_yaml is True
        assert config_arg.output_formats == ['csv']
    
    @patch('browserdig.cli.BrowserDig')
    def test_parse_artifact_handling(self, mock_browserdig_class):
        """Test that parse artifacts are handled correctly."""
        mock_browserdig = MagicMock()
        mock_browserdig.run_parse_workflow.return_value = []
        mock_browserdig_class.return_value = mock_browserdig
        
        # Test with 'all' artifacts
        args = self.parser.parse_args(['parse', 'profile', '--browser', 'chrome', '--artifact', 'all'])
        self.cli.handle_parse(args)
        
        call_args = mock_browserdig.run_parse_workflow.call_args
        assert call_args.kwargs['artifacts'] == ['all']
        
        # Test with specific artifact
        args = self.parser.parse_args(['parse', 'profile', '--browser', 'chrome', '--artifact', 'cookies'])
        self.cli.handle_parse(args)
        
        call_args = mock_browserdig.run_parse_workflow.call_args
        assert call_args.kwargs['artifacts'] == ['cookies']
    
    @patch('browserdig.cli.BrowserDig')
    def test_report_auto_output_filename(self, mock_browserdig_class):
        """Test that report generates auto output filename when not specified."""
        mock_browserdig = MagicMock()
        mock_browserdig.run_report_workflow.return_value = None
        mock_browserdig_class.return_value = mock_browserdig
        
        # Test HTML format auto-naming
        args = self.parser.parse_args(['report', '--input', 'events.jsonl', '--format', 'html'])
        self.cli.handle_report(args)
        
        call_args = mock_browserdig.run_report_workflow.call_args
        output_file = str(call_args.kwargs['output_file'])
        assert output_file.endswith('events_report.html')
        
        # Test CSV format auto-naming
        args = self.parser.parse_args(['report', '--input', 'data.jsonl', '--format', 'csv'])
        self.cli.handle_report(args)
        
        call_args = mock_browserdig.run_report_workflow.call_args
        output_file = str(call_args.kwargs['output_file'])
        assert output_file.endswith('data_report.csv')
        
        # Test timeline format auto-naming
        args = self.parser.parse_args(['report', '--input', 'events.jsonl', '--format', 'timeline'])
        self.cli.handle_report(args)
        
        call_args = mock_browserdig.run_report_workflow.call_args
        output_file = str(call_args.kwargs['output_file'])
        assert output_file.endswith('events_timeline.csv')
    
    @patch('browserdig.cli.BrowserDig')
    def test_selftest_failure_handling(self, mock_browserdig_class):
        """Test selftest failure returns correct exit code."""
        mock_browserdig = MagicMock()
        mock_browserdig.run_selftest_workflow.return_value = False  # Test failure
        mock_browserdig_class.return_value = mock_browserdig
        
        args = self.parser.parse_args(['selftest'])
        result = self.cli.handle_selftest(args)
        
        assert result == 1  # Should return 1 for failure


class TestCLIErrorHandling:
    """Test error handling in CLI."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.cli = BrowserDigCLI()
    
    def test_error_handling_structure(self):
        """Test that error handling structure is in place."""
        # This test verifies that the error handling code structure exists
        # The actual error handling will be tested in integration tests
        # when the real functionality is implemented in task 8.2
        
        # Check that all handler methods have try-except blocks
        import inspect
        
        for method_name in ['handle_scan', 'handle_parse', 'handle_report', 
                           'handle_rules_test', 'handle_selftest']:
            method = getattr(self.cli, method_name)
            source = inspect.getsource(method)
            assert 'try:' in source
            assert 'except BaseError' in source
            assert 'except Exception' in source


def test_main_function():
    """Test the main function."""
    from browserdig.cli import main
    
    with patch.object(BrowserDigCLI, 'run', return_value=0) as mock_run:
        result = main()
        assert result == 0
        mock_run.assert_called_once()