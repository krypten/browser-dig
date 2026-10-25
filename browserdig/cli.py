"""
CLI interface for BrowserDig

Provides command-line argument parsing and subcommand handling.
"""

import argparse
import sys
from pathlib import Path
from typing import List, Optional
from .core.exceptions import BaseError


class BrowserDigCLI:
    """
    Command-line interface for BrowserDig.
    
    Handles argument parsing and dispatches to appropriate handlers.
    """
    
    def create_parser(self) -> argparse.ArgumentParser:
        """
        Create the main argument parser with all subcommands.
        
        Returns:
            argparse.ArgumentParser: Configured parser
        """
        parser = argparse.ArgumentParser(
            prog='browserdig',
            description='Cross-platform browser forensics sweeper for offline analysis',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  browserdig scan /path/to/browser/profiles
  browserdig scan evidence.zip --output-dir ./results
  browserdig parse --browser chrome --artifact history /path/to/profile
  browserdig report --input results.jsonl --format html
  browserdig rules test rules.yaml
  browserdig selftest

For more information, visit: https://github.com/browserdig/browserdig
            """
        )
        
        # Global options
        # Import version dynamically to avoid import issues during build
        try:
            from ._version import __version__
            version_string = f'%(prog)s {__version__}'
        except ImportError:
            version_string = '%(prog)s unknown'
        
        parser.add_argument(
            '--version',
            action='version',
            version=version_string
        )
        
        parser.add_argument(
            '--verbose', '-v',
            action='count',
            default=0,
            help='Increase verbosity (use -v, -vv, or -vvv)'
        )
        
        parser.add_argument(
            '--quiet', '-q',
            action='store_true',
            help='Suppress all output except errors'
        )
        
        parser.add_argument(
            '--no-color',
            action='store_true',
            help='Disable colored output'
        )
        
        # Create subparsers
        subparsers = parser.add_subparsers(
            dest='command',
            help='Available commands',
            metavar='COMMAND'
        )
        
        # Scan subcommand
        self._add_scan_parser(subparsers)
        
        # Parse subcommand
        self._add_parse_parser(subparsers)
        
        # Report subcommand
        self._add_report_parser(subparsers)
        
        # Rules test subcommand
        self._add_rules_test_parser(subparsers)
        
        # Selftest subcommand
        self._add_selftest_parser(subparsers)
        
        return parser
    
    def _add_scan_parser(self, subparsers) -> None:
        """Add the scan subcommand parser."""
        scan_parser = subparsers.add_parser(
            'scan',
            help='Auto-detect and analyze browser profiles',
            description='Automatically detect browser profiles and perform comprehensive analysis'
        )
        
        scan_parser.add_argument(
            'input',
            help='Input path (directory or ZIP file containing browser profiles)'
        )
        
        scan_parser.add_argument(
            '--output-dir', '-o',
            default='./browserdig_output',
            help='Output directory for results (default: ./browserdig_output)'
        )
        
        scan_parser.add_argument(
            '--browser',
            choices=['chrome', 'firefox', 'safari', 'edge', 'brave', 'opera', 'vivaldi'],
            help='Limit analysis to specific browser type'
        )
        
        scan_parser.add_argument(
            '--format',
            choices=['json', 'csv', 'html', 'all'],
            default='all',
            help='Output format (default: all)'
        )
        
        scan_parser.add_argument(
            '--rules',
            help='Path to custom rules file (YAML or JSON)'
        )
        
        scan_parser.add_argument(
            '--enable-yaml',
            action='store_true',
            help='Enable YAML rule support (requires PyYAML)'
        )
        
        scan_parser.add_argument(
            '--threads',
            type=int,
            help='Number of worker threads (default: auto-detect)'
        )
        
        scan_parser.add_argument(
            '--memory-limit',
            type=int,
            help='Memory limit in MB (default: 512)'
        )
        
        scan_parser.add_argument(
            '--no-adaptive-scaling',
            action='store_true',
            help='Disable adaptive worker scaling based on system resources'
        )
        
        scan_parser.add_argument(
            '--no-resource-monitoring',
            action='store_true',
            help='Disable resource monitoring and performance optimization'
        )
        
        scan_parser.add_argument(
            '--no-findings',
            action='store_true',
            help='Skip rule evaluation and findings generation'
        )
    
    def _add_parse_parser(self, subparsers) -> None:
        """Add the parse subcommand parser."""
        parse_parser = subparsers.add_parser(
            'parse',
            help='Parse specific artifacts from browser profiles',
            description='Parse specific artifact types from specified browser profiles'
        )
        
        parse_parser.add_argument(
            'input',
            help='Input path (browser profile directory)'
        )
        
        parse_parser.add_argument(
            '--browser',
            required=True,
            choices=['chrome', 'firefox', 'safari', 'edge', 'brave', 'opera', 'vivaldi'],
            help='Browser type to parse'
        )
        
        parse_parser.add_argument(
            '--artifact',
            choices=['history', 'cookies', 'logins', 'bookmarks', 'preferences', 'downloads', 'all'],
            default='all',
            help='Artifact type to parse (default: all)'
        )
        
        parse_parser.add_argument(
            '--output-dir', '-o',
            default='./browserdig_output',
            help='Output directory for results (default: ./browserdig_output)'
        )
        
        parse_parser.add_argument(
            '--format',
            choices=['json', 'csv'],
            default='json',
            help='Output format (default: json)'
        )
    
    def _add_report_parser(self, subparsers) -> None:
        """Add the report subcommand parser."""
        report_parser = subparsers.add_parser(
            'report',
            help='Generate reports from existing analysis data',
            description='Generate reports in various formats from previously analyzed data'
        )
        
        report_parser.add_argument(
            '--input',
            required=True,
            help='Input file (JSONL events file from previous analysis)'
        )
        
        report_parser.add_argument(
            '--format',
            required=True,
            choices=['html', 'csv', 'timeline'],
            help='Report format to generate'
        )
        
        report_parser.add_argument(
            '--output', '-o',
            help='Output file path (default: auto-generated based on format)'
        )
        
        report_parser.add_argument(
            '--findings',
            help='Findings JSON file to include in report'
        )
        
        report_parser.add_argument(
            '--title',
            default='BrowserDig Analysis Report',
            help='Report title (for HTML reports)'
        )
    
    def _add_rules_test_parser(self, subparsers) -> None:
        """Add the rules test subcommand parser."""
        rules_parser = subparsers.add_parser(
            'rules',
            help='Validate and test rule files',
            description='Validate rule file syntax and test rule matching'
        )
        
        rules_subparsers = rules_parser.add_subparsers(
            dest='rules_command',
            help='Rules commands'
        )
        
        # Rules test subcommand
        test_parser = rules_subparsers.add_parser(
            'test',
            help='Test rule file syntax and structure'
        )
        
        test_parser.add_argument(
            'rules_file',
            help='Path to rules file (YAML or JSON)'
        )
        
        test_parser.add_argument(
            '--enable-yaml',
            action='store_true',
            help='Enable YAML rule support (requires PyYAML)'
        )
        
        test_parser.add_argument(
            '--verbose',
            action='store_true',
            help='Show detailed validation results'
        )
    
    def _add_selftest_parser(self, subparsers) -> None:
        """Add the selftest subcommand parser."""
        selftest_parser = subparsers.add_parser(
            'selftest',
            help='Run diagnostic tests on sample data',
            description='Run analysis on built-in sample corpus to verify functionality'
        )
        
        selftest_parser.add_argument(
            '--quick',
            action='store_true',
            help='Run quick tests only (skip performance benchmarks)'
        )
        
        selftest_parser.add_argument(
            '--output-dir',
            help='Directory to save selftest results'
        )
    
    def handle_scan(self, args) -> int:
        """Handle the scan subcommand"""
        try:
            # Lazy import to avoid loading heavy modules for simple commands
            from .main import BrowserDig, WorkflowConfig
            
            # Create workflow configuration
            config = WorkflowConfig(
                max_workers=args.threads,
                enable_findings=not args.no_findings,
                rules_path=Path(args.rules) if args.rules else None,
                enable_yaml=args.enable_yaml,
                output_formats=[args.format] if args.format != 'all' else ['json', 'csv', 'html'],
                verbose=getattr(args, 'verbose', 0),
                quiet=getattr(args, 'quiet', False),
                enable_resource_monitoring=not getattr(args, 'no_resource_monitoring', False),
                adaptive_scaling=not getattr(args, 'no_adaptive_scaling', False),
                memory_limit_mb=getattr(args, 'memory_limit', None)
            )
            
            # Create main dispatcher
            browserdig = BrowserDig(config)
            
            # Run scan workflow
            input_path = Path(args.input)
            output_dir = Path(args.output_dir)
            
            events = browserdig.run_scan_workflow(
                input_path=input_path,
                output_dir=output_dir,
                browser_filter=args.browser
            )
            
            return 0
            
        except BaseError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"Unexpected error: {e}", file=sys.stderr)
            return 1
    
    def handle_parse(self, args) -> int:
        """Handle the parse subcommand"""
        try:
            # Lazy import to avoid loading heavy modules for simple commands
            from .main import BrowserDig, WorkflowConfig
            
            # Create workflow configuration
            config = WorkflowConfig(
                output_formats=[args.format],
                verbose=getattr(args, 'verbose', 0),
                quiet=getattr(args, 'quiet', False)
            )
            
            # Create main dispatcher
            browserdig = BrowserDig(config)
            
            # Determine artifacts to parse
            artifacts = [args.artifact] if args.artifact != 'all' else ['all']
            
            # Run parse workflow
            profile_path = Path(args.input)
            output_dir = Path(args.output_dir)
            
            events = browserdig.run_parse_workflow(
                profile_path=profile_path,
                browser_type=args.browser,
                artifacts=artifacts,
                output_dir=output_dir
            )
            
            return 0
            
        except BaseError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"Unexpected error: {e}", file=sys.stderr)
            return 1
    
    def handle_report(self, args) -> int:
        """Handle the report subcommand"""
        try:
            # Lazy import to avoid loading heavy modules for simple commands
            from .main import BrowserDig, WorkflowConfig
            
            # Create workflow configuration
            config = WorkflowConfig(
                verbose=getattr(args, 'verbose', 0),
                quiet=getattr(args, 'quiet', False)
            )
            
            # Create main dispatcher
            browserdig = BrowserDig(config)
            
            # Determine output file
            input_path = Path(args.input)
            if args.output:
                output_file = Path(args.output)
            else:
                # Auto-generate output filename
                stem = input_path.stem
                if args.format == 'html':
                    output_file = input_path.parent / f"{stem}_report.html"
                elif args.format == 'csv':
                    output_file = input_path.parent / f"{stem}_report.csv"
                elif args.format == 'timeline':
                    output_file = input_path.parent / f"{stem}_timeline.csv"
                else:
                    output_file = input_path.parent / f"{stem}_report.{args.format}"
            
            # Run report workflow
            browserdig.run_report_workflow(
                events_file=input_path,
                output_file=output_file,
                report_format=args.format,
                findings_file=Path(args.findings) if args.findings else None,
                title=args.title
            )
            
            return 0
            
        except BaseError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"Unexpected error: {e}", file=sys.stderr)
            return 1
    
    def handle_rules_test(self, args) -> int:
        """Handle the rules test subcommand"""
        try:
            if args.rules_command == 'test':
                print(f"Testing rules file: {args.rules_file}")
                if args.enable_yaml:
                    print("YAML support enabled")
                
                # TODO: Implement actual rules test logic in task 8.2
                print("Rules test functionality will be implemented in task 8.2")
                return 0
            else:
                print("Unknown rules command", file=sys.stderr)
                return 1
                
        except BaseError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"Unexpected error: {e}", file=sys.stderr)
            return 1
    
    def handle_selftest(self, args) -> int:
        """Handle the selftest subcommand"""
        try:
            # Lazy import to avoid loading heavy modules for simple commands
            from .main import BrowserDig, WorkflowConfig
            
            # Create workflow configuration
            config = WorkflowConfig(
                verbose=getattr(args, 'verbose', 0),
                quiet=getattr(args, 'quiet', False)
            )
            
            # Create main dispatcher
            browserdig = BrowserDig(config)
            
            # Run selftest workflow
            success = browserdig.run_selftest_workflow(
                output_dir=Path(args.output_dir) if args.output_dir else None,
                quick=args.quick
            )
            
            return 0 if success else 1
            
        except BaseError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"Unexpected error: {e}", file=sys.stderr)
            return 1
    
    def run(self, args: Optional[List[str]] = None) -> int:
        """
        Run the CLI with the given arguments.
        
        Args:
            args: Command line arguments (defaults to sys.argv[1:])
            
        Returns:
            int: Exit code (0 for success, non-zero for error)
        """
        parser = self.create_parser()
        parsed_args = parser.parse_args(args)
        
        # Handle case where no subcommand is provided
        if not parsed_args.command:
            parser.print_help()
            return 1
        
        # Dispatch to appropriate handler
        if parsed_args.command == 'scan':
            return self.handle_scan(parsed_args)
        elif parsed_args.command == 'parse':
            return self.handle_parse(parsed_args)
        elif parsed_args.command == 'report':
            return self.handle_report(parsed_args)
        elif parsed_args.command == 'rules':
            return self.handle_rules_test(parsed_args)
        elif parsed_args.command == 'selftest':
            return self.handle_selftest(parsed_args)
        else:
            print(f"Unknown command: {parsed_args.command}", file=sys.stderr)
            return 1


def main() -> int:
    """Main entry point for the CLI."""
    cli = BrowserDigCLI()
    return cli.run()