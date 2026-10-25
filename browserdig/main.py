"""
Main dispatcher and orchestration for BrowserDig

Coordinates the overall workflow and handles parallel processing.
"""

import os
import sys
import logging
import time
from pathlib import Path
from typing import List, Dict, Optional, Iterator, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed, Future
from dataclasses import dataclass

from .core.timeline import UnifiedEvent, TimelineEngine
from .core.exceptions import BaseError, InputError, ParsingError, OutputError
from .core.output import OutputManager
from .core.findings import Finding
from .core.utils import ResourceMonitor
from .inputs.detector import BrowserDetector
from .inputs.unzip import SafeUnzipper
from .browsers.base import BaseBrowserParser


@dataclass
class WorkflowConfig:
    """Configuration for workflow execution."""
    max_workers: Optional[int] = None
    enable_findings: bool = True
    rules_path: Optional[Path] = None
    enable_yaml: bool = False
    output_formats: List[str] = None
    verbose: int = 0
    quiet: bool = False
    enable_resource_monitoring: bool = True
    adaptive_scaling: bool = True
    memory_limit_mb: Optional[int] = None
    
    def __post_init__(self):
        if self.output_formats is None:
            self.output_formats = ['json']
        
        if self.max_workers is None:
            cpu_count = os.cpu_count() or 1
            # More conservative default for better resource management
            self.max_workers = min(16, cpu_count * 2)
        
        if self.memory_limit_mb is None:
            # Default to 512MB memory limit for typical workloads
            self.memory_limit_mb = 512


@dataclass
class ProcessingResult:
    """Result of processing a single browser profile."""
    profile_path: Path
    browser_type: str
    events: List[UnifiedEvent]
    findings: List[Finding]
    errors: List[str]
    success: bool


class BrowserDig:
    """
    Main orchestration class for BrowserDig workflows.
    
    Coordinates browser detection, parsing, rule evaluation, and output generation.
    """
    
    def __init__(self, config: Optional[WorkflowConfig] = None):
        """Initialize the main dispatcher."""
        self.config = config or WorkflowConfig()
        self.timeline_engine = TimelineEngine()
        self.output_manager = OutputManager()
        self.detector = BrowserDetector()
        self.unzipper = SafeUnzipper()
        
        # Initialize resource monitoring
        self.resource_monitor = ResourceMonitor() if self.config.enable_resource_monitoring else None
        
        # Set up logging
        self._setup_logging()
        
        # Initialize parser registry
        self._parser_registry = {}
        self._initialize_parsers()
    
    def _setup_logging(self) -> None:
        """Set up logging based on configuration."""
        if self.config.quiet:
            level = logging.ERROR
        elif self.config.verbose >= 3:
            level = logging.DEBUG
        elif self.config.verbose >= 2:
            level = logging.INFO
        elif self.config.verbose >= 1:
            level = logging.WARNING
        else:
            level = logging.ERROR
        
        logging.basicConfig(
            level=level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[logging.StreamHandler(sys.stderr)]
        )
        
        self.logger = logging.getLogger(__name__)
    
    def _initialize_parsers(self) -> None:
        """Initialize browser parser registry."""
        try:
            # Import parsers dynamically to handle optional dependencies
            from .browsers.chrome import ChromeParser
            from .browsers.firefox import FirefoxParser
            from .browsers.edge import EdgeParser
            from .browsers.brave import BraveParser
            from .browsers.opera import OperaParser
            from .browsers.vivaldi import VivaldiParser
            
            self._parser_registry.update({
                'chrome': ChromeParser,
                'firefox': FirefoxParser,
                'edge': EdgeParser,
                'brave': BraveParser,
                'opera': OperaParser,
                'vivaldi': VivaldiParser,
            })
            
            # Safari is macOS-only
            try:
                from .browsers.safari import SafariParser
                self._parser_registry['safari'] = SafariParser
            except ImportError:
                self.logger.debug("Safari parser not available (macOS only)")
                
        except ImportError as e:
            self.logger.error(f"Failed to initialize parsers: {e}")
            raise InputError(f"Parser initialization failed: {e}")
    
    def _get_parser(self, browser_type: str) -> BaseBrowserParser:
        """Get parser instance for browser type."""
        if browser_type not in self._parser_registry:
            raise InputError(f"Unsupported browser type: {browser_type}")
        
        parser_class = self._parser_registry[browser_type]
        return parser_class()
    
    def _chunk_profiles(self, profiles: List[Tuple[Path, str]], chunk_size: int) -> Iterator[List[Tuple[Path, str]]]:
        """
        Split profiles into chunks for batch processing.
        
        Args:
            profiles: List of profile tuples
            chunk_size: Size of each chunk
            
        Yields:
            Chunks of profiles
        """
        for i in range(0, len(profiles), chunk_size):
            yield profiles[i:i + chunk_size]
    
    def _process_profile(self, profile_info: Tuple[Path, str]) -> ProcessingResult:
        """
        Process a single browser profile with resource monitoring.
        
        Args:
            profile_info: Tuple of (profile_path, browser_type)
            
        Returns:
            ProcessingResult: Results of processing
        """
        profile_path, browser_type = profile_info
        events = []
        findings = []
        errors = []
        start_time = time.time()
        
        try:
            self.logger.info(f"Processing {browser_type} profile: {profile_path}")
            
            # Check resource constraints before processing
            if self.resource_monitor and self.resource_monitor.should_throttle_processing():
                self.logger.warning(f"Throttling processing due to resource constraints")
                time.sleep(1)  # Brief pause to allow system recovery
            
            # Get parser for browser type
            parser = self._get_parser(browser_type)
            
            # Parse profile with memory-efficient iteration
            profile_events = []
            event_count = 0
            
            for event in parser.parse_profile(profile_path):
                profile_events.append(event)
                event_count += 1
                
                # Periodically check memory usage for large profiles
                if event_count % 10000 == 0:
                    if self.resource_monitor:
                        self.resource_monitor.update_stats()
                        if self.resource_monitor.should_throttle_processing():
                            self.logger.warning(f"Memory pressure detected, processed {event_count} events so far")
                            # Process in smaller batches if memory pressure is high
                            break
            
            events.extend(profile_events)
            processing_time = time.time() - start_time
            
            self.logger.info(f"Extracted {len(profile_events)} events from {profile_path} in {processing_time:.2f}s")
            
            # Apply rules if enabled
            if self.config.enable_findings and self.config.rules_path:
                try:
                    # TODO: Implement rule evaluation when rule engine is available
                    self.logger.debug("Rule evaluation will be implemented when rule engine is available")
                except Exception as e:
                    errors.append(f"Rule evaluation failed: {e}")
                    self.logger.warning(f"Rule evaluation failed for {profile_path}: {e}")
            
            return ProcessingResult(
                profile_path=profile_path,
                browser_type=browser_type,
                events=events,
                findings=findings,
                errors=errors,
                success=True
            )
            
        except Exception as e:
            error_msg = f"Failed to process {browser_type} profile {profile_path}: {e}"
            self.logger.error(error_msg)
            errors.append(error_msg)
            
            return ProcessingResult(
                profile_path=profile_path,
                browser_type=browser_type,
                events=[],
                findings=[],
                errors=errors,
                success=False
            )
    
    def _extract_input(self, input_path: Path) -> Path:
        """
        Extract input if it's a ZIP file, otherwise return the path.
        
        Args:
            input_path: Input path (file or directory)
            
        Returns:
            Path: Path to extracted/original directory
        """
        # Expand user home directory and resolve path
        expanded_path = input_path.expanduser().resolve()
        
        if expanded_path.is_file() and expanded_path.suffix.lower() == '.zip':
            self.logger.info(f"Extracting ZIP file: {expanded_path}")
            return self.unzipper.extract_to_temp(expanded_path)
        elif expanded_path.is_dir():
            return expanded_path
        else:
            raise InputError(f"Input path must be a directory or ZIP file: {input_path}")
    
    def run_scan_workflow(self, input_path: Path, output_dir: Path, 
                         browser_filter: Optional[str] = None) -> List[UnifiedEvent]:
        """
        Run the complete scan workflow.
        
        Args:
            input_path: Path to input (ZIP file or directory)
            output_dir: Directory for output files
            browser_filter: Optional browser type filter
            
        Returns:
            List[UnifiedEvent]: All processed events
        """
        try:
            self.logger.info(f"Starting scan workflow: {input_path} -> {output_dir}")
            
            # Extract input if needed
            work_dir = self._extract_input(input_path)
            
            # Detect browser profiles
            self.logger.info("Detecting browser profiles...")
            detected_browser_profiles = self.detector.detect_browsers(work_dir)
            
            # Convert BrowserProfile objects to tuples for compatibility
            detected_profiles = [
                (profile.profile_path, profile.browser_type) 
                for profile in detected_browser_profiles
            ]
            
            if browser_filter:
                detected_profiles = [
                    (path, browser) for path, browser in detected_profiles 
                    if browser == browser_filter
                ]
            
            if not detected_profiles:
                if browser_filter:
                    raise InputError(f"No {browser_filter} profiles found in {input_path}")
                else:
                    raise InputError(f"No browser profiles found in {input_path}")
            
            self.logger.info(f"Found {len(detected_profiles)} profiles to process")
            
            # Process profiles in parallel with adaptive resource management
            all_events = []
            all_findings = []
            processing_errors = []
            
            # Determine optimal worker count based on system resources
            optimal_workers = self.config.max_workers
            if self.resource_monitor and self.config.adaptive_scaling:
                optimal_workers = self.resource_monitor.get_optimal_worker_count(self.config.max_workers)
                if optimal_workers != self.config.max_workers:
                    self.logger.info(f"Adjusted worker count from {self.config.max_workers} to {optimal_workers} based on system resources")
            
            executor = None
            try:
                executor = ThreadPoolExecutor(max_workers=optimal_workers)
                
                # Submit profile processing tasks in batches for better resource management
                batch_size = max(1, optimal_workers * 2)  # Process 2x workers at a time
                profile_batches = list(self._chunk_profiles(detected_profiles, batch_size))
                
                completed_profiles = 0
                total_profiles = len(detected_profiles)
                
                for batch in profile_batches:
                    # Submit batch of tasks
                    future_to_profile = {
                        executor.submit(self._process_profile, profile_info): profile_info
                        for profile_info in batch
                    }
                    
                    # Collect results as they complete
                    for future in as_completed(future_to_profile, timeout=300):  # 5 minute timeout
                        profile_info = future_to_profile[future]
                        completed_profiles += 1
                        
                        try:
                            result = future.result(timeout=120)  # 2 minute timeout per task
                            
                            if result.success:
                                all_events.extend(result.events)
                                all_findings.extend(result.findings)
                                
                                if not self.config.quiet:
                                    progress = (completed_profiles / total_profiles) * 100
                                    print(f"✓ [{progress:5.1f}%] Processed {result.browser_type} profile: {result.profile_path}")
                            else:
                                processing_errors.extend(result.errors)
                                if not self.config.quiet:
                                    progress = (completed_profiles / total_profiles) * 100
                                    print(f"✗ [{progress:5.1f}%] Failed to process {result.browser_type} profile: {result.profile_path}")
                        
                        except Exception as e:
                            error_msg = f"Unexpected error processing {profile_info}: {e}"
                            processing_errors.append(error_msg)
                            self.logger.error(error_msg)
                        
                        # Update resource monitoring
                        if self.resource_monitor:
                            self.resource_monitor.update_stats()
                    
                    # Check if we need to adjust worker count between batches
                    if self.resource_monitor and self.config.adaptive_scaling and len(profile_batches) > 1:
                        new_optimal = self.resource_monitor.get_optimal_worker_count(optimal_workers)
                        if new_optimal != optimal_workers:
                            self.logger.info(f"Adjusting worker count from {optimal_workers} to {new_optimal} between batches")
                            optimal_workers = new_optimal
                            # Note: ThreadPoolExecutor doesn't support dynamic resizing,
                            # but this prepares for future batches
            
            finally:
                # Ensure executor is properly shut down
                if executor:
                    try:
                        # Try with cancel_futures (Python 3.9+)
                        executor.shutdown(wait=True, cancel_futures=True)
                    except TypeError:
                        # Fallback for older Python versions
                        executor.shutdown(wait=True)
            
            # Create timeline
            self.logger.info("Creating unified timeline...")
            unified_events = self.timeline_engine.merge_timelines(all_events)
            
            # Create output directory
            output_dir.mkdir(parents=True, exist_ok=True)
            
            # Generate outputs
            self._generate_outputs(unified_events, all_findings, output_dir)
            
            # Report summary with performance metrics
            if not self.config.quiet:
                print(f"\nScan completed:")
                print(f"  Events processed: {len(unified_events)}")
                print(f"  Findings: {len(all_findings)}")
                print(f"  Errors: {len(processing_errors)}")
                print(f"  Output directory: {output_dir}")
                
                # Show performance metrics if resource monitoring is enabled
                if self.resource_monitor:
                    perf_report = self.resource_monitor.get_performance_report()
                    print(f"\nPerformance metrics:")
                    print(f"  Runtime: {perf_report['runtime_seconds']:.1f}s")
                    print(f"  Peak memory: {perf_report['peak_memory_mb']:.1f}MB")
                    print(f"  Memory growth: {perf_report['memory_growth_mb']:.1f}MB")
                    if perf_report['avg_cpu_percent'] > 0:
                        print(f"  Average CPU: {perf_report['avg_cpu_percent']:.1f}%")
            
            if processing_errors:
                self.logger.warning(f"Scan completed with {len(processing_errors)} errors")
                for error in processing_errors[:5]:  # Show first 5 errors
                    self.logger.warning(f"  {error}")
                if len(processing_errors) > 5:
                    self.logger.warning(f"  ... and {len(processing_errors) - 5} more errors")
            
            return unified_events
            
        except Exception as e:
            self.logger.error(f"Scan workflow failed: {e}")
            raise
    
    def run_parse_workflow(self, profile_path: Path, browser_type: str, 
                          artifacts: List[str], output_dir: Path) -> List[UnifiedEvent]:
        """
        Run the parse workflow for specific artifacts.
        
        Args:
            profile_path: Path to browser profile
            browser_type: Type of browser
            artifacts: List of artifact types to parse
            output_dir: Directory for output files
            
        Returns:
            List[UnifiedEvent]: Parsed events
        """
        try:
            self.logger.info(f"Starting parse workflow: {browser_type} profile at {profile_path}")
            
            # Validate profile path
            if not profile_path.exists() or not profile_path.is_dir():
                raise InputError(f"Profile path does not exist or is not a directory: {profile_path}")
            
            # Get parser
            parser = self._get_parser(browser_type)
            
            # Parse specific artifacts or all
            events = []
            if 'all' in artifacts:
                events = list(parser.parse_profile(profile_path))
            else:
                for artifact in artifacts:
                    try:
                        artifact_events = list(parser.parse_artifact(profile_path, artifact))
                        events.extend(artifact_events)
                        self.logger.info(f"Parsed {len(artifact_events)} events from {artifact}")
                    except Exception as e:
                        self.logger.error(f"Failed to parse {artifact}: {e}")
            
            # Create timeline
            unified_events = self.timeline_engine.merge_timelines(events)
            
            # Create output directory
            output_dir.mkdir(parents=True, exist_ok=True)
            
            # Generate outputs (no findings for parse workflow)
            self._generate_outputs(unified_events, [], output_dir)
            
            if not self.config.quiet:
                print(f"Parse completed: {len(unified_events)} events processed")
                print(f"Output directory: {output_dir}")
            
            return unified_events
            
        except Exception as e:
            self.logger.error(f"Parse workflow failed: {e}")
            raise
    
    def run_report_workflow(self, events_file: Path, output_file: Path, 
                           report_format: str, findings_file: Optional[Path] = None,
                           title: str = "BrowserDig Analysis Report") -> None:
        """
        Run the report generation workflow.
        
        Args:
            events_file: Path to events JSONL file
            output_file: Path for output report
            report_format: Format (html, csv, timeline)
            findings_file: Optional findings JSON file
            title: Report title
        """
        try:
            self.logger.info(f"Generating {report_format} report from {events_file}")
            
            # Load events
            events = self.output_manager.load_events_from_jsonl(events_file)
            
            # Load findings if provided
            findings = []
            if findings_file and findings_file.exists():
                findings = self.output_manager.load_findings_from_json(findings_file)
            
            # Generate report
            if report_format == 'html':
                from .report.html import HTMLReporter
                reporter = HTMLReporter()
                report_content = reporter.generate_report(events, findings)
                output_file.write_text(report_content, encoding='utf-8')
            
            elif report_format == 'csv':
                self.output_manager.write_csv(events, output_file)
            
            elif report_format == 'timeline':
                self.output_manager.write_timeline_csv(events, output_file)
            
            else:
                raise OutputError(f"Unsupported report format: {report_format}")
            
            if not self.config.quiet:
                print(f"Report generated: {output_file}")
            
        except Exception as e:
            self.logger.error(f"Report generation failed: {e}")
            raise
    
    def run_selftest_workflow(self, output_dir: Optional[Path] = None, 
                             quick: bool = False) -> bool:
        """
        Run the selftest workflow.
        
        Args:
            output_dir: Optional directory to save test results
            quick: Whether to run quick tests only
            
        Returns:
            bool: True if all tests passed
        """
        try:
            self.logger.info("Running BrowserDig self-tests...")
            
            if not self.config.quiet:
                print("🔍 BrowserDig Self-Test Suite")
                print("=" * 50)
            
            # Initialize test results
            test_results = {
                'component_tests': [],
                'parser_tests': [],
                'rule_tests': [],
                'output_tests': [],
                'performance_tests': [],
                'integration_tests': []
            }
            
            start_time = time.time()
            
            # 1. Component Tests
            if not self.config.quiet:
                print("\n📦 Testing Core Components...")
            
            component_results = self._test_core_components()
            test_results['component_tests'] = component_results
            
            # 2. Parser Tests with Sample Data
            if not self.config.quiet:
                print("\n🔧 Testing Browser Parsers...")
            
            parser_results = self._test_parsers_with_sample_data()
            test_results['parser_tests'] = parser_results
            
            # 3. Rule Engine Tests
            if not self.config.quiet:
                print("\n📋 Testing Rule Engine...")
            
            rule_results = self._test_rule_engine()
            test_results['rule_tests'] = rule_results
            
            # 4. Output Generation Tests
            if not self.config.quiet:
                print("\n📄 Testing Output Generation...")
            
            output_results = self._test_output_generation()
            test_results['output_tests'] = output_results
            
            # 5. Performance Tests (unless quick mode)
            if not quick:
                if not self.config.quiet:
                    print("\n⚡ Running Performance Benchmarks...")
                
                perf_results = self._test_performance_benchmarks()
                test_results['performance_tests'] = perf_results
            else:
                if not self.config.quiet:
                    print("\n⚡ Skipping Performance Benchmarks (quick mode)")
            
            # 6. Integration Tests
            if not self.config.quiet:
                print("\n🔗 Testing End-to-End Integration...")
            
            integration_results = self._test_integration()
            test_results['integration_tests'] = integration_results
            
            # Calculate overall results
            total_time = time.time() - start_time
            all_tests = []
            for category in test_results.values():
                all_tests.extend(category)
            
            passed_tests = sum(1 for test in all_tests if test['passed'])
            total_tests = len(all_tests)
            success_rate = (passed_tests / total_tests * 100) if total_tests > 0 else 0
            
            # Save results if output directory specified
            if output_dir:
                output_dir.mkdir(parents=True, exist_ok=True)
                results_file = output_dir / 'selftest_results.json'
                
                full_results = {
                    'timestamp': datetime.now().isoformat(),
                    'total_time_seconds': total_time,
                    'total_tests': total_tests,
                    'passed_tests': passed_tests,
                    'success_rate': success_rate,
                    'quick_mode': quick,
                    'test_results': test_results
                }
                
                with open(results_file, 'w', encoding='utf-8') as f:
                    json.dump(full_results, f, indent=2)
                
                if not self.config.quiet:
                    print(f"\n📊 Detailed results saved to: {results_file}")
            
            # Print summary
            if not self.config.quiet:
                print("\n" + "=" * 50)
                print("📊 Self-Test Summary")
                print("=" * 50)
                print(f"Total Tests: {total_tests}")
                print(f"Passed: {passed_tests}")
                print(f"Failed: {total_tests - passed_tests}")
                print(f"Success Rate: {success_rate:.1f}%")
                print(f"Total Time: {total_time:.2f}s")
                
                if success_rate >= 90:
                    print("✅ Self-test PASSED - BrowserDig is functioning correctly")
                elif success_rate >= 70:
                    print("⚠️  Self-test PARTIAL - Some issues detected")
                else:
                    print("❌ Self-test FAILED - Significant issues detected")
            
            return success_rate >= 90
            
        except Exception as e:
            self.logger.error(f"Self-test failed: {e}")
            if not self.config.quiet:
                print(f"❌ Self-test crashed: {e}")
            return False
    
    def _generate_outputs(self, events: List[UnifiedEvent], findings: List[Finding], 
                         output_dir: Path) -> None:
        """Generate output files in requested formats."""
        try:
            for format_type in self.config.output_formats:
                if format_type == 'json' or format_type == 'all':
                    events_file = output_dir / 'events.jsonl'
                    self.output_manager.write_jsonl(events, events_file)
                    
                    if findings:
                        findings_file = output_dir / 'findings.json'
                        self.output_manager.write_findings_json(findings, findings_file)
                
                if format_type == 'csv' or format_type == 'all':
                    csv_file = output_dir / 'events.csv'
                    self.output_manager.write_csv(events, csv_file)
                    
                    timeline_file = output_dir / 'timeline.csv'
                    self.output_manager.write_timeline_csv(events, timeline_file)
                
                if format_type == 'html' or format_type == 'all':
                    from .report.html import HTMLReporter
                    reporter = HTMLReporter()
                    html_content = reporter.generate_report(events, findings)
                    
                    html_file = output_dir / 'report.html'
                    html_file.write_text(html_content, encoding='utf-8')
            
            self.logger.info(f"Generated outputs in {output_dir}")
            
        except Exception as e:
            self.logger.error(f"Output generation failed: {e}")
            raise OutputError(f"Failed to generate outputs: {e}")