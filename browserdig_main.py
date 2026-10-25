#!/usr/bin/env python3
"""
Simple entry point for BrowserDig PyInstaller build.
"""

import sys
import os

# Add the current directory to Python path
sys.path.insert(0, os.path.dirname(__file__))

if __name__ == '__main__':
    # Import and run the CLI
    from browserdig.cli import main
    
    try:
        exit_code = main()
        sys.exit(exit_code)
    except KeyboardInterrupt:
        sys.exit(130)  # Standard exit code for Ctrl+C
    except Exception as e:
        print(f"Fatal error: {e}", file=sys.stderr)
        sys.exit(1)