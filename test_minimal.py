#!/usr/bin/env python3
"""
Minimal test to identify what's causing the hang.
"""

import sys

def test_imports():
    """Test imports one by one to identify the problematic one."""
    print("Testing imports...")
    
    try:
        print("1. Importing argparse...")
        import argparse
        print("   ✓ argparse OK")
        
        print("2. Importing pathlib...")
        from pathlib import Path
        print("   ✓ pathlib OK")
        
        print("3. Importing browserdig._version...")
        from browserdig._version import get_version
        version = get_version()
        print(f"   ✓ version OK: {version}")
        
        print("4. Importing browserdig.cli...")
        from browserdig.cli import BrowserDigCLI
        print("   ✓ CLI class OK")
        
        print("5. Creating CLI instance...")
        cli = BrowserDigCLI()
        print("   ✓ CLI instance OK")
        
        print("6. Creating parser...")
        parser = cli.create_parser()
        print("   ✓ Parser OK")
        
        print("7. Parsing --version...")
        args = parser.parse_args(['--version'])
        print("   ✓ Should have exited with version")
        
    except SystemExit as e:
        print(f"   ✓ SystemExit as expected: {e.code}")
        return 0
    except Exception as e:
        print(f"   ✗ Error: {e}")
        return 1
    
    return 0

if __name__ == '__main__':
    sys.exit(test_imports())