"""Command line entry point: python scan.py <file or folder> [options]. See `python scan.py --help`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'src'))
from codescan.cli import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
