#!/usr/bin/env python3
"""Entry point for the CSV-only version (no UI): see app/csv_export.py or run with --help."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "app"))
from csv_export import main  # noqa: E402

sys.exit(main())
