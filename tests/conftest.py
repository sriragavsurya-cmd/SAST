"""Pytest configuration for ProveIt-SAST tests."""

import sys
import os

# Add backend directory to Python path
backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

# Add backend/app directory for new structure imports
backend_app_dir = os.path.join(backend_dir, "app")
if backend_app_dir not in sys.path:
    sys.path.insert(0, backend_app_dir)

# Also add proveit-sast root for docker imports
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

pytest_plugins = ["pytest_asyncio"]