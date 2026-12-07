"""Vercel entry point: exposes the Flask web console as a serverless function."""

import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "web_ui"))

from app import app  # noqa: E402  (web_ui/app.py)
