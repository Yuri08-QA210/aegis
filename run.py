#!/usr/bin/env python3
"""
AEGIS - CTF Challenge Startup Script

Generates the smooth prime at startup and caches it.
On Render.com free tier, this may take 1-2 seconds on first start.
"""
import sys
import os

# Ensure we're in the right directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from server import app
from config import HOST, PORT

print(f"[AEGIS] Starting server on {HOST}:{PORT}")
app.run(host=HOST, port=PORT, debug=False)
