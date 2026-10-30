"""Streamlit Community Cloud entry point for the recording-only dashboard."""
from pathlib import Path
from runpy import run_path

run_path(str(Path(__file__).with_name("app.py")), init_globals={"HOSTED_REPLAY": True})
