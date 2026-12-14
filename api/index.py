# Serverless entrypoint: Vercel's Python runtime builds the whole FastAPI app into a
# single function from this file. The package lives in src/, so it is put on the path
# before the import; includeFiles in vercel.json is what actually ships it.
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from threatfeed.main import app  # noqa: E402,F401
