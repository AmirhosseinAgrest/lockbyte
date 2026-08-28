import sys
from pathlib import Path

# The project intentionally remains a small script-style application rather
# than becoming a package solely for the test runner.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
