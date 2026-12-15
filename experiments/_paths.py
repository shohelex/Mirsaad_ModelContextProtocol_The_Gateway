import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for folder in ("tests", "machines", "experiments", "testbed", "gateway"):
    path = os.path.join(ROOT, folder)
    if path not in sys.path:
        sys.path.insert(0, path)
os.chdir(os.path.join(ROOT, "data", "results"))
