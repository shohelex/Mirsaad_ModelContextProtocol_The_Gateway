import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
dest = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(ROOT, "bundle")
os.makedirs(dest, exist_ok=True)
n = 0
for folder in ("gateway", "testbed", "experiments", "tests", "machines"):
    for name in sorted(os.listdir(os.path.join(ROOT, folder))):
        if name.endswith((".py", ".sh", ".js")) and name not in ("_paths.py", "conftest.py", "bundle.py"):
            shutil.copy(os.path.join(ROOT, folder, name), os.path.join(dest, name))
            n += 1
open(os.path.join(dest, "_paths.py"), "w").close()
print("%d files in %s" % (n, dest))
