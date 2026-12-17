import sys
from pathlib import Path


# The perfbench scripts import each other by module name, so they only work with
# their own directory on sys.path
PERFBENCH_DIR = Path(__file__).parents[3] / "scripts" / "perfbench"
sys.path.insert(0, str(PERFBENCH_DIR))

# Same for the SBOM generator, which is a standalone script
SBOM_DIR = Path(__file__).parents[3] / "scripts" / "sbom"
sys.path.insert(0, str(SBOM_DIR))

# The CI helpers are standalone scripts too
CI_DIR = Path(__file__).parents[3] / "scripts" / "ci"
sys.path.insert(0, str(CI_DIR))
