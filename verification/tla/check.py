"""Runs TLC on every model: correct configurations must pass, and *Broken configurations must fail.

Usage: python check.py PATH/TO/tla2tools.jar
Download tla2tools.jar from https://github.com/tlaplus/tlaplus/releases (version 1.8.0 or later).
"""

import pathlib
import subprocess
import sys
import tempfile

MODELS = {
    "Gate": ["Gate", "GateException", "GateBroken", "GateRemove", "GateExceptionRemove", "GateRemoveBroken"],
    "SuspendAndRelocate": [
        "SuspendAndRelocate",
        "SuspendAndRelocateBroken",
        "SuspendAndRelocateRemove",
        "SuspendAndRelocateRemoveBroken",
    ],
    "AtomicWrite": ["AtomicWrite", "AtomicWriteBroken", "AtomicWriteRemove", "AtomicWriteRemoveBroken"],
    "HookSlot": ["HookSlot"],
    "GateHandler": ["GateHandler", "GateHandlerBroken"],
}


def run(jar, module, config, directory):
    with tempfile.TemporaryDirectory() as metadir:
        result = subprocess.run(
            ["java", "-XX:+UseParallelGC", "-cp", jar, "tlc2.TLC", "-config", f"{config}.cfg",
             "-workers", "auto", "-metadir", metadir, "-noGenerateSpecTE", f"{module}.tla"],
            cwd=directory, capture_output=True, text=True)
    return "Model checking completed. No error has been found." in result.stdout


def main():
    jar = sys.argv[1]
    directory = pathlib.Path(__file__).parent
    failures = 0
    for module, configs in MODELS.items():
        for config in configs:
            expect_pass = not config.endswith("Broken")
            passed = run(jar, module, config, directory)
            ok = passed == expect_pass
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {config}: {'passed' if passed else 'found a violation'}"
                  f" (expected {'pass' if expect_pass else 'a violation'})")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
