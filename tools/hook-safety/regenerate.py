"""Regenerates docs/hook-safety.html: which sidestep patch shapes and protocols are safe for each Windows function.

Every step runs from here:
1. download the Winbindex index of each DLL, and every x64 build it lists with its PDB, from Microsoft's symbol server;
2. build the probe and run it on each build, several at a time;
3. resolve forwarded exports and jumps into other DLLs, and aggregate the outcomes per function and Windows version;
4. fail if a padding the library picked holds a PDB symbol;
5. write the page, with its data inlined so it opens from disk.

Downloads, probe results and the Winbindex indexes are kept in tools/hook-safety/cache, which git ignores.
A run reuses what the cache holds; results are keyed by the probe binary, so a library change reprobes every build.

Usage: python tools/hook-safety/regenerate.py [--jobs N] [--modules ntdll,kernel32] [--limit N] [--refresh-index]
"""

import argparse
import concurrent.futures
import datetime
import gzip
import hashlib
import json
import os
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent.parent
CACHE = HERE / "cache"
PAGE_TEMPLATE = HERE / "page.html"
PDB_FUNCTIONS = HERE / "pdb-functions.txt"
OUTPUT = REPOSITORY / "docs" / "hook-safety.html"
PROBE = REPOSITORY / "target" / "release" / "sidestep-hook-safety-probe.exe"

MODULES = ["ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "win32u.dll", "ucrtbase.dll", "dxgi.dll"]
# Winbindex's names for Windows versions, oldest first, and the page's labels for them.
VERSIONS = [
    ("1507", "1507"), ("1511", "1511"), ("1607", "1607"), ("1703", "1703"), ("1709", "1709"),
    ("1803", "1803"), ("1809", "1809"), ("1903", "1903"), ("1909", "1909"), ("2004", "2004"),
    ("20H2", "20H2"), ("21H1", "21H1"), ("21H2", "21H2"), ("22H2", "22H2"),
    ("11-21H2", "11 21H2"), ("11-22H2", "11 22H2"), ("11-23H2", "11 23H2"), ("11-24H2", "11 24H2"),
    ("11-25H2", "11 25H2"), ("11-26H1", "11 26H1"),
]
VERSION_INDEX = {name: index for index, (name, _) in enumerate(VERSIONS)}
SHAPES = ["Rel32", "ShortJumpToPadding", "Absolute14", "IndirectSlot"]
PROTOCOLS = ["SuspendAndRelocate", "SpinGate", "ExceptionGate", "AtomicWrite"]
# One column per protocol and shape, at protocol * len(SHAPES) + shape, as the probe writes them.
COLUMNS = len(PROTOCOLS) * len(SHAPES)
X64 = 34404
USER_AGENT = "sidestep-hook-safety"
# Functions the method windows may show, in order of preference:
# the first one that every shape plans and both gates accept is used.
LISTING_CANDIDATES = ["NtCreateFile", "NtOpenFile", "NtQueryInformationProcess"]


def log(message):
    print(message, file=sys.stderr, flush=True)


def fetch(url, path):
    """Downloads `url` to `path`. Returns False if the server has no such file."""
    for attempt in range(5):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=120) as response:
                data = response.read()
            path.parent.mkdir(parents=True, exist_ok=True)
            partial = path.with_suffix(path.suffix + ".partial")
            partial.write_bytes(data)
            partial.replace(path)
            return True
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return False
            failure = error
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            failure = error
        time.sleep(2 ** attempt)
    raise RuntimeError(f"{url}: {failure}")


class Build:
    def __init__(self, module, sha256, info, versions):
        self.module = module
        self.sha256 = sha256
        self.timestamp = info["timestamp"]
        self.virtual_size = info["virtualSize"]
        self.file_version = info.get("version", "").split(" ")[0]
        self.size = info.get("size")
        self.versions = versions
        self.dll = CACHE / "files" / module / f"{sha256}.dll"
        self.pdb = CACHE / "files" / module / f"{sha256}.pdb"
        self.no_pdb = CACHE / "files" / module / f"{sha256}.nopdb"
        # Marks a copy whose bytes differ from Winbindex's, though its image header and size match.
        self.differs = CACHE / "files" / module / f"{sha256}.differs"

    def sort_key(self):
        return tuple(int(part) for part in self.file_version.split(".") if part.isdigit())


def load_builds(modules, refresh):
    """Every x64 build of each module that Winbindex lists with what the symbol server needs to find it."""
    builds, skipped = [], Counter()
    for module in modules:
        index = CACHE / "index" / f"{module}.json.gz"
        if refresh or not index.exists():
            log(f"downloading the Winbindex index of {module}")
            fetch(f"https://winbindex.m417z.com/data/by_filename_compressed/{module}.json.gz", index)
        entries = json.loads(gzip.decompress(index.read_bytes()))
        for sha256, entry in entries.items():
            info = entry.get("fileInfo", {})
            if info.get("machineType") != X64:
                continue
            versions = [version for version in entry.get("windowsVersions", {}) if version in VERSION_INDEX]
            if not versions:
                continue
            if "timestamp" not in info or "virtualSize" not in info:
                skipped[module] += 1
                continue
            builds.append(Build(module, sha256, info, versions))
    return builds, skipped


def pdb_url(dll_path):
    """The symbol server URL of a DLL's PDB, from the CodeView record in its debug directory."""
    data = dll_path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    section_count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_len = struct.unpack_from("<H", data, pe + 20)[0]
    debug_rva, debug_len = struct.unpack_from("<II", data, pe + 24 + 112 + 6 * 8)
    table = pe + 24 + optional_len
    sections = [struct.unpack_from("<IIII", data, table + index * 40 + 8) for index in range(section_count)]

    def offset(rva):
        for virtual_size, address, raw_size, raw_offset in sections:
            if address <= rva < address + max(virtual_size, raw_size):
                return rva - address + raw_offset
        return None

    start = offset(debug_rva)
    if start is None:
        return None
    for index in range(debug_len // 28):
        kind, _, _, raw_offset = struct.unpack_from("<IIII", data, start + index * 28 + 12)
        if kind != 2 or data[raw_offset:raw_offset + 4] != b"RSDS":
            continue
        guid = struct.unpack_from("<IHH8s", data, raw_offset + 4)
        age = struct.unpack_from("<I", data, raw_offset + 20)[0]
        name = data[raw_offset + 24:data.index(b"\0", raw_offset + 24)].decode()
        name = name.replace("\\", "/").rsplit("/", 1)[-1]
        key = f"{guid[0]:08X}{guid[1]:04X}{guid[2]:04X}{guid[3].hex().upper()}{age:X}"
        return f"https://msdl.microsoft.com/download/symbols/{name}/{key}/{name}"
    return None


def same_build(data, build):
    """Whether `data` is `build` with at most a different signature.

    The PE timestamp and image size must match Winbindex's.
    The file size must too, unless the file has a signature and Winbindex's file is long enough
    to hold the same bytes up to it: the signature ends the file, so the difference lies in the signature.
    """
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    timestamp = struct.unpack_from("<I", data, pe + 8)[0]
    size_of_image = struct.unpack_from("<I", data, pe + 24 + 56)[0]
    signature_offset = struct.unpack_from("<I", data, pe + 24 + 112 + 4 * 8)[0]
    if (timestamp, size_of_image) != (build.timestamp, build.virtual_size):
        return False
    return build.size is None or build.size == len(data) or 0 < signature_offset <= build.size


def download(build):
    """Downloads a build and its PDB. Returns an error message, or None."""
    if not build.dll.exists():
        key = f"{build.timestamp:08X}{build.virtual_size:x}"
        url = f"https://msdl.microsoft.com/download/symbols/{build.module}/{key}/{build.module}"
        if not fetch(url, build.dll):
            return "the symbol server has no copy of this build"
        data = build.dll.read_bytes()
        if hashlib.sha256(data).hexdigest() != build.sha256:
            # The symbol server's copy of some builds differs from the shipped file, at least in its signature.
            # A build's timestamp is a hash of its image, so a matching timestamp and image size identify the build.
            if not same_build(data, build):
                build.dll.unlink()
                return "the downloaded file differs from Winbindex's in more than its signature"
            build.differs.touch()
    if not build.pdb.exists() and not build.no_pdb.exists():
        url = pdb_url(build.dll)
        if url is None or not fetch(url, build.pdb):
            build.no_pdb.touch()
    return None


def build_probe():
    log("building the probe")
    subprocess.run(["cargo", "build", "--release", "-p", "sidestep-hook-safety-probe"], cwd=REPOSITORY, check=True)
    return hashlib.sha256(PROBE.read_bytes()).hexdigest()[:16]


def probe(build, results):
    """Runs the probe on one build, unless its results are cached. Returns an error message, or None."""
    path = results / build.module / f"{build.sha256}.json"
    if path.exists():
        return None
    command = [str(PROBE), "analyze", str(build.dll), build.module, "--pdb-functions", str(PDB_FUNCTIONS)]
    if build.pdb.exists():
        command += ["--pdb", str(build.pdb)]
    completed = subprocess.run(command, capture_output=True, text=True)
    if completed.returncode != 0:
        return completed.stderr.strip() or f"the probe exited with {completed.returncode}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(completed.stdout, encoding="utf-8")
    return None


def run_all(function, items, jobs, what):
    failures = {}
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        futures = {pool.submit(function, item): item for item in items}
        for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
            item = futures[future]
            try:
                error = future.result()
            except Exception as exception:  # A failed build is reported on the page; the run goes on.
                error = str(exception)
            if error:
                failures[item] = error
            if done % 100 == 0 or done == len(futures):
                log(f"{what}: {done} of {len(futures)}")
    return failures


class Table:
    """Distinct values, each with its index."""

    def __init__(self):
        self.values, self.index = [], {}

    def id(self, value):
        if value not in self.index:
            self.index[value] = len(self.values)
            self.values.append(value)
        return self.index[value]


class Aggregate:
    def __init__(self, api_sets):
        self.api_sets = api_sets
        self.reasons = Table()
        self.vectors = Table()
        # (module, name) -> version index -> Counter of what each build gave: a tuple of 4 vector ids,
        # or ("forward", "module!name").
        self.builds = defaultdict(lambda: defaultdict(Counter))
        self.kinds = defaultdict(set)
        self.forwards = defaultdict(set)
        self.cells = {}

    def add(self, build, result):
        strings = [self.reasons.id(text) for text in result["strings"]]
        vectors = [self.vectors.id(tuple(strings[reason] for reason in vector)) for vector in result["vectors"]]
        versions = [VERSION_INDEX[version] for version in build.versions]
        for function in result["functions"]:
            key = (build.module, function["name"])
            kind = function["kind"]
            if kind in ("data", "missing"):
                continue
            self.kinds[key].add(kind)
            if kind == "forward":
                target = self.forward_target(function["forward"], build.module)
                self.forwards[key].add(target)
                outcome = ("forward", target)
            else:
                outcome = tuple(vectors[combo] for combo in function["combos"])
            for version in versions:
                self.builds[key][version][outcome] += 1

    def resolve_module(self, name, importer):
        """The DLL that implements `name`, a DLL or API set name, for `importer`, as the loader resolves it.

        The loader compares an API set name up to its last hyphen, which drops the minor version.
        """
        name = name.lower()
        stem = name[:-4] if name.endswith(".dll") else name
        if stem.startswith(("api-", "ext-")):
            hosts = self.api_sets.get(stem[:stem.rfind("-")])
            if hosts:
                return hosts.get(importer, hosts["default"]).lower()
        return stem + ".dll"

    def forward_target(self, forward, importer):
        library, _, function = forward.partition(".")
        return f"{self.resolve_module(library, importer)}!{function}"

    def landing_target(self, landing, importer):
        library, _, function = landing.partition("!")
        return f"{self.resolve_module(library, importer)}!{function}"

    def cell_counts(self, key, version, depth=0):
        """For each of the 4 option sets and every column, a Counter of reason ids over the builds of `version`."""
        memo = (key, version)
        if memo in self.cells:
            return self.cells[memo]
        result = [[Counter() for _ in range(COLUMNS)] for _ in range(4)]
        for outcome, count in self.builds.get(key, {}).get(version, {}).items():
            if outcome[0] == "forward":
                self.merge_target(result, outcome[1], version, depth, count, None)
                continue
            for combo, vector_id in enumerate(outcome):
                vector = self.vectors.values[vector_id]
                for column, reason_id in enumerate(vector):
                    text = self.reasons.values[reason_id]
                    if text.startswith("lands;"):
                        target = self.landing_target(text[6:], key[0])
                        self.merge_target(result, target, version, depth, count, (combo, column))
                    else:
                        result[combo][column][reason_id] += count
        self.cells[memo] = result
        return result

    def merge_target(self, result, target, version, depth, count, only):
        """Adds the outcomes of `target` in `version` to `result`: every cell, or only the cell `only`."""
        module, _, name = target.partition("!")
        key = (module, name)
        cells = None
        if depth < 8 and key in self.builds and version in self.builds[key] and not name.startswith("#"):
            cells = self.cell_counts(key, version, depth + 1)
        places = [only] if only else [(combo, column) for combo in range(4) for column in range(COLUMNS)]
        for combo, column in places:
            if cells is None:
                result[combo][column][self.reasons.id(f"unresolved;{target}")] += count
            else:
                result[combo][column].update(cells[combo][column])


def aggregate(builds, results, api_sets):
    data = Aggregate(api_sets)
    for build in builds:
        path = results / build.module / f"{build.sha256}.json"
        if path.exists():
            data.add(build, json.loads(path.read_text(encoding="utf-8")))
    cells, combos, records = Table(), Table(), Table()
    rows = []
    for key in sorted(data.builds, key=lambda key: (key[1].lower(), key[0])):
        module, name = key
        per_version = []
        for version in sorted(data.builds[key]):
            counts = data.cell_counts(key, version)
            record = tuple(
                combos.id(tuple(cells.id(tuple(sorted(cell.items()))) for cell in combo)) for combo in counts
            )
            per_version.append([version, records.id(record)])
        notes = []
        if "pdb" in data.kinds[key]:
            notes.append("from the PDB")
        for target in sorted(data.forwards[key]):
            notes.append("forwarded to " + target.replace(".dll!", " "))
        rows.append([name, module[:-4], "; ".join(notes), per_version])
    # The description of each error kind is kept once, not in every reason.
    kinds, reasons = {}, []
    for text in data.reasons.values:
        parts = text.split(";")
        if parts[0] == "error":
            kinds[parts[1]] = parts[2]
        reasons.append(without_description(text))
    return {
        "kinds": kinds,
        "reasons": reasons,
        "cells": [[list(pair) for pair in cell] for cell in cells.values],
        "combos": [list(combo) for combo in combos.values],
        "records": [list(record) for record in records.values],
        "rows": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4, help="probes run at a time")
    parser.add_argument("--modules", default=",".join(MODULES), help="comma-separated DLL names")
    parser.add_argument("--limit", type=int, help="only the newest N builds of each DLL, for a quick trial")
    parser.add_argument("--refresh-index", action="store_true", help="download the Winbindex indexes again")
    arguments = parser.parse_args()
    modules = [module.strip().lower() for module in arguments.modules.split(",")]

    builds, skipped = load_builds(modules, arguments.refresh_index)
    if arguments.limit:
        newest = []
        for module in modules:
            of_module = sorted((b for b in builds if b.module == module), key=Build.sort_key, reverse=True)
            newest += of_module[:arguments.limit]
        builds = newest
    log(f"{len(builds)} builds")

    failed = run_all(download, builds, 16, "downloads")
    probe_hash = build_probe()
    results = CACHE / "results" / probe_hash
    available = [build for build in builds if build not in failed]
    failed.update(run_all(lambda build: probe(build, results), available, arguments.jobs, "probes"))
    api_sets = json.loads(subprocess.run([str(PROBE), "apiset"], capture_output=True, text=True, check=True).stdout)

    padding_symbols = []
    probed = [build for build in builds if build not in failed]
    for build in probed:
        result = json.loads((results / build.module / f"{build.sha256}.json").read_text(encoding="utf-8"))
        for hit in result["padding_symbols"]:
            padding_symbols.append((build, hit))
    if padding_symbols:
        log(f"{len(padding_symbols)} paddings that ShortJumpToPadding picked hold a PDB symbol:")
        for build, hit in padding_symbols[:50]:
            log(f"  {build.module} {build.file_version}: {hit['function']}: "
                f"{hit['padding_len']} bytes at RVA {hit['padding_rva']:#x} hold {hit['symbol']}")
        log("The page is not written; fix the library's padding rule first.")
        return 1

    data = aggregate(probed, results, api_sets)
    ntdll = sorted((b for b in probed if b.module == "ntdll.dll"), key=Build.sort_key)
    if ntdll:
        data["listings"] = listings(ntdll[-1], results)
    data["versions"] = [label for _, label in VERSIONS]
    data["shapes"] = SHAPES
    data["protocols"] = PROTOCOLS
    data["about"] = {
        "generated": datetime.date.today().isoformat(),
        "modules": {
            module: {
                "builds": sum(1 for b in builds if b.module == module),
                "probed": sum(1 for b in probed if b.module == module),
                "without_pdb": sum(1 for b in probed if b.module == module and not b.pdb.exists()),
                "bytes_differ": sum(1 for b in probed if b.module == module and b.differs.exists()),
                "not_listed_fully": skipped.get(module, 0),
            }
            for module in modules
        },
        "failed": sorted(f"{b.module} {b.file_version or b.sha256[:12]}: {error}" for b, error in failed.items()),
        "limited": arguments.limit is not None,
    }
    page = PAGE_TEMPLATE.read_text(encoding="utf-8")
    payload = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    page = page.replace("/*DATA*/null", payload, 1)
    OUTPUT.write_text(page, encoding="utf-8", newline="\n")
    log(f"wrote {OUTPUT} ({len(page) // 1024} KB, {len(data['rows'])} functions)")
    return 0


def without_description(outcome):
    """An outcome without its error kind's description, which the page keeps once per kind."""
    parts = outcome.split(";")
    return ";".join(parts[:2] + parts[3:]) if parts[0] == "error" else outcome


def listings(build, results):
    """The method windows' listings, on the first candidate function in `build` that every shape plans
    and both gates accept, with what AtomicWrite says of each shape's patch."""
    result = json.loads((results / build.module / f"{build.sha256}.json").read_text(encoding="utf-8"))
    gates = range(len(SHAPES) * PROTOCOLS.index("ExceptionGate") + len(SHAPES))
    atomic = range(len(SHAPES) * PROTOCOLS.index("AtomicWrite"), len(SHAPES) * (PROTOCOLS.index("AtomicWrite") + 1))
    outcomes = {
        function["name"]: [result["strings"][s] for s in result["vectors"][function["combos"][0]]]
        for function in result["functions"]
        if "combos" in function
    }
    for name in LISTING_CANDIDATES:
        if name in outcomes and all(outcomes[name][column] == "ok" for column in gates):
            completed = subprocess.run(
                [str(PROBE), "listings", str(build.dll), build.module, name], capture_output=True, text=True, check=True
            )
            listing = json.loads(completed.stdout)
            listing["build"] = build.file_version
            listing["atomic_write"] = [without_description(outcomes[name][column]) for column in atomic]
            return listing
    return None


if __name__ == "__main__":
    sys.exit(main())
