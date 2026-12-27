# The Hook-Safety Page

`docs/hook-safety.html` shows, for each exported function of seven Windows DLLs,
which of sidestep's patch shapes and thread-safety protocols accept it,
in every x64 build from Windows 10 1507 on.
It is published at <https://shailist.github.io/sidestep/hook-safety.html>.

The DLLs are ntdll, kernel32, kernelbase, user32, win32u, ucrtbase and dxgi.
`pdb-functions.txt` adds functions their DLL does not export, which each build's PDB names,
such as the DXGI swap-chain methods.

## Regenerating It

```
python tools/hook-safety/regenerate.py
```

Regenerating needs Python 3 (tested with 3.13), with no packages beyond the standard library, and the toolchain that builds sidestep.
The script downloads the Winbindex index of each DLL, then every x64 build it lists and the build's PDB, from Microsoft's symbol server.
It builds the probe, runs it on each build, and writes the page.
A first run downloads about 3,000 builds and their PDBs, several GB, into `cache/`, which git ignores;
later runs reuse the cache.
`--refresh-index` downloads the indexes again, to pick up new builds.
`--limit 2` uses only the two newest builds of each DLL, for a quick trial.

The probe's results are kept per probe binary, so a change to the library probes every build again.
That takes a few minutes; the downloads take longer.

If a padding that `ShortJumpToPadding` picked holds a symbol of its build's PDB, the script lists it and writes no page.
Fix the library's padding rule first.

## How It Works

`probe/` is a Rust program, never published, that links sidestep.
For one DLL build, it maps the file into its own process the way the loader does (sections, relocations, protections),
at an address the system picks, and never runs it.
It then plans a detour on every exported function with the library's own `Transaction::prepare`,
for each patch shape, both values of `max_jumps_followed` the page offers (0 and 16), and with and without `allow_inner_calls`.
Each plan is checked by `SuspendAndRelocate`, `SpinGate`, `ExceptionGate` and `AtomicWrite`, as a commit checks it.
The probe copies none of the library's rules.
Three things stand in for the process the library normally runs in:

- Each import slot points at a placeholder, so a jump through an import ends at a known address.
  `resolve_target` reports where a hook lands, and the page gives such a function the verdict of the one it reaches.
- `SpinGate` asks the system-call strategy which code the commit runs.
  For an ntdll build, the probe answers with that build's stubs, from `NtdllExports::code_in_image`.
- `ExceptionGate` is checked against the dispatch code of the mapped ntdll, through `ExceptionGate::check_with`.

`regenerate.py` resolves forwarded exports and jumps into other DLLs, matched by Windows version,
aggregates the outcomes per function and version, and inlines them into `page.html`, so the page opens from disk.

## The Rule

A commit that changes what planning or a protocol check accepts regenerates the page.
