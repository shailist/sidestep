# TLA+ Models

These models check sidestep's coordinated protocols and the exception gate's handler with the TLC model checker.
Each module states, in its header, the CPU and OS behaviour it assumes but does not prove.

| Module | What it checks |
|---|---|
| `Gate.tla` | `SpinGate` and `ExceptionGate`, installing a patch or removing one that jumps through padding: no thread runs an instruction whose bytes are half replaced, and the bytes end either fully patched or fully original. |
| `SuspendAndRelocate.tla` | `SuspendAndRelocate`, installing or removing: the same property, with threads created while the writer enumerates them. |
| `AtomicWrite.tla` | `AtomicWrite`, installing or removing a patch that jumps through padding: the same property, with the padding jump written before the short jump on install and restored on removal only once every thread has been seen off it. |
| `GateHandler.tla` | `ExceptionGate`'s exception handler over several commits that gate the same address, with the kernel naming each fault late: no fault a gate caused is passed on to the next handler. |
| `HookSlot.tla` | A detour's slot under concurrent install and remove commits, pause and resume: a running detour can always call `original`, and the patch is present exactly when the slot says it is installed. |

Each configuration whose name ends in `Broken` removes one step of a protocol, and TLC must find a violation in it.
That shows the property is strong enough to catch the bug the step prevents.

Run every configuration with:

```
python check.py PATH/TO/tla2tools.jar
```
