# TLA+ Models

These models check sidestep's coordinated protocols with the TLC model checker.
Each module states, in its header, the CPU and OS behaviour it assumes but does not prove.

| Module | What it checks |
|---|---|
| `Gate.tla` | `SpinGate` and `ExceptionGate`: no thread runs an instruction whose bytes are half replaced, and the bytes end either fully patched or fully original. |
| `SuspendAndRelocate.tla` | `SuspendAndRelocate`: the same property, with threads created while the writer enumerates them. |
| `HookSlot.tla` | A detour's slot under concurrent install and remove commits, pause and resume: a running detour can always call `original`, and the patch is present exactly when the slot says it is installed. |

Each configuration whose name ends in `Broken` removes one step of a protocol, and TLC must find a violation in it.
That shows the property is strong enough to catch the bug the step prevents.

Run every configuration with:

```
python check.py PATH/TO/tla2tools.jar
```
