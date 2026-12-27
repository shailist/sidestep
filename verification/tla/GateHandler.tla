----------------------------- MODULE GateHandler -----------------------------
(***************************************************************************)
(* ExceptionGate's vectored exception handler, over several commits that    *)
(* gate the same address one after another, such as an install followed by *)
(* a removal.                                                              *)
(*                                                                         *)
(* A thread that executes the gate (hlt) faults. Some time later the kernel *)
(* decodes the instruction at the address to name the fault: a privileged   *)
(* instruction if it still sees hlt, otherwise an access violation. Some    *)
(* time after that the handler runs. It walks the gate table, reading each  *)
(* entry's state and then the byte at the address, and either redirects    *)
(* the thread to the equivalent code, re-runs the instruction now at the   *)
(* address, or passes the exception on, which crashes the process.          *)
(*                                                                         *)
(* Each commit marks its table entry active, writes the gate, replaces it  *)
(* (with the patch, or with the original bytes on a timeout), and retires  *)
(* the entry.                                                              *)
(*                                                                         *)
(* Assumptions, which this model does not prove:                            *)
(*   - Every entry this model uses is still in the table when the handler   *)
(*     reads it: the table holds 256 entries and reuses the oldest retired *)
(*     ones first.                                                         *)
(*   - Gate.tla's properties hold: whatever replaces the gate is whole, so  *)
(*     re-running the instruction at the address is safe.                   *)
(*   - Only sidestep writes hlt at the address.                             *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Threads,
    Commits,                \* how many commits gate the address, one after another
    RedirectOnlyPrivileged  \* FALSE; TRUE is the earlier handler, which must violate NoCrash

ASSUME Commits >= 1 /\ RedirectOnlyPrivileged \in BOOLEAN

Entries == 1..Commits

VARIABLES
    byte,     \* the first byte at the address: "code" or "hlt"
    started,  \* how many commits have started
    phase,    \* the current commit's step: "idle", "active", "gated" or "replaced"
    table,    \* each entry's state: "free", "active" or "retired"
    pc,       \* per thread: "away", "first", "faulted", "decoded", "reading", "deciding" or "crashed"
    form,     \* per thread: the fault the kernel named, "none", "privileged" or "violation"
    entry,    \* per thread: the table entry the handler is looking at
    state     \* per thread: the state the handler read for that entry

vars == <<byte, started, phase, table, pc, form, entry, state>>

TypeOK ==
    /\ byte \in {"code", "hlt"}
    /\ started \in 0..Commits
    /\ phase \in {"idle", "active", "gated", "replaced"}
    /\ table \in [Entries -> {"free", "active", "retired"}]
    /\ pc \in [Threads -> {"away", "first", "faulted", "decoded", "reading", "deciding", "crashed"}]
    /\ form \in [Threads -> {"none", "privileged", "violation"}]
    /\ entry \in [Threads -> 1..(Commits + 1)]
    /\ state \in [Threads -> {"free", "active", "retired"}]

Init ==
    /\ byte = "code"
    /\ started = 0
    /\ phase = "idle"
    /\ table = [e \in Entries |-> "free"]
    /\ pc = [t \in Threads |-> "away"]
    /\ form = [t \in Threads |-> "none"]
    /\ entry = [t \in Threads |-> 1]
    /\ state = [t \in Threads |-> "free"]

(* The writer *)

Activate ==
    /\ phase = "idle" /\ started < Commits
    /\ started' = started + 1
    /\ table' = [table EXCEPT ![started + 1] = "active"]
    /\ phase' = "active"
    /\ UNCHANGED <<byte, pc, form, entry, state>>

WriteGate == phase = "active" /\ byte' = "hlt" /\ phase' = "gated" /\ UNCHANGED <<started, table, pc, form, entry, state>>

Replace == phase = "gated" /\ byte' = "code" /\ phase' = "replaced" /\ UNCHANGED <<started, table, pc, form, entry, state>>

Retire ==
    /\ phase = "replaced"
    /\ table' = [table EXCEPT ![started] = "retired"]
    /\ phase' = "idle"
    /\ UNCHANGED <<byte, started, pc, form, entry, state>>

(* Threads *)

Call(t) == pc[t] = "away" /\ pc' = [pc EXCEPT ![t] = "first"] /\ UNCHANGED <<byte, started, phase, table, form, entry, state>>

\* Ordinary code runs and the thread moves on; the gate faults.
RunFirst(t) ==
    /\ pc[t] = "first"
    /\ pc' = [pc EXCEPT ![t] = IF byte = "hlt" THEN "faulted" ELSE "away"]
    /\ UNCHANGED <<byte, started, phase, table, form, entry, state>>

KernelDecodes(t) ==
    /\ pc[t] = "faulted"
    /\ form' = [form EXCEPT ![t] = IF byte = "hlt" THEN "privileged" ELSE "violation"]
    /\ pc' = [pc EXCEPT ![t] = "decoded"]
    /\ entry' = [entry EXCEPT ![t] = 1]
    /\ UNCHANGED <<byte, started, phase, table, state>>

\* The handler reads the state of the entry it is at, or passes the exception on after the last entry.
ReadState(t) ==
    /\ pc[t] \in {"decoded", "reading"}
    /\ IF entry[t] > Commits
       THEN pc' = [pc EXCEPT ![t] = "crashed"] /\ UNCHANGED state
       ELSE pc' = [pc EXCEPT ![t] = "deciding"] /\ state' = [state EXCEPT ![t] = table[entry[t]]]
    /\ UNCHANGED <<byte, started, phase, table, form, entry>>

\* The handler reads the byte and decides, as handle_exception does.
Decide(t) ==
    /\ pc[t] = "deciding"
    /\ LET redirect == state[t] = "active" /\ byte = "hlt"
                       /\ (RedirectOnlyPrivileged => form[t] = "privileged")
           rerun == state[t] /= "free" /\ byte = "code"
       IN IF redirect THEN pc' = [pc EXCEPT ![t] = "away"] /\ UNCHANGED entry
          ELSE IF rerun THEN pc' = [pc EXCEPT ![t] = "first"] /\ UNCHANGED entry
          ELSE pc' = [pc EXCEPT ![t] = "reading"] /\ entry' = [entry EXCEPT ![t] = entry[t] + 1]
    /\ UNCHANGED <<byte, started, phase, table, form, state>>

Done == started = Commits /\ phase = "idle" /\ UNCHANGED vars

Next ==
    \/ Activate \/ WriteGate \/ Replace \/ Retire \/ Done
    \/ \E t \in Threads : Call(t) \/ RunFirst(t) \/ KernelDecodes(t) \/ ReadState(t) \/ Decide(t)

Spec == Init /\ [][Next]_vars

(* Properties *)

\* No fault caused by a gate reaches the next handler, which would crash the process.
NoCrash == \A t \in Threads : pc[t] /= "crashed"
=============================================================================
