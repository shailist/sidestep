-------------------------------- MODULE Gate --------------------------------
(***************************************************************************)
(* SpinGate and ExceptionGate writing one patch over K instructions.        *)
(*                                                                         *)
(* The writer gates the first instruction, waits until it has seen every   *)
(* thread outside instructions 1..K-1, writes the bytes after the first    *)
(* instruction (the tail), and swaps the gate for the patch's first bytes.  *)
(* If a thread stays inside too long, it removes the gate instead.          *)
(*                                                                         *)
(* Assumptions, which this model does not prove:                            *)
(*   - Writing the gate, the swap and the ungate is atomic, and a thread    *)
(*     starting the first instruction sees either the whole old bytes or    *)
(*     the whole new bytes. The code relies on aligned writes within one    *)
(*     cache line, and on the CPU's handling of code modified by another   *)
(*     thread.                                                             *)
(*   - Reading a thread's instruction pointer gives an instruction start    *)
(*     the thread really was at (checked by a test in sidestep-windows).    *)
(*   - No code outside the target jumps into instructions 1..K-1.           *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Threads,        \* the threads that may call the target
    K,              \* the number of instructions the patch overwrites, at least 2
    Kind,           \* "spin" or "exception"
    WaitForThreads  \* TRUE; FALSE is a deliberately broken writer that must violate NoTornExecution

ASSUME K >= 2 /\ Kind \in {"spin", "exception"} /\ WaitForThreads \in BOOLEAN

Inside == 1..(K - 1)

\* Locations that are not instruction indexes; numbers, because TLC cannot compare strings with numbers.
Away == K + 1
Trampoline == K + 2
Stub == K + 3

VARIABLES
    pc,       \* per thread: Away, an instruction index 0..K-1, Trampoline or Stub
    first,    \* the first instruction's bytes: "original", "gate" or "patch"
    tail,     \* the bytes after the first instruction: "original" or "patch"
    writer,   \* "idle", "waiting", "tail_written", "done" or "abandoned"
    seen,     \* threads the writer has seen outside Inside since gating
    torn      \* TRUE once some thread ran an instruction whose bytes were half replaced

vars == <<pc, first, tail, writer, seen, torn>>

TypeOK ==
    /\ pc \in [Threads -> {Away, Trampoline, Stub} \cup 0..(K - 1)]
    /\ first \in {"original", "gate", "patch"}
    /\ tail \in {"original", "patch"}
    /\ writer \in {"idle", "waiting", "tail_written", "done", "abandoned"}
    /\ seen \subseteq Threads
    /\ torn \in BOOLEAN

Init ==
    /\ pc = [t \in Threads |-> Away]
    /\ first = "original"
    /\ tail = "original"
    /\ writer = "idle"
    /\ seen = {}
    /\ torn = FALSE

(* Threads *)

Call(t) == pc[t] = Away /\ pc' = [pc EXCEPT ![t] = 0] /\ UNCHANGED <<first, tail, writer, seen, torn>>

RunFirst(t) ==
    /\ pc[t] = 0
    /\ \/ first = "original" /\ pc' = [pc EXCEPT ![t] = 1]
       \/ first = "patch" /\ pc' = [pc EXCEPT ![t] = Stub]
       \* A spin gate is a jump to itself, which changes nothing; an exception gate sends the thread to the trampoline.
       \/ first = "gate" /\ Kind = "exception" /\ pc' = [pc EXCEPT ![t] = Trampoline]
    /\ UNCHANGED <<first, tail, writer, seen, torn>>

RunInside(t) ==
    /\ pc[t] \in Inside
    /\ pc' = [pc EXCEPT ![t] = IF pc[t] + 1 = K THEN Away ELSE pc[t] + 1]
    /\ torn' = (torn \/ tail = "patch")
    /\ UNCHANGED <<first, tail, writer, seen>>

Leave(t) == pc[t] \in {Trampoline, Stub} /\ pc' = [pc EXCEPT ![t] = Away] /\ UNCHANGED <<first, tail, writer, seen, torn>>

(* The writer *)

PlaceGate == writer = "idle" /\ first' = "gate" /\ writer' = "waiting" /\ seen' = {} /\ UNCHANGED <<pc, tail, torn>>

See(t) == writer = "waiting" /\ pc[t] \notin Inside /\ seen' = seen \cup {t} /\ UNCHANGED <<pc, first, tail, writer, torn>>

WriteTail ==
    /\ writer = "waiting"
    /\ (WaitForThreads => seen = Threads)
    /\ tail' = "patch"
    /\ writer' = "tail_written"
    /\ UNCHANGED <<pc, first, seen, torn>>

Swap == writer = "tail_written" /\ first' = "patch" /\ writer' = "done" /\ UNCHANGED <<pc, tail, seen, torn>>

TimeOut == writer = "waiting" /\ first' = "original" /\ writer' = "abandoned" /\ UNCHANGED <<pc, tail, seen, torn>>

Next ==
    \/ \E t \in Threads : Call(t) \/ RunFirst(t) \/ RunInside(t) \/ Leave(t) \/ See(t)
    \/ PlaceGate \/ WriteTail \/ Swap \/ TimeOut

Spec == Init /\ [][Next]_vars

(* Properties *)

NoTornExecution == ~torn

\* The bytes are never left half written once the writer finishes.
EndsClean ==
    /\ writer = "done" => first = "patch" /\ tail = "patch"
    /\ writer = "abandoned" => first = "original" /\ tail = "original"
=============================================================================
