----------------------------- MODULE AtomicWrite -----------------------------
(***************************************************************************)
(* AtomicWrite installing or removing one patch that replaces only the     *)
(* target's first instruction, written in one store.                        *)
(*                                                                         *)
(* With Padding, the patch is a short jump to a jump in padding, which      *)
(* goes on to the stub, as ShortJumpToPadding writes it.                    *)
(* An install writes the padding jump over int3 bytes first, then the       *)
(* short jump. A removal writes the first instruction back, waits until it  *)
(* has seen every thread off the padding jump, then writes the int3 bytes   *)
(* back; if a thread stays too long, it puts the short jump back instead.   *)
(*                                                                         *)
(* Assumptions, which this model does not prove:                            *)
(*   - Each store is atomic, and a thread starting the first instruction    *)
(*     sees either the whole old bytes or the whole new bytes. The code     *)
(*     uses one locked store within a cache line, and makes every processor *)
(*     serialize before each wait and at the end. A processor may still run *)
(*     the replaced bytes in the instant after a store.                     *)
(*   - No thread is on the bytes after the first instruction: on install    *)
(*     the patch covers only the first instruction, and on removal the      *)
(*     bytes after the patch's jump are int3, which nothing runs.            *)
(*   - Reading a thread's instruction pointer gives an instruction start    *)
(*     the thread really was at, and only the patch jumps to the padding.   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Threads,        \* the threads that may call the target
    Mode,           \* "install" or "remove"
    Padding,        \* TRUE if the patch jumps through padding
    PaddingFirst,   \* TRUE; FALSE is an install that writes the short jump before the padding jump
    WaitForPadding  \* TRUE; FALSE is a removal that restores the padding without waiting

ASSUME
    /\ Mode \in {"install", "remove"}
    /\ Padding \in BOOLEAN /\ PaddingFirst \in BOOLEAN /\ WaitForPadding \in BOOLEAN

\* Where a thread is: away from the target, at its first instruction, on the padding jump, or in the stub.
Away == 0
First == 1
PaddingJump == 2
Stub == 3

Before == IF Mode = "install" THEN "original" ELSE "patch"
After == IF Mode = "install" THEN "patch" ELSE "original"

VARIABLES
    pc,       \* per thread: Away, First, PaddingJump or Stub
    first,    \* the first instruction's bytes: "original" or "patch"
    padding,  \* the padding's bytes: "original" (int3) or "patch" (the jump to the stub)
    writer,   \* "idle", "first_written", "padding_written", "waiting", "done" or "abandoned"
    seen,     \* threads the writer has seen off the padding jump since it wrote the first instruction back
    torn      \* TRUE once some thread ran the padding while it held int3

vars == <<pc, first, padding, writer, seen, torn>>

TypeOK ==
    /\ pc \in [Threads -> {Away, First, PaddingJump, Stub}]
    /\ first \in {"original", "patch"}
    /\ padding \in {"original", "patch"}
    /\ writer \in {"idle", "first_written", "padding_written", "waiting", "done", "abandoned"}
    /\ seen \subseteq Threads
    /\ torn \in BOOLEAN

Init ==
    /\ pc = [t \in Threads |-> Away]
    /\ first = Before
    /\ padding = IF Padding THEN Before ELSE "original"
    /\ writer = "idle"
    /\ seen = {}
    /\ torn = FALSE

(* Threads *)

Call(t) == pc[t] = Away /\ pc' = [pc EXCEPT ![t] = First] /\ UNCHANGED <<first, padding, writer, seen, torn>>

\* The original first instruction runs the rest of the function, which this model leaves out.
RunFirst(t) ==
    /\ pc[t] = First
    /\ pc' = [pc EXCEPT ![t] = IF first = "original" THEN Away ELSE IF Padding THEN PaddingJump ELSE Stub]
    /\ UNCHANGED <<first, padding, writer, seen, torn>>

RunPaddingJump(t) ==
    /\ pc[t] = PaddingJump
    /\ pc' = [pc EXCEPT ![t] = Stub]
    /\ torn' = (torn \/ padding = "original")
    /\ UNCHANGED <<first, padding, writer, seen>>

Leave(t) == pc[t] = Stub /\ pc' = [pc EXCEPT ![t] = Away] /\ UNCHANGED <<first, padding, writer, seen, torn>>

(* The writer installing *)

InstallPadding ==
    /\ Mode = "install" /\ Padding
    /\ writer = IF PaddingFirst THEN "idle" ELSE "first_written"
    /\ padding' = "patch"
    /\ writer' = IF PaddingFirst THEN "padding_written" ELSE "done"
    /\ UNCHANGED <<pc, first, seen, torn>>

InstallFirst ==
    /\ Mode = "install"
    /\ writer = IF Padding /\ PaddingFirst THEN "padding_written" ELSE "idle"
    /\ first' = "patch"
    /\ writer' = IF Padding /\ ~PaddingFirst THEN "first_written" ELSE "done"
    /\ UNCHANGED <<pc, padding, seen, torn>>

(* The writer removing *)

RemoveFirst ==
    /\ Mode = "remove" /\ writer = "idle"
    /\ first' = "original"
    /\ writer' = IF Padding THEN "waiting" ELSE "done"
    /\ seen' = {}
    /\ UNCHANGED <<pc, padding, torn>>

See(t) ==
    /\ writer = "waiting" /\ pc[t] /= PaddingJump
    /\ seen' = seen \cup {t}
    /\ UNCHANGED <<pc, first, padding, writer, torn>>

RemovePadding ==
    /\ writer = "waiting"
    /\ (WaitForPadding => seen = Threads)
    /\ padding' = "original"
    /\ writer' = "done"
    /\ UNCHANGED <<pc, first, seen, torn>>

TimeOut == writer = "waiting" /\ first' = "patch" /\ writer' = "abandoned" /\ UNCHANGED <<pc, padding, seen, torn>>

Next ==
    \/ \E t \in Threads : Call(t) \/ RunFirst(t) \/ RunPaddingJump(t) \/ Leave(t) \/ See(t)
    \/ InstallPadding \/ InstallFirst \/ RemoveFirst \/ RemovePadding \/ TimeOut

Spec == Init /\ [][Next]_vars

(* Properties *)

NoTornExecution == ~torn

\* The bytes are never left half written once the writer finishes.
EndsClean ==
    /\ writer = "done" => first = After /\ (Padding => padding = After)
    /\ writer = "abandoned" => first = Before /\ padding = Before
=============================================================================
