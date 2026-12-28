-------------------------------- MODULE Gate --------------------------------
(***************************************************************************)
(* SpinGate and ExceptionGate writing one patch over K instructions,        *)
(* or removing it.                                                         *)
(*                                                                         *)
(* The writer gates the first instruction, waits until it has seen every   *)
(* thread outside instructions 1..K-1 and outside the padding jump,         *)
(* writes the bytes after the first instruction (the tail) and the padding, *)
(* and swaps the gate for the new first bytes.                              *)
(* If a thread stays inside too long, it removes the gate instead.          *)
(*                                                                         *)
(* With Padding, the patch's first instruction is a short jump to a jump    *)
(* in padding, which goes on to the stub, as ShortJumpToPadding writes it.  *)
(* An install writes the padding jump over int3 bytes that no thread runs;  *)
(* a removal writes the int3 bytes back, while a thread may be on the jump. *)
(*                                                                         *)
(* Assumptions, which this model does not prove:                            *)
(*   - Writing the gate, the swap and the ungate is atomic, and a thread    *)
(*     starting the first instruction sees either the whole old bytes or    *)
(*     the whole new bytes. The code relies on aligned writes within one    *)
(*     cache line, and makes every processor serialize after the gate and   *)
(*     before and after the swap. A processor may still run the replaced    *)
(*     bytes in the instant after a store.                                  *)
(*   - Reading a thread's instruction pointer gives an instruction start    *)
(*     the thread really was at (checked by a test in sidestep-windows).    *)
(*   - No code outside the target jumps into instructions 1..K-1,           *)
(*     and only the patch's first instruction jumps to the padding.         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Threads,        \* the threads that may call the target
    K,              \* the number of instructions the patch overwrites, at least 2
    Kind,           \* "spin" or "exception"
    Mode,           \* "install" or "remove"
    Padding,        \* TRUE if the patch jumps through padding
    WaitForThreads, \* TRUE; FALSE is a deliberately broken writer that must violate NoTornExecution
    WaitForPadding  \* TRUE; FALSE is a writer that ignores the padding and must violate it on removal

ASSUME
    /\ K >= 2
    /\ Kind \in {"spin", "exception"}
    /\ Mode \in {"install", "remove"}
    /\ Padding \in BOOLEAN /\ WaitForThreads \in BOOLEAN /\ WaitForPadding \in BOOLEAN

Inside == 1..(K - 1)

\* Locations that are not instruction indexes; numbers, because TLC cannot compare strings with numbers.
Away == K + 1
Trampoline == K + 2
Stub == K + 3
PaddingJump == K + 4

\* The bytes before and after the write: the first instruction, the tail and the padding.
Before == IF Mode = "install" THEN "original" ELSE "patch"
After == IF Mode = "install" THEN "patch" ELSE "original"

VARIABLES
    pc,       \* per thread: Away, an instruction index 0..K-1, Trampoline, Stub or PaddingJump
    first,    \* the first instruction's bytes: "original", "gate" or "patch"
    tail,     \* the bytes after the first instruction: "original" or "patch"
    padding,  \* the padding's bytes: "original" (int3) or "patch" (the jump to the stub)
    writer,   \* "idle", "waiting", "tail_written", "done" or "abandoned"
    seen,     \* threads the writer has seen outside Inside and the padding jump since gating
    torn      \* TRUE once some thread ran an instruction whose bytes were half replaced

vars == <<pc, first, tail, padding, writer, seen, torn>>

TypeOK ==
    /\ pc \in [Threads -> {Away, Trampoline, Stub, PaddingJump} \cup 0..(K - 1)]
    /\ first \in {"original", "gate", "patch"}
    /\ tail \in {"original", "patch"}
    /\ padding \in {"original", "patch"}
    /\ writer \in {"idle", "waiting", "tail_written", "done", "abandoned"}
    /\ seen \subseteq Threads
    /\ torn \in BOOLEAN

Init ==
    /\ pc = [t \in Threads |-> Away]
    /\ first = Before
    /\ tail = Before
    /\ padding = Before
    /\ writer = "idle"
    /\ seen = {}
    /\ torn = FALSE

(* Threads *)

Call(t) == pc[t] = Away /\ pc' = [pc EXCEPT ![t] = 0] /\ UNCHANGED <<first, tail, padding, writer, seen, torn>>

RunFirst(t) ==
    /\ pc[t] = 0
    /\ \/ first = "original" /\ pc' = [pc EXCEPT ![t] = 1]
       \/ first = "patch" /\ pc' = [pc EXCEPT ![t] = IF Padding THEN PaddingJump ELSE Stub]
       \* A spin gate is a jump to itself, which changes nothing; an exception gate sends the thread to the trampoline.
       \/ first = "gate" /\ Kind = "exception" /\ pc' = [pc EXCEPT ![t] = Trampoline]
    /\ UNCHANGED <<first, tail, padding, writer, seen, torn>>

RunInside(t) ==
    /\ pc[t] \in Inside
    /\ pc' = [pc EXCEPT ![t] = IF pc[t] + 1 = K THEN Away ELSE pc[t] + 1]
    /\ torn' = (torn \/ tail = "patch")
    /\ UNCHANGED <<first, tail, padding, writer, seen>>

RunPaddingJump(t) ==
    /\ pc[t] = PaddingJump
    /\ pc' = [pc EXCEPT ![t] = Stub]
    /\ torn' = (torn \/ padding = "original")
    /\ UNCHANGED <<first, tail, padding, writer, seen>>

Leave(t) ==
    /\ pc[t] \in {Trampoline, Stub}
    /\ pc' = [pc EXCEPT ![t] = Away]
    /\ UNCHANGED <<first, tail, padding, writer, seen, torn>>

(* The writer *)

PlaceGate ==
    /\ writer = "idle" /\ first' = "gate" /\ writer' = "waiting" /\ seen' = {}
    /\ UNCHANGED <<pc, tail, padding, torn>>

Clear(t) == pc[t] \notin Inside /\ (Padding /\ WaitForPadding => pc[t] /= PaddingJump)

See(t) == writer = "waiting" /\ Clear(t) /\ seen' = seen \cup {t} /\ UNCHANGED <<pc, first, tail, padding, writer, torn>>

WriteTail ==
    /\ writer = "waiting"
    /\ (WaitForThreads => seen = Threads)
    /\ tail' = After
    /\ padding' = After
    /\ writer' = "tail_written"
    /\ UNCHANGED <<pc, first, seen, torn>>

Swap == writer = "tail_written" /\ first' = After /\ writer' = "done" /\ UNCHANGED <<pc, tail, padding, seen, torn>>

TimeOut == writer = "waiting" /\ first' = Before /\ writer' = "abandoned" /\ UNCHANGED <<pc, tail, padding, seen, torn>>

Next ==
    \/ \E t \in Threads : Call(t) \/ RunFirst(t) \/ RunInside(t) \/ RunPaddingJump(t) \/ Leave(t) \/ See(t)
    \/ PlaceGate \/ WriteTail \/ Swap \/ TimeOut

Spec == Init /\ [][Next]_vars

(* Properties *)

NoTornExecution == ~torn

\* The bytes are never left half written once the writer finishes.
EndsClean ==
    /\ writer = "done" => first = After /\ tail = After /\ padding = After
    /\ writer = "abandoned" => first = Before /\ tail = Before /\ padding = Before
=============================================================================
