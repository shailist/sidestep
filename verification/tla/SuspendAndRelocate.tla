------------------------- MODULE SuspendAndRelocate -------------------------
(***************************************************************************)
(* SuspendAndRelocate writing one patch over K instructions,                *)
(* or removing it.                                                         *)
(*                                                                         *)
(* The writer suspends threads until a full pass finds none it has not      *)
(* suspended, moves every suspended thread whose code is about to change,   *)
(* writes the bytes (not atomically), and resumes the threads.              *)
(* An install moves threads inside instructions 1..K-1 to the same          *)
(* instruction in the trampoline.                                           *)
(*                                                                         *)
(* With Padding, the patch's first instruction is a short jump to a jump    *)
(* in padding, which goes on to the stub, as ShortJumpToPadding writes it.  *)
(* A removal writes the padding's int3 bytes back, so it moves a thread on  *)
(* the padding jump to the stub, where the jump would have taken it.        *)
(*                                                                         *)
(* Assumptions, which this model does not prove:                            *)
(*   - Once a suspension request returns and the thread's registers have    *)
(*     been read, the thread runs no instruction until it is resumed.       *)
(*   - No thread is created between the last enumeration pass and the end   *)
(*     of the write. Threads are created here only before that pass ends;   *)
(*     the code narrows the remaining gap with one more pass after writing. *)
(*   - No code outside the target jumps into instructions 1..K-1,           *)
(*     and only the patch's first instruction jumps to the padding.         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Threads,        \* every thread that may ever exist
    K,              \* the number of instructions the patch overwrites, at least 2
    Mode,           \* "install" or "remove"
    Padding,        \* TRUE if the patch jumps through padding
    MoveThreads,    \* TRUE; FALSE is a deliberately broken writer that must violate NoTornExecution
    MovePadding     \* TRUE; FALSE is a writer that leaves threads on the padding jump and must violate it on removal

ASSUME
    /\ K >= 2
    /\ Mode \in {"install", "remove"}
    /\ Padding \in BOOLEAN /\ MoveThreads \in BOOLEAN /\ MovePadding \in BOOLEAN

Inside == 1..(K - 1)
Away == K + 1
Stub == K + 2
PaddingJump == K + 3
\* A thread in the trampoline, at the relocated copy of instruction i, is at TrampolineBase + i.
TrampolineBase == K + 4
InTrampoline == (TrampolineBase + 1)..(TrampolineBase + K - 1)

\* The target's and the padding's bytes before and after the write.
Before == IF Mode = "install" THEN "original" ELSE "patch"
After == IF Mode = "install" THEN "patch" ELSE "original"

VARIABLES
    alive,      \* threads created so far
    pc,         \* per thread: Away, 0..K-1, Stub, PaddingJump, or a trampoline location
    suspended,  \* threads the writer has suspended
    code,       \* the target's and the padding's bytes: "original", "writing" or "patch"
    writer,     \* "suspending", "moving", "writing", "resuming" or "done"
    torn

vars == <<alive, pc, suspended, code, writer, torn>>

Init ==
    /\ alive = {}
    /\ pc = [t \in Threads |-> Away]
    /\ suspended = {}
    /\ code = Before
    /\ writer = "suspending"
    /\ torn = FALSE

Running(t) == t \in alive /\ t \notin suspended

(* Threads *)

Create(t) == writer = "suspending" /\ t \notin alive /\ alive' = alive \cup {t} /\ UNCHANGED <<pc, suspended, code, writer, torn>>

Call(t) == Running(t) /\ pc[t] = Away /\ pc' = [pc EXCEPT ![t] = 0] /\ UNCHANGED <<alive, suspended, code, writer, torn>>

RunFirst(t) ==
    /\ Running(t) /\ pc[t] = 0
    /\ pc' = [pc EXCEPT ![t] = IF code = "patch" THEN (IF Padding THEN PaddingJump ELSE Stub) ELSE 1]
    /\ torn' = (torn \/ code = "writing")
    /\ UNCHANGED <<alive, suspended, code, writer>>

RunInside(t) ==
    /\ Running(t) /\ pc[t] \in Inside
    /\ pc' = [pc EXCEPT ![t] = IF pc[t] + 1 = K THEN Away ELSE pc[t] + 1]
    /\ torn' = (torn \/ code /= "original")
    /\ UNCHANGED <<alive, suspended, code, writer>>

RunPaddingJump(t) ==
    /\ Running(t) /\ pc[t] = PaddingJump
    /\ pc' = [pc EXCEPT ![t] = Stub]
    /\ torn' = (torn \/ code /= "patch")
    /\ UNCHANGED <<alive, suspended, code, writer>>

RunTrampoline(t) ==
    /\ Running(t) /\ pc[t] \in InTrampoline
    /\ pc' = [pc EXCEPT ![t] = IF pc[t] + 1 = TrampolineBase + K THEN Away ELSE pc[t] + 1]
    /\ UNCHANGED <<alive, suspended, code, writer, torn>>

LeaveStub(t) == Running(t) /\ pc[t] = Stub /\ pc' = [pc EXCEPT ![t] = Away] /\ UNCHANGED <<alive, suspended, code, writer, torn>>

(* The writer *)

Suspend(t) == writer = "suspending" /\ Running(t) /\ suspended' = suspended \cup {t} /\ UNCHANGED <<alive, pc, code, writer, torn>>

\* A full pass found no thread that is not suspended.
PassComplete == writer = "suspending" /\ alive \subseteq suspended /\ writer' = "moving" /\ UNCHANGED <<alive, pc, suspended, code, torn>>

MoveInside(t) ==
    /\ writer = "moving" /\ MoveThreads /\ t \in suspended /\ pc[t] \in Inside
    /\ pc' = [pc EXCEPT ![t] = TrampolineBase + pc[t]]
    /\ UNCHANGED <<alive, suspended, code, writer, torn>>

MoveFromPadding(t) ==
    /\ writer = "moving" /\ MovePadding /\ t \in suspended /\ pc[t] = PaddingJump
    /\ pc' = [pc EXCEPT ![t] = Stub]
    /\ UNCHANGED <<alive, suspended, code, writer, torn>>

StartWrite ==
    /\ writer = "moving"
    /\ (MoveThreads => \A t \in suspended : pc[t] \notin Inside)
    /\ (MovePadding => \A t \in suspended : pc[t] /= PaddingJump)
    /\ code' = "writing" /\ writer' = "writing"
    /\ UNCHANGED <<alive, pc, suspended, torn>>

FinishWrite == writer = "writing" /\ code' = After /\ writer' = "resuming" /\ UNCHANGED <<alive, pc, suspended, torn>>

ResumeAll == writer = "resuming" /\ suspended' = {} /\ writer' = "done" /\ UNCHANGED <<alive, pc, code, torn>>

Next ==
    \/ \E t \in Threads :
        \/ Create(t) \/ Call(t) \/ RunFirst(t) \/ RunInside(t) \/ RunPaddingJump(t) \/ RunTrampoline(t) \/ LeaveStub(t)
        \/ Suspend(t) \/ MoveInside(t) \/ MoveFromPadding(t)
    \/ PassComplete \/ StartWrite \/ FinishWrite \/ ResumeAll
    \* After the commit, a process whose threads have all gone away has nothing left to do; that is not a deadlock.
    \/ (writer = "done" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

NoTornExecution == ~torn
=============================================================================
