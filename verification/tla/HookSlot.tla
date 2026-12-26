------------------------------ MODULE HookSlot ------------------------------
(***************************************************************************)
(* One detour's slot: concurrent install and remove commits, pause and      *)
(* resume, and callers that go through the patch and call `original`.       *)
(*                                                                         *)
(* It follows sidestep-core's detour.rs and transaction.rs:                 *)
(*   install: compare-and-swap EMPTY -> COMMITTING, publish the trampoline  *)
(*            and the switch, write the patch, then INSTALLED;              *)
(*            on failure, back to EMPTY (the trampoline stays published).   *)
(*   remove:  compare-and-swap INSTALLED -> REMOVING, restore the bytes,    *)
(*            then EMPTY; on failure, back to INSTALLED.                    *)
(*   pause and resume: one atomic write of the switch, only when INSTALLED. *)
(* The patch write itself is the protocols' concern (see Gate and           *)
(* SuspendAndRelocate); here it is one atomic step.                         *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Committers, Callers

VARIABLES
    state,      \* "EMPTY", "COMMITTING", "INSTALLED" or "REMOVING"
    published,  \* TRUE once `original` and the switch hold the trampoline's and the switch's addresses
    patched,    \* TRUE while the target holds the patch
    switch,     \* "detour" or "trampoline"
    step,       \* per committer: "idle", "installing", "removing"
    caller      \* per caller: "away", "detour" (inside the detour, about to call original) or "original"

vars == <<state, published, patched, switch, step, caller>>

Init ==
    /\ state = "EMPTY" /\ published = FALSE /\ patched = FALSE /\ switch = "detour"
    /\ step = [c \in Committers |-> "idle"]
    /\ caller = [c \in Callers |-> "away"]

ClaimInstall(c) ==
    /\ step[c] = "idle" /\ state = "EMPTY"
    /\ state' = "COMMITTING" /\ published' = TRUE /\ switch' = "detour"
    /\ step' = [step EXCEPT ![c] = "installing"]
    /\ UNCHANGED <<patched, caller>>

FinishInstall(c) ==
    /\ step[c] = "installing"
    /\ \/ patched' = TRUE /\ state' = "INSTALLED"
       \/ patched' = patched /\ state' = "EMPTY"   \* the protocol failed and wrote nothing
    /\ step' = [step EXCEPT ![c] = "idle"]
    /\ UNCHANGED <<published, switch, caller>>

ClaimRemove(c) ==
    /\ step[c] = "idle" /\ state = "INSTALLED"
    /\ state' = "REMOVING" /\ step' = [step EXCEPT ![c] = "removing"]
    /\ UNCHANGED <<published, patched, switch, caller>>

FinishRemove(c) ==
    /\ step[c] = "removing"
    /\ \/ patched' = FALSE /\ state' = "EMPTY"
       \/ patched' = patched /\ state' = "INSTALLED"
    /\ step' = [step EXCEPT ![c] = "idle"]
    /\ UNCHANGED <<published, switch, caller>>

Pause == state = "INSTALLED" /\ switch' = "trampoline" /\ UNCHANGED <<state, published, patched, step, caller>>
Resume == state = "INSTALLED" /\ switch' = "detour" /\ UNCHANGED <<state, published, patched, step, caller>>

\* A call to the target: through the patch and the stub's switch while patched, the original code otherwise.
Call(k) ==
    /\ caller[k] = "away"
    /\ caller' = [caller EXCEPT ![k] = IF patched /\ switch = "detour" THEN "detour" ELSE "original"]
    /\ UNCHANGED <<state, published, patched, switch, step>>

\* The detour calls `original`, which panics unless the trampoline is published.
CallOriginal(k) == caller[k] = "detour" /\ caller' = [caller EXCEPT ![k] = "original"] /\ UNCHANGED <<state, published, patched, switch, step>>
Return(k) == caller[k] = "original" /\ caller' = [caller EXCEPT ![k] = "away"] /\ UNCHANGED <<state, published, patched, switch, step>>

Next ==
    \/ \E c \in Committers : ClaimInstall(c) \/ FinishInstall(c) \/ ClaimRemove(c) \/ FinishRemove(c)
    \/ \E k \in Callers : Call(k) \/ CallOriginal(k) \/ Return(k)
    \/ Pause \/ Resume

Spec == Init /\ [][Next]_vars

\* A detour that is running can always call the original code, even after the hook is removed.
OriginalAlwaysCallable == \A k \in Callers : caller[k] = "detour" => published
\* The patch is present exactly when the slot says so, apart from commits in flight.
PatchMatchesState ==
    /\ state = "INSTALLED" => patched
    /\ state = "EMPTY" => ~patched
\* At most one commit works on the slot at a time.
OneCommitAtATime == \A c, d \in Committers : (c /= d /\ step[c] /= "idle") => step[d] = "idle"
=============================================================================
