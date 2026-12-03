------------------------- MODULE StorageReorgEnospc -------------------------
(***************************************************************************)
(* Formal TLA+ model of v0.7.0/v0.8.0 storage safety extensions:           *)
(*   1. Chain reorganizations (disconnect via UNDO_TAG_V3 + reconnect)     *)
(*   2. ENOSPC mid-flush, mid-compaction, mid-undo, and mid-checkpoint     *)
(*   3. Silent disk bit-rot on LSM runs (CRC3/CRC4) and undo (UNDO_TAG_V3) *)
(*                                                                         *)
(* Every failure mode must either recover cleanly to the exact expected    *)
(* UTXO set for the active chain tip, or halt fail-closed with an explicit *)
(* integrity/space error (never silently corrupting or losing UTXOs).      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    MaxHeight,           \* chain height bound (e.g. 2)
    AllowEnospc,         \* TRUE to inject ENOSPC mid-write
    AllowBitRot,         \* TRUE to inject disk bit-rot on runs or undo
    CheckCRC,            \* TRUE = v0.7.0 CRC3/CRC4 + UNDO_TAG_V3 verification
    FailClosedEnospc     \* TRUE = v0.7.0 fail-closed ENOSPC handling (no partial publish)

\* Coins: base coin 0; branch "A" block h creates coin h; branch "B" block h creates 10 + h.
CoinFor(branch, h) ==
    IF h = 0 THEN 0
    ELSE IF branch = "A" THEN h
    ELSE 10 + h

VARIABLES
    pc,                  \* control state
    branch,              \* active chain branch: "A" or "B"
    height,              \* active applied height 0..MaxHeight
    memSet,              \* live UTXO set in memory
    runs,                \* set of published run IDs
    runSet,              \* function runId -> UTXO set snapshot stored in that run
    runCrcBad,           \* function runId -> BOOLEAN (bit-rot injected)
    walOps,              \* sequence of <<op, coin>> since last retired run
    undoPresent,         \* function h -> BOOLEAN
    undoSpent,           \* function h -> coin spent by block h
    undoCreated,         \* function h -> coin created by block h
    undoCrcBad,          \* function h -> BOOLEAN (bit-rot injected in UNDO_TAG_V3)
    pendingRun,          \* staged run ID during flush (0 = none)
    pendingSnap,         \* staged snapshot during flush
    nextRun,             \* next run ID
    enospcCount,         \* number of ENOSPC faults injected
    rotCount,            \* number of bit-rot faults injected
    reorgDone,           \* whether reorg A -> B has occurred
    flag                 \* "ok" | "enospc_halt" | "crc_halt" | "silent_corrupt"

vars == <<pc, branch, height, memSet, runs, runSet, runCrcBad, walOps,
          undoPresent, undoSpent, undoCreated, undoCrcBad,
          pendingRun, pendingSnap, nextRun, enospcCount, rotCount,
          reorgDone, flag>>

RunIds == 0..4
Heights == 1..MaxHeight

RECURSIVE FoldWal(_, _)
FoldWal(S, ops) ==
    IF ops = <<>> THEN S
    ELSE LET o == Head(ops) IN
         FoldWal(IF o[1] = "put" THEN S \cup {o[2]} ELSE S \ {o[2]}, Tail(ops))

LatestRun == CHOOSE r \in runs : \A x \in runs : x <= r

Init ==
    /\ pc = "ready"
    /\ branch = "A"
    /\ height = 0
    /\ memSet = {0}
    /\ runs = {0}
    /\ runSet = [r \in RunIds |-> IF r = 0 THEN {0} ELSE {}]
    /\ runCrcBad = [r \in RunIds |-> FALSE]
    /\ walOps = <<>>
    /\ undoPresent = [h \in Heights |-> FALSE]
    /\ undoSpent = [h \in Heights |-> 0]
    /\ undoCreated = [h \in Heights |-> 0]
    /\ undoCrcBad = [h \in Heights |-> FALSE]
    /\ pendingRun = 0
    /\ pendingSnap = {}
    /\ nextRun = 1
    /\ enospcCount = 0
    /\ rotCount = 0
    /\ reorgDone = FALSE
    /\ flag = "ok"

\* ---- Connect next block on current branch ----
ConnectBlock ==
    /\ pc = "ready"
    /\ height < MaxHeight
    /\ LET h == height + 1
           spent == CoinFor(branch, height)
           created == CoinFor(branch, h)
       IN
       \/ \* Normal connect: undo durable, UTXO updated, WAL appended
          /\ spent \in memSet
          /\ undoPresent' = [undoPresent EXCEPT ![h] = TRUE]
          /\ undoSpent' = [undoSpent EXCEPT ![h] = spent]
          /\ undoCreated' = [undoCreated EXCEPT ![h] = created]
          /\ undoCrcBad' = [undoCrcBad EXCEPT ![h] = FALSE]
          /\ memSet' = (memSet \ {spent}) \cup {created}
          /\ walOps' = walOps \o <<<<"del", spent>>, <<"put", created>>>>
          /\ height' = h
          /\ UNCHANGED <<pc, branch, runs, runSet, runCrcBad, pendingRun, pendingSnap,
                         nextRun, enospcCount, rotCount, reorgDone, flag>>
       \/ \* ENOSPC during undo write: must halt without mutating height or memSet
          /\ AllowEnospc /\ enospcCount < 1
          /\ enospcCount' = enospcCount + 1
          /\ IF FailClosedEnospc
             THEN /\ pc' = "halted" /\ flag' = "enospc_halt"
                  /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                                 undoPresent, undoSpent, undoCreated, undoCrcBad,
                                 pendingRun, pendingSnap, nextRun, rotCount, reorgDone>>
             ELSE \* Buggy mutation: advances height without durable undo
                  /\ height' = h
                  /\ memSet' = (memSet \ {spent}) \cup {created}
                  /\ UNCHANGED <<pc, branch, runs, runSet, runCrcBad, walOps,
                                 undoPresent, undoSpent, undoCreated, undoCrcBad,
                                 pendingRun, pendingSnap, nextRun, rotCount, reorgDone, flag>>

\* ---- Flush memtable to a new LSM run (staged, then published) ----
FlushStage ==
    /\ pc = "ready"
    /\ walOps # <<>>
    /\ nextRun <= 4
    /\ pendingRun' = nextRun
    /\ pendingSnap' = memSet
    /\ pc' = "flushing"
    /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                   undoPresent, undoSpent, undoCreated, undoCrcBad,
                   nextRun, enospcCount, rotCount, reorgDone, flag>>

FlushFinish ==
    /\ pc = "flushing"
    /\ \/ \* Normal publish: run written+fsynced with CRC4, manifest atomically renamed, WAL retired
          /\ runs' = runs \cup {pendingRun}
          /\ runSet' = [runSet EXCEPT ![pendingRun] = pendingSnap]
          /\ runCrcBad' = [runCrcBad EXCEPT ![pendingRun] = FALSE]
          /\ walOps' = <<>>
          /\ nextRun' = nextRun + 1
          /\ pendingRun' = 0 /\ pendingSnap' = {}
          /\ pc' = "ready"
          /\ UNCHANGED <<branch, height, memSet, undoPresent, undoSpent, undoCreated,
                         undoCrcBad, enospcCount, rotCount, reorgDone, flag>>
       \/ \* ENOSPC mid-flush: abort staged run, keep WAL intact, halt cleanly
          /\ AllowEnospc /\ enospcCount < 1
          /\ enospcCount' = enospcCount + 1
          /\ IF FailClosedEnospc
             THEN /\ pendingRun' = 0 /\ pendingSnap' = {}
                  /\ pc' = "halted" /\ flag' = "enospc_halt"
                  /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                                 undoPresent, undoSpent, undoCreated, undoCrcBad,
                                 nextRun, rotCount, reorgDone>>
             ELSE \* Buggy mutation: retires WAL even though run write failed!
                  /\ walOps' = <<>>
                  /\ pendingRun' = 0 /\ pendingSnap' = {}
                  /\ pc' = "ready"
                  /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad,
                                 undoPresent, undoSpent, undoCreated, undoCrcBad,
                                 nextRun, rotCount, reorgDone, flag>>

\* ---- Reorg: disconnect tip back to genesis and switch branch A -> B ----
StartReorg ==
    /\ pc = "ready"
    /\ branch = "A"
    /\ ~reorgDone
    /\ height > 0
    /\ pc' = "disconnecting"
    /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                   undoPresent, undoSpent, undoCreated, undoCrcBad,
                   pendingRun, pendingSnap, nextRun, enospcCount, rotCount,
                   reorgDone, flag>>

DisconnectStep ==
    /\ pc = "disconnecting"
    /\ height > 0
    /\ IF ~undoPresent[height]
       THEN /\ pc' = "halted" /\ flag' = "silent_corrupt"
            /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                           undoPresent, undoSpent, undoCreated, undoCrcBad,
                           pendingRun, pendingSnap, nextRun, enospcCount, rotCount, reorgDone>>
       ELSE IF undoCrcBad[height]
       THEN IF CheckCRC
            THEN /\ pc' = "halted" /\ flag' = "crc_halt"
                 /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                                undoPresent, undoSpent, undoCreated, undoCrcBad,
                                pendingRun, pendingSnap, nextRun, enospcCount, rotCount, reorgDone>>
            ELSE \* Without CRC32C check, corrupted undo silently corrupts UTXO set!
                 /\ pc' = "halted" /\ flag' = "silent_corrupt"
                 /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                                undoPresent, undoSpent, undoCreated, undoCrcBad,
                                pendingRun, pendingSnap, nextRun, enospcCount, rotCount, reorgDone>>
       ELSE /\ LET sp == undoSpent[height]
                   cr == undoCreated[height]
               IN /\ memSet' = (memSet \ {cr}) \cup {sp}
                  /\ walOps' = walOps \o <<<<"del", cr>>, <<"put", sp>>>>
                  /\ undoPresent' = [undoPresent EXCEPT ![height] = FALSE]
                  /\ height' = height - 1
                  /\ IF height - 1 = 0
                     THEN branch' = "B" /\ reorgDone' = TRUE /\ pc' = "ready"
                     ELSE UNCHANGED <<branch, reorgDone, pc>>
                  /\ UNCHANGED <<runs, runSet, runCrcBad, undoSpent, undoCreated, undoCrcBad,
                                 pendingRun, pendingSnap, nextRun, enospcCount, rotCount, flag>>

\* ---- Bit-rot fault injection on durable run or undo file ----
InjectBitRot ==
    /\ AllowBitRot /\ rotCount < 1
    /\ pc = "ready"
    /\ \/ /\ \E r \in runs : ~runCrcBad[r] /\ runCrcBad' = [runCrcBad EXCEPT ![r] = TRUE]
          /\ rotCount' = rotCount + 1
          /\ UNCHANGED <<pc, branch, height, memSet, runs, runSet, walOps,
                         undoPresent, undoSpent, undoCreated, undoCrcBad,
                         pendingRun, pendingSnap, nextRun, enospcCount, reorgDone, flag>>
       \/ /\ \E h \in Heights : undoPresent[h] /\ ~undoCrcBad[h] /\ undoCrcBad' = [undoCrcBad EXCEPT ![h] = TRUE]
          /\ rotCount' = rotCount + 1
          /\ UNCHANGED <<pc, branch, height, memSet, runs, runSet, runCrcBad, walOps,
                         undoPresent, undoSpent, undoCreated,
                         pendingRun, pendingSnap, nextRun, enospcCount, reorgDone, flag>>

\* ---- Restart / Reload from durable runs + WAL (verifies CRC3/CRC4 on open) ----
RestartReload ==
    /\ pc \in {"ready", "halted"}
    /\ flag # "crc_halt" /\ flag # "silent_corrupt"
    /\ LET r == LatestRun IN
       IF runCrcBad[r]
       THEN IF CheckCRC
            THEN /\ pc' = "halted" /\ flag' = "crc_halt"
                 /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                                undoPresent, undoSpent, undoCreated, undoCrcBad,
                                pendingRun, pendingSnap, nextRun, enospcCount, rotCount, reorgDone>>
            ELSE /\ pc' = "halted" /\ flag' = "silent_corrupt"
                 /\ UNCHANGED <<branch, height, memSet, runs, runSet, runCrcBad, walOps,
                                undoPresent, undoSpent, undoCreated, undoCrcBad,
                                pendingRun, pendingSnap, nextRun, enospcCount, rotCount, reorgDone>>
       ELSE /\ memSet' = FoldWal(runSet[r], walOps)
            /\ pc' = "ready" /\ flag' = "ok"
            /\ UNCHANGED <<branch, height, runs, runSet, runCrcBad, walOps,
                           undoPresent, undoSpent, undoCreated, undoCrcBad,
                           pendingRun, pendingSnap, nextRun, enospcCount, rotCount, reorgDone>>

Done == pc = "halted" /\ UNCHANGED vars

Next ==
    \/ ConnectBlock
    \/ FlushStage \/ FlushFinish
    \/ StartReorg \/ DisconnectStep
    \/ InjectBitRot
    \/ RestartReload
    \/ Done

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----
ExpectedSet == {CoinFor(branch, height)}
UtxoConsistent == pc = "ready" => memSet = ExpectedSet
NoSilentCorruption == flag # "silent_corrupt"
UndoMatchesHeight == pc = "ready" => \A h \in Heights : (h <= height) => undoPresent[h]
=============================================================================
