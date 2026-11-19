------------------------------ MODULE SaeProvision ------------------------------
(***************************************************************************
  Key-share provisioning between SAEs with pair locks (leases with fencing
  tokens). Plain TLA+ (no PlusCal translation), so a crash can end another
  process and late RMI messages are first-class. An abstract model of
  ProvisionSession, PairLocks and NodeCommands in modules/sae-node.

  Each element of Edges is one device session <<origin, peer, device>> at
  the origin kiosk; all edges concern ONE client pair, so every SAE has
  exactly ONE lock entry for that pair (PairKey = sorted pair of client
  hashes, the same on all SAEs). Node numbers stand for the order of the
  SAEs' SPKI pins (PairLocks: lower pin first).

  Lock entry lk[n] = [iss, tok, st]
    st = "free"     no entry (iss = 0)
         "held"     the holder is alive and renews it every minute
         "lapsing"  the holder stopped renewing (crashed, stalled, aborted,
                    release RMI failed, or the entry was installed by a late
                    acquire nobody owns); Expire(n) may free it at any time.
  Abstract time: a "held" lease never expires; a "lapsing" one may.

  Rows rec[<<n, device at n>>] = [st ("none" | "ka" = KEYS_AVAILABLE),
    iss, sae (counterpart SAE), tok (token of the writing operation),
    kid (key material: the token of the KME fetch that produced it)].

  Token = <<edge, k>>, fresh for every operation (128 random bits in Java).

  A session follows ProvisionSession.process. Step "sel" reads the local
  row without locks and branches like the code:
    no row                   -> generate (newShare) or decline
    row with another SAE q   -> use it (deliverExistingShare), keep, or
                                operator delete (operatorDelete)
    row with the peer, issued here -> keep or operator delete
    row with the peer, issued there -> use it (stored share)
  Each operation takes both locks, lower node first (lock1, lock2; a
  refusal releases the first lock and ends the operation), and releases
  them at the end (relR, relL).
  newShare ("prov"): check (local row appeared -> ask again; the peer
    holds a row with a third SAE -> release, keep or operator delete;
    otherwise overwrite), kme, pwrite (peer row, fenced), xfer (downlink
    through SE_OK), owrite (origin row, fenced), complete.
  operatorDelete ("del"): dchk (shown row still carries the shown token,
    else CHANGED), delR (compare-and-delete of the counterpart row; DELETED,
    ABSENT and TOKEN_MISMATCH all continue), delL (compare-and-delete of
    the shown row; TOKEN_MISMATCH -> CHANGED). DELETED -> process again
    without the generate prompt, CHANGED -> ask again.
  deliverExistingShare ("use"): own-issued share -> nothing; ucheck (local
    row unchanged, counterpart consistent by ShareConsistency), orphan ->
    orphR/orphL deletes; useR (remote delete; not DELETED -> CHANGED), useL,
    uxfer (downlink), ucomplete.
  The operator deletes at most once per edge (bounds the state space).
 ***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Nodes, Edges,
          MaxSessions,      \* sessions (device plug-ins / replugs) per edge
          MaxCrashes, MaxStalls, MaxAborts, MaxLost,
          OperatorDeletes,
          RetryOnRefusal,   \* refusal: retry in the same session (TRUE) or end it
          LockOrder,        \* "lower" (design) | "local" (mutations/mut_a)
          FencePeerWrite,   \* TRUE (design) | FALSE (mutations/mut_b)
          DeleteTakesLocks, \* TRUE (design) | FALSE: the operator delete takes no locks
          DeleteChecksSeen, \* compare-and-delete on the confirmed token (FALSE: mutations/mut_d)
          LeaseGuard        \* after a renewal gap, renew both before the next step (FALSE: mutations/mut_e)

Devices == {"X", "Y"}
Other(d) == IF d = "X" THEN "Y" ELSE "X"
O(e) == e[1]
P(e) == e[2]
OD(e) == e[3]
ORow(e) == <<O(e), OD(e)>>
PRow(e) == <<P(e), Other(OD(e))>>
Rows == Nodes \X Devices
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a < b THEN b ELSE a

SingleEdges == {<<1, 2, "X">>}
FanEdges    == {<<1, 2, "X">>, <<3, 1, "Y">>, <<3, 2, "X">>}
ChainEdges  == FanEdges \cup {<<4, 2, "X">>, <<3, 4, "Y">>}
RingEdges   == {<<1, 2, "X">>, <<2, 3, "Y">>, <<3, 4, "X">>, <<4, 1, "Y">>}

ASSUME /\ Nodes \subseteq Nat \ {0}
       /\ Edges \subseteq Nodes \X Nodes \X Devices
       /\ \A e \in Edges : O(e) # P(e)
       /\ LockOrder \in {"lower", "local"}
       /\ RetryOnRefusal => MaxLost = 0   \* the retry reuses the token

MaxTok == 4 * MaxSessions + 2
NoEdge == <<0, 0, "-">>
NoTok == <<NoEdge, 0>>
Toks == Edges \X (1..MaxTok)
NoRowId == <<0, "X">>
FreeEntry == [iss |-> 0, tok |-> NoTok, st |-> "free"]
NoRow == [st |-> "none", iss |-> 0, sae |-> 0, tok |-> NoTok, kid |-> NoTok]
KA(i, s, t) == [st |-> "ka", iss |-> i, sae |-> s, tok |-> t, kid |-> t]

Pcs == {"idle", "sel", "lock1", "lock2", "check", "kme", "pwrite", "xfer", "owrite",
        "complete", "dchk", "delR", "delL", "ucheck", "orphR", "orphL", "useR",
        "useL", "uxfer", "ucomplete", "relR", "relL", "end", "done"}
\* Both locks are (believed) held.
LockedPcs == {"check", "kme", "pwrite", "xfer", "owrite", "complete", "dchk", "delR",
              "delL", "ucheck", "orphR", "orphL", "useR", "useL", "uxfer", "ucomplete"}
\* Steps that delete a row: <<row field, node field>> of the deleted row.
DelPcs == {"delR", "delL", "orphR", "orphL", "useR", "useL"}

VARIABLES
  lk,    \* lock entry per SAE (one client pair)
  rec,   \* DB rows
  usb,   \* Node.usbLoop: the session running on each SAE
  msgs,  \* late RMI handler executions (reply lost, handler still runs)
  sv,    \* per-edge session state
  f,     \* fault counters
  g      \* ghost state for the properties

vars == <<lk, rec, usb, msgs, sv, f, g>>

Tok(e) == <<e, sv[e].k>>
OpA(e) == sv[e].dA   \* first SAE of the operation (the shown row's SAE for "del")
OpB(e) == sv[e].dB   \* second SAE (the counterpart)
First(e)  == IF LockOrder = "lower" THEN Min(OpA(e), OpB(e)) ELSE OpA(e)
Second(e) == IF First(e) = OpA(e) THEN OpB(e) ELSE OpA(e)
Remote(e, n) == n # O(e)

CanAcquire(n, i) == lk[n].iss = 0 \/ lk[n].iss = i
Holds(n, t) == lk[n].iss # 0 /\ lk[n].tok = t
HoldsBoth(e) == Holds(OpA(e), Tok(e)) /\ Holds(OpB(e), Tok(e))
Lapse(l, t) == [n \in Nodes |-> IF l[n].tok = t /\ l[n].st = "held"
                                THEN [l[n] EXCEPT !.st = "lapsing"] ELSE l[n]]

Msg(kind, n, t, i, row, cls, seen, snap) ==
  [kind |-> kind, node |-> n, tok |-> t, iss |-> i, row |-> row, cls |-> cls,
   seen |-> seen, snap |-> snap]

\* The rows of share t are both KEYS_AVAILABLE(t) with t's key material.
ShareIntact(t) ==
  LET e == t[1] IN
  /\ rec[ORow(e)] = KA(O(e), P(e), t)
  /\ rec[PRow(e)] = KA(O(e), O(e), t)

InitSv == [pc |-> "idle", k |-> 0, op |-> "prov", after |-> "end", skip |-> FALSE,
           dA |-> 0, dB |-> 0, rA |-> NoRowId, rB |-> NoRowId,
           seen |-> NoTok, ot |-> NoTok, dkid |-> NoTok, snap |-> {}, opDel |-> FALSE,
           sess |-> 0, rdOk |-> FALSE, out |-> "none", gap |-> FALSE]

Init ==
  /\ lk = [n \in Nodes |-> FreeEntry]
  /\ rec = [r \in Rows |-> NoRow]
  /\ usb = [n \in Nodes |-> NoEdge]
  /\ msgs = {}
  /\ sv = [e \in Edges |-> InitSv]
  /\ f = [crashes |-> 0, stalls |-> 0, aborts |-> 0, lost |-> 0]
  /\ g = [devHas |-> {}, completed |-> {}, opDeleted |-> {}, consumed |-> {},
          termBad |-> FALSE, originBeforePeer |-> FALSE, badDelivery |-> FALSE,
          delUnconfirmed |-> FALSE, delNotAtLock |-> FALSE,
          localNoRemote |-> FALSE]

SetSv(e, s) == sv' = [sv EXCEPT ![e] = s]
\* Forget the fields of a finished operation (keeps the state space small).
Clean(s) == [s EXCEPT !.dA = 0, !.dB = 0, !.rA = NoRowId, !.rB = NoRowId,
                      !.seen = NoTok, !.ot = NoTok, !.dkid = NoTok, !.snap = {},
                      !.rdOk = FALSE]
Fail(s) == [s EXCEPT !.out = "fail", !.after = "end", !.pc = "relR", !.gap = FALSE]
\* Release both locks, then end the session with outcome o.
Finish(s, o) == [s EXCEPT !.out = o, !.after = "end", !.pc = "relR"]
\* Release both locks, then run process() again (sk: without the generate prompt).
Again(s, sk) == [s EXCEPT !.after = "sel", !.skip = sk, !.pc = "relR"]

\* A new operation with a fresh token on SAEs a (first) and b.
Begin(s, op, a, b) ==
  [s EXCEPT !.op = op, !.dA = a, !.dB = b, !.k = @ + 1, !.rdOk = FALSE,
            !.snap = {}, !.pc = "lock1"]

-----------------------------------------------------------------------------
\* Session steps (normal outcomes; these get weak fairness).

Start(e) ==
  /\ sv[e].pc = "idle"
  /\ usb[O(e)] = NoEdge
  /\ usb' = [usb EXCEPT ![O(e)] = e]
  /\ SetSv(e, [sv[e] EXCEPT !.pc = "sel", !.sess = @ + 1, !.skip = FALSE,
                            !.out = "none", !.gap = FALSE])
  /\ UNCHANGED <<lk, rec, msgs, f, g>>

\* An operator delete of the row ra (on ra[1]) shown with token st; its
\* counterpart row rb is on rb[1] (ProvisionSession.operatorDelete).
DeleteOp(s, ra, rb, st) ==
  Begin([s EXCEPT !.rA = ra, !.rB = rb, !.seen = st, !.opDel = TRUE], "del", ra[1], rb[1])

\* ProvisionSession.process: the local row is read without locks.
Sel(e) ==
  /\ sv[e].pc = "sel"
  /\ LET s == Clean(sv[e])
         lr == rec[ORow(e)]
         cr == <<lr.sae, Other(OD(e))>>
         canDel == OperatorDeletes /\ ~s.opDel
     IN IF lr.st = "none" THEN
          \/ /\ ~s.skip    \* "Generate new keys now?" declined
             /\ SetSv(e, [s EXCEPT !.pc = "end", !.out = "reselect"])
          \/ SetSv(e, Begin(s, "prov", O(e), P(e)))
        ELSE IF lr.sae # P(e) THEN
          \* share with another SAE: "Did you mean to use those keys?"
          \/ IF lr.iss = O(e)
             THEN SetSv(e, [s EXCEPT !.pc = "end", !.out = "own"])
             ELSE SetSv(e, Begin([s EXCEPT !.rA = ORow(e), !.rB = cr, !.seen = lr.tok],
                                 "use", O(e), lr.sae))
          \/ SetSv(e, [s EXCEPT !.pc = "end", !.out = "kept"])
          \/ /\ canDel
             /\ SetSv(e, DeleteOp(s, ORow(e), cr, lr.tok))
        ELSE IF lr.iss = O(e) THEN
          \* share with the peer issued here: "Delete them and generate new keys?"
          \/ SetSv(e, [s EXCEPT !.pc = "end", !.out = "kept"])
          \/ /\ canDel
             /\ SetSv(e, DeleteOp(s, ORow(e), cr, lr.tok))
        ELSE
          \* stored share issued by the peer
          SetSv(e, Begin([s EXCEPT !.rA = ORow(e), !.rB = cr, !.seen = lr.tok],
                         "use", O(e), lr.sae))
  /\ UNCHANGED <<lk, rec, usb, msgs, f, g>>

\* Snapshot of the rows a delete may touch, at the moment it holds both locks.
Snap(e) == {rec[sv[e].rA].tok, rec[sv[e].rB].tok}

AfterLocks(e) ==
  CASE sv[e].op = "prov" -> [sv[e] EXCEPT !.pc = "check"]
    [] sv[e].op = "del"  -> [sv[e] EXCEPT !.pc = "dchk", !.snap = Snap(e)]
    [] sv[e].op = "use"  -> [sv[e] EXCEPT !.pc = "ucheck"]

Lock1(e) ==
  /\ sv[e].pc = "lock1"
  /\ IF sv[e].op = "del" /\ ~DeleteTakesLocks
     THEN \* DeleteTakesLocks = FALSE: the delete skips both locks (and their fencing)
          /\ SetSv(e, [sv[e] EXCEPT !.pc = "dchk", !.snap = Snap(e)])
          /\ UNCHANGED lk
     ELSE LET n == First(e) IN
          IF CanAcquire(n, O(e))
          THEN /\ lk' = [lk EXCEPT ![n] = [iss |-> O(e), tok |-> Tok(e), st |-> "held"]]
               /\ SetSv(e, [sv[e] EXCEPT !.pc = "lock2"])
          ELSE /\ ~RetryOnRefusal   \* with retry: the step waits (no state change)
               /\ SetSv(e, [sv[e] EXCEPT !.pc = "end", !.out = "refused"])
               /\ UNCHANGED lk
  /\ UNCHANGED <<rec, usb, msgs, f, g>>

Lock2(e) ==
  /\ sv[e].pc = "lock2"
  /\ LET n == Second(e) IN
     IF CanAcquire(n, O(e))
     THEN /\ lk' = [lk EXCEPT ![n] = [iss |-> O(e), tok |-> Tok(e), st |-> "held"]]
          /\ SetSv(e, AfterLocks(e))
     ELSE /\ SetSv(e, [sv[e] EXCEPT !.pc = "relR", !.out = "refused",
                       !.after = IF RetryOnRefusal THEN "retry" ELSE "end"])
          /\ UNCHANGED lk
  /\ UNCHANGED <<rec, usb, msgs, f, g>>

\* newShare under both locks.
Check(e) ==
  /\ sv[e].pc = "check"
  /\ LET s == sv[e]
         tr == rec[PRow(e)]
     IN IF rec[ORow(e)].st = "ka" THEN
          \* a local row appeared: release, ask again
          SetSv(e, Again(s, FALSE))
        ELSE IF tr.st = "ka" /\ tr.sae # O(e) THEN
          \* the peer shares this pair with a third SAE: release, then ask
          \/ SetSv(e, Finish(s, "kept"))
          \/ /\ OperatorDeletes /\ ~s.opDel
             /\ SetSv(e, [s EXCEPT !.pc = "relR", !.after = "del",
                          !.rA = PRow(e), !.rB = <<tr.sae, OD(e)>>, !.seen = tr.tok])
        ELSE
          \* nothing, or a leftover row naming this SAE: overwritten under both locks
          SetSv(e, [s EXCEPT !.pc = "kme"])
  /\ UNCHANGED <<lk, rec, usb, msgs, f, g>>

Kme(e) ==
  /\ sv[e].pc = "kme"
  /\ SetSv(e, [sv[e] EXCEPT !.pc = "pwrite"])
  /\ UNCHANGED <<lk, rec, usb, msgs, f, g>>

PeerWriteOk(n, t) == ~FencePeerWrite \/ Holds(n, t)

PWrite(e) ==
  /\ sv[e].pc = "pwrite"
  /\ IF PeerWriteOk(P(e), Tok(e))
     THEN /\ rec' = [rec EXCEPT ![PRow(e)] = KA(O(e), O(e), Tok(e))]
          /\ SetSv(e, [sv[e] EXCEPT !.pc = "xfer"])
     ELSE /\ SetSv(e, Fail(sv[e]))
          /\ UNCHANGED rec
  /\ UNCHANGED <<lk, usb, msgs, f, g>>

Xfer(e) ==
  /\ sv[e].pc = "xfer"
  /\ SetSv(e, [sv[e] EXCEPT !.pc = "owrite"])
  /\ g' = [g EXCEPT !.devHas = @ \cup {Tok(e)}]
  /\ UNCHANGED <<lk, rec, usb, msgs, f>>

OWrite(e) ==
  /\ sv[e].pc = "owrite"
  /\ IF Holds(O(e), Tok(e))
     THEN /\ rec' = [rec EXCEPT ![ORow(e)] = KA(O(e), P(e), Tok(e))]
          /\ SetSv(e, [sv[e] EXCEPT !.pc = "complete"])
          /\ g' = [g EXCEPT !.originBeforePeer = @ \/
                              rec[PRow(e)] # KA(O(e), O(e), Tok(e))]
     ELSE /\ SetSv(e, Fail(sv[e]))
          /\ UNCHANGED <<rec, g>>
  /\ UNCHANGED <<lk, usb, msgs, f>>

Complete(e) ==
  /\ sv[e].pc = "complete"
  /\ g' = [g EXCEPT !.completed = @ \cup {Tok(e)},
                    !.termBad = @ \/ ~(ShareIntact(Tok(e)) /\ Tok(e) \in g.devHas)]
  /\ SetSv(e, Finish(sv[e], "success"))
  /\ UNCHANGED <<lk, rec, usb, msgs, f>>

\* Compare-and-delete of row r on SAE n under the lease token t, as
\* AtomicRecordStateMap.deleteIfToken: <<outcome, newRec, newG>> with outcome
\* "lost" (t holds no lease, PairLockLostException), "absent", "deleted" or
\* "mismatch" (TOKEN_MISMATCH). cls: "op" operator delete, "use" consumption
\* before delivery, "orph" orphan cleanup.
DelCode(n, r, t, seen, snap, cls) ==
  LET row == rec[r]
      lockOk == ~DeleteTakesLocks \/ Holds(n, t)
      seenOk == ~DeleteChecksSeen \/ row.tok = seen
  IN IF ~lockOk THEN <<"lost", rec, g>>
     ELSE IF row.st = "none" THEN <<"absent", rec, g>>
     ELSE IF ~seenOk THEN <<"mismatch", rec, g>>
     ELSE <<"deleted", [rec EXCEPT ![r] = NoRow],
            CASE cls = "op" ->
                   [g EXCEPT !.opDeleted = @ \cup {row.tok},
                             !.delUnconfirmed = @ \/ row.tok # seen,
                             !.delNotAtLock = @ \/ row.tok \notin snap]
              [] cls = "use" -> [g EXCEPT !.consumed = @ \cup {row.tok}]
              [] cls = "orph" -> g>>

\* operatorDelete: the shown row must still carry the shown token.
Dchk(e) ==
  /\ sv[e].pc = "dchk"
  /\ LET s == sv[e] cur == rec[s.rA] IN
     IF cur.st = "none" \/ cur.tok # s.seen
     THEN SetSv(e, Again(s, FALSE))
     ELSE SetSv(e, [s EXCEPT !.pc = "delR"])
  /\ UNCHANGED <<lk, rec, usb, msgs, f, g>>

\* Counterpart first; DELETED, ABSENT and TOKEN_MISMATCH all continue.
DelR(e) ==
  /\ sv[e].pc = "delR"
  /\ LET s == sv[e]
         res == DelCode(s.dB, s.rB, Tok(e), s.seen, s.snap, "op")
     IN IF res[1] = "lost"
        THEN /\ SetSv(e, Fail(s))
             /\ UNCHANGED <<rec, g>>
        ELSE /\ rec' = res[2] /\ g' = res[3]
             /\ SetSv(e, [s EXCEPT !.rdOk = TRUE, !.pc = "delL"])
  /\ UNCHANGED <<lk, usb, msgs, f>>

\* The shown row last; TOKEN_MISMATCH -> CHANGED, otherwise DELETED.
DelL(e) ==
  /\ sv[e].pc = "delL"
  /\ LET s == sv[e]
         res == DelCode(s.dA, s.rA, Tok(e), s.seen, s.snap, "op")
     IN CASE res[1] = "lost" ->
               /\ SetSv(e, Fail(s))
               /\ UNCHANGED <<rec, g>>
          [] res[1] = "mismatch" ->
               /\ SetSv(e, Again(s, FALSE))
               /\ UNCHANGED <<rec, g>>
          [] OTHER ->
               /\ rec' = res[2]
               /\ g' = [res[3] EXCEPT !.localNoRemote = @ \/ ~s.rdOk]
               /\ SetSv(e, Again(s, TRUE))
  /\ UNCHANGED <<lk, usb, msgs, f>>

\* deliverExistingShare under both locks (ShareConsistency.consistent).
Ucheck(e) ==
  /\ sv[e].pc = "ucheck"
  /\ LET s == sv[e] lr == rec[s.rA] ot == rec[s.rB] IN
     IF lr.st = "none" \/ lr.tok # s.seen
     THEN SetSv(e, Finish(s, "changed"))
     ELSE IF /\ ot.st = "ka" /\ ot.tok = lr.tok
             /\ ot.sae = O(e) /\ ot.iss = lr.iss
     THEN SetSv(e, [s EXCEPT !.pc = "useR", !.dkid = lr.kid])
     ELSE IF ot.st = "ka" /\ ot.sae = O(e)
     THEN SetSv(e, [s EXCEPT !.pc = "orphR", !.ot = ot.tok])
     ELSE SetSv(e, [s EXCEPT !.pc = "orphL"])
  /\ UNCHANGED <<lk, rec, usb, msgs, f, g>>

OrphR(e) ==
  /\ sv[e].pc = "orphR"
  /\ LET s == sv[e] res == DelCode(s.dB, s.rB, Tok(e), s.ot, {}, "orph") IN
     IF res[1] = "lost"
     THEN SetSv(e, Fail(s)) /\ UNCHANGED <<rec, g>>
     ELSE /\ rec' = res[2] /\ g' = res[3]
          /\ SetSv(e, [s EXCEPT !.pc = "orphL"])
  /\ UNCHANGED <<lk, usb, msgs, f>>

OrphL(e) ==
  /\ sv[e].pc = "orphL"
  /\ LET s == sv[e] res == DelCode(s.dA, s.rA, Tok(e), s.seen, {}, "orph") IN
     IF res[1] = "lost"
     THEN SetSv(e, Fail(s)) /\ UNCHANGED <<rec, g>>
     ELSE /\ rec' = res[2] /\ g' = res[3]
          /\ SetSv(e, Finish(s, "orphan"))
  /\ UNCHANGED <<lk, usb, msgs, f>>

\* Consume before send, remote first; a remote outcome other than DELETED -> CHANGED.
UseR(e) ==
  /\ sv[e].pc = "useR"
  /\ LET s == sv[e] res == DelCode(s.dB, s.rB, Tok(e), s.seen, {}, "use") IN
     CASE res[1] = "lost" -> SetSv(e, Fail(s)) /\ UNCHANGED <<rec, g>>
       [] res[1] = "deleted" ->
            /\ rec' = res[2] /\ g' = res[3]
            /\ SetSv(e, [s EXCEPT !.pc = "useL"])
       [] OTHER -> SetSv(e, Finish(s, "changed")) /\ UNCHANGED <<rec, g>>
  /\ UNCHANGED <<lk, usb, msgs, f>>

UseL(e) ==
  /\ sv[e].pc = "useL"
  /\ LET s == sv[e] res == DelCode(s.dA, s.rA, Tok(e), s.seen, {}, "use") IN
     IF res[1] = "lost"
     THEN SetSv(e, Fail(s)) /\ UNCHANGED <<rec, g>>
     ELSE /\ rec' = res[2] /\ g' = res[3]
          /\ SetSv(e, [s EXCEPT !.pc = "uxfer"])
  /\ UNCHANGED <<lk, usb, msgs, f>>

\* Downlink of the stored half: it must be the pads of the attempt that wrote
\* both checked rows, and that attempt's origin device must hold them.
Uxfer(e) ==
  /\ sv[e].pc = "uxfer"
  /\ LET s == sv[e] t == s.dkid IN
     g' = [g EXCEPT !.badDelivery = @ \/
             ~(/\ t \in g.devHas
               /\ {s.rA, s.rB} = {ORow(t[1]), PRow(t[1])})]
  /\ SetSv(e, [sv[e] EXCEPT !.pc = "ucomplete"])
  /\ UNCHANGED <<lk, rec, usb, msgs, f>>

Ucomplete(e) ==
  /\ sv[e].pc = "ucomplete"
  /\ SetSv(e, Finish(sv[e], "success"))
  /\ UNCHANGED <<lk, rec, usb, msgs, f, g>>

Release(n, t) == IF Holds(n, t) THEN [lk EXCEPT ![n] = FreeEntry] ELSE lk

RelR(e) ==
  /\ sv[e].pc = "relR"
  /\ lk' = Release(OpB(e), Tok(e))
  /\ SetSv(e, [sv[e] EXCEPT !.pc = "relL"])
  /\ UNCHANGED <<rec, usb, msgs, f, g>>

RelL(e) ==
  /\ sv[e].pc = "relL"
  /\ lk' = Release(OpA(e), Tok(e))
  /\ LET s == sv[e] IN
     CASE s.after = "end"   -> SetSv(e, [s EXCEPT !.pc = "end"])
       [] s.after = "retry" -> SetSv(e, [s EXCEPT !.pc = "lock1", !.out = "none"])
       [] s.after = "sel"   -> SetSv(e, [Clean(s) EXCEPT !.pc = "sel", !.after = "end"])
       [] s.after = "del"   -> SetSv(e, [DeleteOp(s, s.rA, s.rB, s.seen) EXCEPT !.after = "end"])
  /\ UNCHANGED <<rec, usb, msgs, f, g>>

\* Session ends; entries still carrying this token stop being renewed.
\* After a failure the user may replug (new session).
End(e) ==
  /\ sv[e].pc = "end"
  /\ usb' = [usb EXCEPT ![O(e)] = NoEdge]
  /\ lk' = Lapse(lk, Tok(e))
  /\ \/ /\ sv[e].out \in {"refused", "fail", "crashed", "changed", "orphan"}
        /\ sv[e].sess < MaxSessions
        /\ SetSv(e, [Clean(sv[e]) EXCEPT !.pc = "idle", !.op = "prov",
                                          !.after = "end", !.out = "none"])
     \/ SetSv(e, [Clean(sv[e]) EXCEPT !.pc = "done", !.op = "prov",
                                       !.after = "end", !.out = "none"])
  /\ UNCHANGED <<rec, msgs, f, g>>

\* LeaseGuard: after a renewal gap (Stall) the holder renews its entries
\* (remote via RMI) before any further step; if one does not carry its
\* token (expired and freed or taken, or lost in a crash) it aborts.
Resume(e) ==
  /\ sv[e].gap
  /\ LET held == IF sv[e].pc = "lock2" THEN {First(e)} ELSE {OpA(e), OpB(e)} IN
     IF \A n \in held : Holds(n, Tok(e))
     THEN /\ lk' = [n \in Nodes |-> IF n \in held THEN [lk[n] EXCEPT !.st = "held"] ELSE lk[n]]
          /\ SetSv(e, [sv[e] EXCEPT !.gap = FALSE])
     ELSE /\ SetSv(e, Fail(sv[e]))
          /\ UNCHANGED lk
  /\ UNCHANGED <<rec, usb, msgs, f, g>>

SagaStep0(e) ==
  \/ Start(e) \/ Sel(e) \/ Lock1(e) \/ Lock2(e) \/ Check(e) \/ Kme(e) \/ PWrite(e)
  \/ Xfer(e) \/ OWrite(e) \/ Complete(e) \/ Dchk(e) \/ DelR(e) \/ DelL(e)
  \/ Ucheck(e) \/ OrphR(e) \/ OrphL(e) \/ UseR(e) \/ UseL(e) \/ Uxfer(e) \/ Ucomplete(e)
  \/ RelR(e) \/ RelL(e) \/ End(e)

SagaStep(e) ==
  IF sv[e].gap THEN Resume(e) ELSE SagaStep0(e)

-----------------------------------------------------------------------------
\* Faults (no fairness).

\* Node and row of the delete a delete step performs.
DelNode(s) == IF s.pc \in {"delR", "orphR", "useR"} THEN s.dB ELSE s.dA
DelRow(s)  == IF s.pc \in {"delR", "orphR", "useR"} THEN s.rB ELSE s.rA
DelSeen(s) == IF s.pc = "orphR" THEN s.ot ELSE s.seen
DelCls(s)  == CASE s.pc \in {"delR", "delL"} -> "op"
                [] s.pc \in {"useR", "useL"} -> "use"
                [] OTHER -> "orph"

\* An RMI reply is lost: the caller fails, the handler runs later (or never,
\* if it is refused by its token). Remote acquire, peer insert, remote
\* delete, remote release.
LostReply(e) ==
  /\ ~sv[e].gap
  /\ f.lost < MaxLost
  /\ f' = [f EXCEPT !.lost = @ + 1]
  /\ LET s == sv[e] t == Tok(e) IN
     \/ /\ s.pc = "lock1" /\ Remote(e, First(e))
        /\ ~(s.op = "del" /\ ~DeleteTakesLocks)
        /\ msgs' = msgs \cup {Msg("acquire", First(e), t, O(e), NoRowId, "-", NoTok, {})}
        /\ SetSv(e, [s EXCEPT !.pc = "end", !.out = "fail"])
     \/ /\ s.pc = "lock2" /\ Remote(e, Second(e))
        /\ msgs' = msgs \cup {Msg("acquire", Second(e), t, O(e), NoRowId, "-", NoTok, {})}
        /\ SetSv(e, Fail(s))
     \/ /\ s.pc = "pwrite"
        /\ msgs' = msgs \cup {Msg("insert", P(e), t, O(e), PRow(e), "-", NoTok, {})}
        /\ SetSv(e, Fail(s))
     \/ /\ s.pc \in DelPcs /\ Remote(e, DelNode(s))
        /\ msgs' = msgs \cup {Msg("delete", DelNode(s), t, O(e), DelRow(s), DelCls(s),
                                  DelSeen(s), s.snap)}
        /\ SetSv(e, Fail(s))
     \/ /\ s.pc = "relR" /\ Remote(e, OpB(e))
        \* release RMI fails: the entry stops being renewed and lapses; the
        \* release handler may still run later
        /\ msgs' = msgs \cup {Msg("release", OpB(e), t, O(e), NoRowId, "-", NoTok, {})}
        /\ SetSv(e, [s EXCEPT !.pc = "relL"])
  /\ lk' = IF sv[e].pc = "relR" THEN Lapse(lk, Tok(e)) ELSE lk
  /\ UNCHANGED <<rec, usb, g>>

\* The holder stalls (GC pause, stuck KME or RMI call) past renewals: its
\* entries lapse and may expire; the session continues later, fenced by tokens.
Stall(e) ==
  /\ sv[e].pc \in LockedPcs \cup {"lock2"}
  /\ ~sv[e].gap
  /\ f.stalls < MaxStalls
  /\ f' = [f EXCEPT !.stalls = @ + 1]
  /\ lk' = Lapse(lk, Tok(e))
  /\ IF LeaseGuard THEN SetSv(e, [sv[e] EXCEPT !.gap = TRUE]) ELSE UNCHANGED sv
  /\ UNCHANGED <<rec, usb, msgs, g>>

\* KME failure or a failed renewal RMI: the operation aborts itself.
AbortOp(e) ==
  /\ ~sv[e].gap
  /\ sv[e].pc \in LockedPcs
  /\ f.aborts < MaxAborts
  /\ f' = [f EXCEPT !.aborts = @ + 1]
  /\ SetSv(e, Fail(sv[e]))
  /\ UNCHANGED <<lk, rec, usb, msgs, g>>

\* The next renewal finds an entry that does not carry the token (peer
\* crashed, or the lease expired and was taken): the operation aborts.
RenewFails(e) ==
  /\ ~sv[e].gap
  /\ sv[e].pc \in LockedPcs
  /\ DeleteTakesLocks \/ sv[e].op # "del"
  /\ ~HoldsBoth(e)
  /\ SetSv(e, Fail(sv[e]))
  /\ UNCHANGED <<lk, rec, usb, msgs, f, g>>

\* JVM crash of SAE n: all its lock entries are lost, rows survive, its own
\* session dies (no "Share successful."), its pending handlers die; entries
\* its session held elsewhere lapse.
Crash(n) ==
  /\ f.crashes < MaxCrashes
  /\ f' = [f EXCEPT !.crashes = @ + 1]
  /\ LET e == usb[n]
         l1 == IF e # NoEdge THEN Lapse(lk, Tok(e)) ELSE lk
     IN /\ lk' = [l1 EXCEPT ![n] = FreeEntry]
        /\ sv' = IF e # NoEdge
                 THEN [sv EXCEPT ![e] = [@ EXCEPT !.pc = "end", !.out = "crashed"]]
                 ELSE sv
  /\ msgs' = {m \in msgs : m.node # n}
  /\ UNCHANGED <<rec, usb, g>>

Expire(n) ==
  /\ lk[n].st = "lapsing"
  /\ lk' = [lk EXCEPT ![n] = FreeEntry]
  /\ UNCHANGED <<rec, usb, msgs, sv, f, g>>

\* A late handler runs on m.node, fenced by its token.
Deliver(m) ==
  /\ m \in msgs
  /\ msgs' = msgs \ {m}
  /\ CASE m.kind = "acquire" ->
            /\ lk' = IF CanAcquire(m.node, m.iss)
                     THEN [lk EXCEPT ![m.node] = [iss |-> m.iss, tok |-> m.tok, st |-> "lapsing"]]
                     ELSE lk
            /\ UNCHANGED <<rec, g>>
       [] m.kind = "release" ->
            /\ lk' = Release(m.node, m.tok)
            /\ UNCHANGED <<rec, g>>
       [] m.kind = "insert" ->
            /\ rec' = IF PeerWriteOk(m.node, m.tok)
                      THEN [rec EXCEPT ![m.row] = KA(m.iss, m.iss, m.tok)] ELSE rec
            /\ UNCHANGED <<lk, g>>
       [] m.kind = "delete" ->
            LET res == DelCode(m.node, m.row, m.tok, m.seen, m.snap, m.cls)
            IN /\ rec' = res[2] /\ g' = res[3]
               /\ UNCHANGED lk
  /\ UNCHANGED <<usb, sv, f>>

Terminating == /\ \A e \in Edges : sv[e].pc = "done"
               /\ UNCHANGED vars

Next ==
  \/ \E e \in Edges : SagaStep(e) \/ LostReply(e) \/ Stall(e) \/ AbortOp(e) \/ RenewFails(e)
  \/ \E n \in Nodes : Crash(n) \/ Expire(n)
  \/ \E m \in msgs : Deliver(m)
  \/ Terminating

Spec == /\ Init /\ [][Next]_vars
        /\ \A e \in Edges : WF_vars(SagaStep(e))
        /\ \A n \in Nodes : WF_vars(Expire(n))
        /\ WF_vars(\E m \in msgs : Deliver(m))

-----------------------------------------------------------------------------
\* Properties

TypeOK ==
  /\ lk \in [Nodes -> [iss : Nodes \cup {0}, tok : Toks \cup {NoTok},
                       st : {"free", "held", "lapsing"}]]
  /\ rec \in [Rows -> [st : {"none", "ka"}, iss : Nodes \cup {0}, sae : Nodes \cup {0},
                       tok : Toks \cup {NoTok}, kid : Toks \cup {NoTok}]]
  /\ usb \in [Nodes -> Edges \cup {NoEdge}]
  /\ \A e \in Edges : sv[e].pc \in Pcs /\ sv[e].k \in 0..MaxTok

\* Two different operations that both still hold both of their entries and
\* are inside the locked region never share an SAE. (Structural: one entry
\* per SAE per pair; stated for completeness.)
MutualExclusion ==
  \A e1, e2 \in Edges :
    (/\ e1 # e2 /\ sv[e1].pc \in LockedPcs /\ sv[e2].pc \in LockedPcs
     /\ HoldsBoth(e1) /\ HoldsBoth(e2))
      => {OpA(e1), OpB(e1)} \cap {OpA(e2), OpB(e2)} = {}

\* At "share complete" both rows are KEYS_AVAILABLE with this attempt's
\* token and key material, and the origin device holds those pads.
TerminalSuccessMeansConsistentShare == ~g.termBad

\* The origin writes KEYS_AVAILABLE(tok) only when the peer row already is.
OriginMarkedAfterPeer == ~g.originBeforePeer

\* Two counterpart rows (a's row naming b, b's row naming a) are
\* "available" iff both KEYS_AVAILABLE with the same token.
Available(ra, rb) ==
  /\ ra[2] = Other(rb[2])
  /\ rec[ra].st = "ka" /\ rec[rb].st = "ka"
  /\ rec[ra].sae = rb[1] /\ rec[rb].sae = ra[1]
  /\ rec[ra].tok = rec[rb].tok

\* Same token on both sides => same key material.
MatchingSharesWhenCommitted ==
  \A ra, rb \in Rows : Available(ra, rb) => rec[ra].kid = rec[rb].kid

\* What the use-time check (both sides, same token) accepts is the attempt's
\* own pads, held by its origin device, at that attempt's rows; and every
\* stored half sent to a device (Uxfer) is such a share.
NoMismatchedDelivery ==
  /\ ~g.badDelivery
  /\ \A ra, rb \in Rows : Available(ra, rb) =>
       LET t == rec[ra].tok IN
       /\ t \in g.devHas
       /\ rec[ra].kid = t
       /\ {ra, rb} = {ORow(t[1]), PRow(t[1])}

\* A share reported complete stays intact until an operator delete removes
\* it or its stored half is consumed for delivery to the peer device.
CompletedShareNotSilentlyLost ==
  \A t \in g.completed : t \in g.opDeleted \/ t \in g.consumed \/ ShareIntact(t)

\* An operator delete removes only the share the operator confirmed, never
\* a share written by a later operation on the same pair.
OperatorDeleteOnlyConfirmedShare == ~g.delUnconfirmed

\* ... and only rows that were there when it held both locks.
OperatorDeleteOnlyRowsPresentAtLock == ~g.delNotAtLock

\* Remote first: the shown row is deleted only after the compare-and-delete
\* of its counterpart returned (DELETED, ABSENT or TOKEN_MISMATCH).
RemoteFirstDelete == ~g.localNoRemote

AllSagasFinish == <>(\A e \in Edges : sv[e].pc = "done")
=============================================================================
