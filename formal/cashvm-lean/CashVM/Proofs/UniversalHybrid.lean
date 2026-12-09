import CashVM.Proofs.CsCdsBinding

/-!
# Machine-Checked Lean 4 Verification of Universal Hybrid + Q-Day Escape (`317 B` Router & `613 B` SLH-DSA)

Formalizes and verifies the CURRENT production Universal Hybrid + Q-Day Escape architecture
from `src/lib/vault/composite-script.ts`:

1. **Current `613 B` `slhdsa_cds_body` (`294 B` `slhdsa_init` + `319 B` `slhdsa_cds_core`)**:
   - Strict `NULLFAIL` trichotomy (`slhdsaNullfailGate`): empty `sig = []` returns `<0>`, valid
     7,856 B sig + 32 B pk returns `[0x01]`, and ANY non-empty invalid/falsy sig (`[0x00]`,
     `[0x80]`, `[0x00, 0x80]`, wrong length, or wrong root) strictly aborts (NEVER returns `<0>`).
   - Counterexample proving bare `OP_IF` silently breaks `NULLFAIL` on `[0x80]` and `[0x00]`.
   - Step-14 prefix consumption (`0x534c480e` = `OP_SWAP OP_14 || suffix`), `d = 15` (`0x534c480f` = `OP_NIP`),
     and hoisted `0x000000` ADRS byte-for-byte equivalence (`<2> <8> OP_NUM2BIN`, `1 ≤ h ≤ 127`).
   - Double-definition overwrite protection (`0x534c480f` re-define aborts with `.functionOverwriteDisallowed`).

2. **`56 B` `hybrid_prefix` Scheme Dispatch (`pq_tag`) & Empty `pq_sig` Rejection**:
   - Proves `compound_pk[33]` MUST equal the router-committed `pq_tag` (`0x08` SLH-DSA, `0x09` LMS-M32,
     `0x0a` LMS-M24, `0x0b` FN-DSA-512), rejecting cross-scheme pubkey substitution with `.equalVerifyFailed`.
   - Proves empty `pq_sig` smuggled inside a non-empty `compound_sig` (`0x40 || schnorr64 || "" || ht`)
     deterministically aborts with `.verifyFailed` (and 65 B missing `ht` aborts with `.invalidSplitRange`).
   - Proves end-to-end empty-signature passthrough of `hybridPrefix56 ++ slhdsaNullfailGate`.

3. **Current `317 B` Universal Hybrid + Q-Day Escape Router (`HYB-MIG\x02` & 0-SigCheck Escape)**:
   - Formalizes the exact `131 B` `'HYB-MIG\x02'` final commitment preimage, proving fixed `131 B`
     length, full 9-field structural injectivity, and SHA-256 domain separation from Branch `<1>`
     `32 B` `mid` digests.
   - Proves semantic `sigCheckFree` oracle independence by mutual induction over `evalProgram`:
     any `sigCheckFree` program + function table produces the EXACT same result even with
     `checkSig := fun _ _ => false` and `checkDataSig := fun _ _ _ => false` (0 SigChecks executed!).
   - Proves Branch `<0>` of the `317 B` Universal Hybrid + Q-Day Escape router executes with
     0 SigChecks, enforces P2SH32 self-pinning, `800 B` zero filler, `ESC_BUILDER_HASH`,
     `'HYB-MIG\x02'` digest equality, `ESC_CDS_HASH`, and `ESC_PK_HASH` before invoking `ESC-CDS`.

All theorems are machine-checked in pure Lean 4 `Init` with zero `sorry` and zero custom axioms.
-/

namespace CashVM.Proofs.UniversalHybrid

open CashVM.Proofs.CsCdsBinding

/-! ## Shared Atomic Step Lemmas -/

private theorem eval_append_ok {oracle : CryptoOracle} {fuel : Nat}
    {p1 p2 : Program} {st st' : VmState}
    (h : evalProgram oracle fuel (p1 ++ p2) st = .ok st') :
    ∃ st1, evalProgram oracle fuel p1 st = .ok st1 ∧ evalProgram oracle fuel p2 st1 = .ok st' := by
  rw [evalProgram_append] at h
  cases h1 : evalProgram oracle fuel p1 st with
  | error e => rw [h1] at h; cases h
  | ok st1 =>
    rw [h1] at h
    exact ⟨st1, rfl, h⟩

private theorem step_size_check {oracle : CryptoOracle} {fuel : Nat}
    {n : Nat} {x : Bytes} {rest alt : List Bytes} {fnTable : FnTable} {depth : Nat} {st' : VmState}
    (h : evalProgram oracle fuel [.opSize, .opNum n, .opNumEqualVerify]
           { stack := x :: rest, altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    x.length = n ∧
    st' = { stack := x :: rest, altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
    decode_encode_roundtrip] at h
  by_cases heq : ((x.length : Int) == (n : Int)) = true
  · simp only [heq, ↓reduceIte, Except.ok.injEq] at h
    have hint : (x.length : Int) = (n : Int) := beq_iff_eq.mp heq
    exact ⟨by omega, h.symm⟩
  · simp [heq] at h

private theorem castToBool_encode_ne_zero {z : Int} (hz : z ≠ 0) :
    castToBool (encodeScriptNum z) = true := by
  cases h : castToBool (encodeScriptNum z) with
  | true => rfl
  | false =>
    have h0 := (castToBool_eq_false_iff_decode_zero _).mp h
    rw [decode_encode_roundtrip] at h0
    exact absurd h0 hz

private theorem castToBool_encode_pos {n : Nat} (hn : n > 0) :
    castToBool (encodeScriptNum (n : Int)) = true :=
  castToBool_encode_ne_zero (by omega)

/-! ============================================================================
    PART 1: `613 B` `slhdsa_cds_body` STRICT `NULLFAIL`, STEP-14 & HOISTED ADRS
    ============================================================================ -/

/-- Exact `319 B` `slhdsa_cds_core` strict-`NULLFAIL` control gate (`composite-script.ts:869-922`),
parameterized by the SLH-DSA root computation `rootBody` which consumes `pk :: sig :: msg :: rest`
(after exact 7,856 B sig and 32 B pk length guards) and pushes `pkRoot :: htRoot :: rest`. -/
def slhdsaNullfailGate (rootBody : Program) : Program :=
  [ .opRot
  , .opSize
  , .opDup
  , .opIf
      ( [ .opNum 7856, .opNumEqualVerify
        , .opSwap, .opSize, .opNum 32, .opNumEqualVerify
        ] ++ rootBody ++ [ .opEqualVerify, .op1 ] )
      [ .op2Drop, .op2Drop, .op0 ]
  ]

/-- Vulnerable bare-`OP_IF` variant (replaces `OP_SIZE` with `OP_DUP`, testing `castToBool sig`
instead of `sig.length > 0`). -/
def slhdsaBareIfGate (rootBody : Program) : Program :=
  [ .opRot
  , .opDup
  , .opDup
  , .opIf
      ( [ .opDrop, .opSize, .opNum 7856, .opNumEqualVerify
        , .opSwap, .opSize, .opNum 32, .opNumEqualVerify
        ] ++ rootBody ++ [ .opEqualVerify, .op1 ] )
      [ .op2Drop, .op2Drop, .op0 ]
  ]

/-- **Theorem 1a (`slhdsa_nullfail_empty`)**:
When `sig = []` (0 bytes), `slhdsaNullfailGate` cleanly consumes `pk :: msg :: [] :: rest`
and returns `[] :: rest` (`<0>`), leaving `rest`, `alt`, and `fnTable` untouched. -/
theorem slhdsa_nullfail_empty
    (oracle : CryptoOracle) (fuel : Nat) (rootBody : Program)
    (msg pk : Bytes) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hdepth : depth < maxControlDepth) :
    evalProgram oracle fuel (slhdsaNullfailGate rootBody)
      { stack := pk :: msg :: ([] : Bytes) :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := ([] : Bytes) :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  simp [slhdsaNullfailGate, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    hnotge, encodeScriptNum, castToBool, Opcode.op0]

/-- **Theorem 1b (`slhdsa_nullfail_valid_returns_one`)**:
When `sig.length = 7856`, `pk.length = 32`, and `rootBody` cleanly computes `htRoot = pkRoot`,
`slhdsaNullfailGate` returns exact `[0x01] :: rest` (`<1>`, true) with `alt` restored. -/
theorem slhdsa_nullfail_valid_returns_one
    (oracle : CryptoOracle) (fuel : Nat) (rootBody : Program)
    (sig msg pk htRoot pkRoot : Bytes) (rest alt : List Bytes)
    (fnTable fnTable' : FnTable) (depth : Nat)
    (hdepth : depth < maxControlDepth)
    (hsigLen : sig.length = 7856)
    (hpkLen : pk.length = 32)
    (hroot : evalProgram oracle fuel rootBody
      { stack := pk :: sig :: msg :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth + 1 } =
      .ok { stack := pkRoot :: htRoot :: rest
          , altstack := alt, fnTable := fnTable', controlDepth := depth + 1 })
    (heqRoot : htRoot = pkRoot) :
    evalProgram oracle fuel (slhdsaNullfailGate rootBody)
      { stack := pk :: msg :: sig :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := [0x01] :: rest
        , altstack := alt, fnTable := fnTable', controlDepth := depth } := by
  have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  have hpos : sig.length > 0 := by omega
  have hbool : castToBool (encodeScriptNum (sig.length : Int)) = true := castToBool_encode_pos hpos
  have hdecSig : decodeScriptNum (encodeScriptNum (sig.length : Int)) = (7856 : Int) := by
    rw [decode_encode_roundtrip, hsigLen]; rfl
  have hdecPk : decodeScriptNum (encodeScriptNum (pk.length : Int)) = (32 : Int) := by
    rw [decode_encode_roundtrip, hpkLen]; rfl
  simp only [slhdsaNullfailGate, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    hnotge, ↓reduceIte, hbool]
  have hpre : evalProgram oracle fuel
      [.opNum 7856, .opNumEqualVerify, .opSwap, .opSize, .opNum 32, .opNumEqualVerify]
      { stack := encodeScriptNum (sig.length : Int) :: sig :: pk :: msg :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth + 1 } =
      .ok { stack := pk :: sig :: msg :: rest
          , altstack := alt, fnTable := fnTable, controlDepth := depth + 1 } := by
    simp [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
      decode_encode_roundtrip, hdecSig, hdecPk]
  have hbody : evalProgram oracle fuel
      (([.opNum 7856, .opNumEqualVerify, .opSwap, .opSize, .opNum 32, .opNumEqualVerify] ++ rootBody) ++
        [.opEqualVerify, .op1])
      { stack := encodeScriptNum (sig.length : Int) :: sig :: pk :: msg :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth + 1 } =
      .ok { stack := [0x01] :: rest
          , altstack := alt, fnTable := fnTable', controlDepth := depth + 1 } := by
    rw [evalProgram_append, evalProgram_append, hpre]
    dsimp only
    rw [hroot]
    simp [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.op1, heqRoot]
  rw [hbody]

/-- **Theorem 1c (`slhdsa_nullfail_never_false_on_nonempty`)**:
Strict `NULLFAIL` soundness: `slhdsaNullfailGate` NEVER returns `<0>` for any non-empty `sig`.
Any `.ok st'` with `sig.length > 0` forces `sig.length = 7856`, `pk.length = 32`, and
`st'.stack = [0x01] :: _`! -/
theorem slhdsa_nullfail_never_false_on_nonempty
    (oracle : CryptoOracle) (fuel : Nat) (rootBody : Program)
    (sig msg pk : Bytes) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hnonempty : sig.length > 0)
    (hok : evalProgram oracle fuel (slhdsaNullfailGate rootBody)
      { stack := pk :: msg :: sig :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    sig.length = 7856 ∧ pk.length = 32 ∧ ∃ topTail, st'.stack = [0x01] :: topTail := by
  have hbool : castToBool (encodeScriptNum (sig.length : Int)) = true := castToBool_encode_pos hnonempty
  by_cases hdepth : depth < maxControlDepth
  · have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
    simp only [slhdsaNullfailGate, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      hnotge, ↓reduceIte, hbool] at hok
    cases hbranch : evalProgram oracle fuel
        (([.opNum 7856, .opNumEqualVerify, .opSwap, .opSize, .opNum 32, .opNumEqualVerify] ++ rootBody) ++
          [.opEqualVerify, .op1])
        { stack := encodeScriptNum (sig.length : Int) :: sig :: pk :: msg :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth + 1 } with
    | error e => rw [hbranch] at hok; cases hok
    | ok stFinal =>
      rw [hbranch] at hok
      simp only [Except.ok.injEq] at hok
      obtain ⟨stPre, hPre, hTail⟩ := eval_append_ok hbranch
      obtain ⟨stLen, hLen, _⟩ := eval_append_ok hPre
      have hsplitLen :
          ([.opNum 7856, .opNumEqualVerify, .opSwap, .opSize, .opNum 32, .opNumEqualVerify] : Program) =
          [.opNum 7856, .opNumEqualVerify, .opSwap] ++ [.opSize, .opNum 32, .opNumEqualVerify] := rfl
      rw [hsplitLen] at hLen
      obtain ⟨stSigLen, hSigLen, hPkLen⟩ := eval_append_ok hLen
      simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
        decode_encode_roundtrip] at hSigLen
      have hsig7856 : sig.length = 7856 ∧
          stSigLen = { stack := pk :: sig :: msg :: rest
                     , altstack := alt, fnTable := fnTable, controlDepth := depth + 1 } := by
        by_cases heq : ((sig.length : Int) == (7856 : Int)) = true
        · simp only [heq, ↓reduceIte, Except.ok.injEq] at hSigLen
          have hi : (sig.length : Int) = 7856 := beq_iff_eq.mp heq
          exact ⟨by omega, hSigLen.symm⟩
        · simp [heq] at hSigLen
      obtain ⟨hsigLen, hstSigLen⟩ := hsig7856
      subst hstSigLen
      obtain ⟨hpkLen, _⟩ := step_size_check hPkLen
      cases hstack : stPre.stack with
      | nil => simp [hstack, evalProgram_cons, evalOpcode, evalSimple] at hTail
      | cons pkRoot tl1 =>
        cases tl1 with
        | nil => simp [hstack, evalProgram_cons, evalOpcode, evalSimple] at hTail
        | cons htRoot tl2 =>
          simp only [hstack, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.op1] at hTail
          by_cases hreq : (htRoot == pkRoot) = true
          · simp only [hreq, ↓reduceIte, Except.ok.injEq] at hTail
            rw [← hok, ← hTail]
            exact ⟨hsigLen, hpkLen, tl2, rfl⟩
          · simp [hreq] at hTail
  · have hge : depth ≥ maxControlDepth := Nat.le_of_not_lt hdepth
    simp [slhdsaNullfailGate, evalProgram_cons, evalOpcode, evalSimple, hge] at hok

/-- **Theorem 1d (`slhdsa_nullfail_falsy_nonempty_aborts`)**:
Any non-empty `sig` with `sig.length ≠ 7856` (including falsy encodings `[0x00]`, `[0x80]`,
`[0x00, 0x00]`, `[0x00, 0x80]`) strictly aborts under `slhdsaNullfailGate`. -/
theorem slhdsa_nullfail_falsy_nonempty_aborts
    (oracle : CryptoOracle) (fuel : Nat) (rootBody : Program)
    (sig msg pk : Bytes) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hnonempty : sig.length > 0) (hne : sig.length ≠ 7856) :
    ∃ e, evalProgram oracle fuel (slhdsaNullfailGate rootBody)
      { stack := pk :: msg :: sig :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } = .error e := by
  cases h : evalProgram oracle fuel (slhdsaNullfailGate rootBody)
      { stack := pk :: msg :: sig :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } with
  | error e => exact ⟨e, rfl⟩
  | ok st' =>
    have ⟨hlen, _, _⟩ := slhdsa_nullfail_never_false_on_nonempty
      oracle fuel rootBody sig msg pk rest alt fnTable depth st' hnonempty h
    exact absurd hlen hne

/-- **Theorem 1e (`slhdsa_bare_if_nullfail_broken`)**:
Counterexample proving bare `OP_IF` (without `OP_SIZE`) breaks strict `NULLFAIL`:
non-empty falsy byte arrays `[0x80]` and `[0x00]` BOTH return `<0>` instead of aborting. -/
theorem slhdsa_bare_if_nullfail_broken
    (oracle : CryptoOracle) (fuel : Nat) (rootBody : Program)
    (msg pk : Bytes) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hdepth : depth < maxControlDepth) :
    ([0x80] : Bytes).length > 0 ∧
    evalProgram oracle fuel (slhdsaBareIfGate rootBody)
      { stack := pk :: msg :: [0x80] :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := ([] : Bytes) :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } ∧
    evalProgram oracle fuel (slhdsaBareIfGate rootBody)
      { stack := pk :: msg :: [0x00] :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := ([] : Bytes) :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  refine ⟨by decide, ?_, ?_⟩
  · simp [slhdsaBareIfGate, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      hnotge, castToBool, Opcode.op0]
  · simp [slhdsaBareIfGate, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      hnotge, castToBool, Opcode.op0]

/-- Exact 7-byte `WOTS_STEP_SUFFIX` in `buildHybridSlhdsaInit` (`composite-script.ts:602-606`). -/
def wotsStepSuffix : Program :=
  [ .opCat, .opSwap, .opCat, .opSha256, .opNum 16, .opSplit, .opDrop ]

/-- Step `k` (`0 ≤ k ≤ 13`): keeps `prefix` on stack (`OP_OVER <k> || wots_step_suffix`). -/
def wotsStepKeep (k : UInt8) : Program :=
  [ .opOver, .opPush [k] ] ++ wotsStepSuffix

/-- Step `14` (`0x534c480e`): consumes `prefix` (`OP_SWAP OP_14 || wots_step_suffix`, `0x7c5e`). -/
def wotsStep14Consume : Program :=
  [ .opSwap, .opPush [0x0e] ] ++ wotsStepSuffix

/-- Chain `d = 15` (`0x534c480f`): `OP_NIP` (`0x77`), 0 hashes, consumes `prefix`. -/
def wotsChain15Consume : Program :=
  [ .opNip ]

/-- **Theorem 1f (`slhdsa_wots_step14_consumes_prefix`)**:
Executing Step 14 (`0x7c5e || wots_step_suffix`) on `x :: prefix :: rest` consumes `prefix`
and outputs exact `(oracle.sha256Bytes (prefix ++ [0x0e] ++ x)).take 16 :: rest` - identical
to `wotsStepKeep 0x0e ++ [.opNip]` while eliminating 1 `OP_NIP` per WOTS+ chain. -/
theorem slhdsa_wots_step14_consumes_prefix
    (oracle : CryptoOracle) (fuel : Nat) (prefixBytes x : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hsha32 : (oracle.sha256Bytes (prefixBytes ++ [0x0e] ++ x)).length = 32) :
    evalProgram oracle fuel wotsStep14Consume
      { stack := x :: prefixBytes :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := (oracle.sha256Bytes (prefixBytes ++ [0x0e] ++ x)).take 16 :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } ∧
    evalProgram oracle fuel (wotsStepKeep 0x0e ++ [.opNip])
      { stack := x :: prefixBytes :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := (oracle.sha256Bytes (prefixBytes ++ [0x0e] ++ x)).take 16 :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hdec16 : decodeScriptNum (encodeScriptNum 16) = 16 := decode_encode_roundtrip 16
  have hnn : ¬ ((16 : Int) < 0) := by decide
  have htoNat : (16 : Int).toNat = 16 := rfl
  have hsha32' : (oracle.sha256Bytes (prefixBytes ++ 0x0e :: x)).length = 32 := by
    simpa [List.append_assoc] using hsha32
  have hlt : ¬ ((oracle.sha256Bytes (prefixBytes ++ 0x0e :: x)).length < 16) := by omega
  constructor
  · simp [wotsStep14Consume, wotsStepSuffix, evalProgram_cons, evalProgram_nil, evalOpcode,
      evalSimple, Opcode.opNum, hdec16, hnn, htoNat, hlt]
  · simp [wotsStepKeep, wotsStepSuffix, evalProgram_cons, evalProgram_nil, evalOpcode,
      evalSimple, Opcode.opNum, hdec16, hnn, htoNat, hlt]

/-- **Theorem 1g (`slhdsa_wots_chain15_consumes_prefix`)**:
Executing `0x534c480f` (`OP_NIP`) on `x :: prefix :: rest` consumes `prefix` and returns
`x :: rest` with zero hash evaluations. -/
theorem slhdsa_wots_chain15_consumes_prefix
    (oracle : CryptoOracle) (fuel : Nat) (prefixBytes x : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) :
    evalProgram oracle fuel wotsChain15Consume
      { stack := x :: prefixBytes :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := x :: rest, altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  simp [wotsChain15Consume, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple]

private theorem encodeScriptNum_small_pos (h : Nat) (hlo : 1 ≤ h) (hhi : h ≤ 127) :
    encodeScriptNum (h : Int) = [UInt8.ofNat h] := by
  have hnotneg : ¬ ((h : Int) < 0) := by omega
  have habs : ((h : Int).natAbs) = h := by omega
  have hdiv : h / 256 = 0 := by omega
  have hmod : h % 256 = h := Nat.mod_eq_of_lt (by omega)
  have hbytes : bytesLEOfNat h = [UInt8.ofNat h] := by
    unfold bytesLEOfNat
    have hnz : h ≠ 0 := by omega
    simp only [hnz, ↓reduceDIte, hmod, hdiv]
    unfold bytesLEOfNat
    simp
  have h0 : ¬ (h = 0) := by omega
  have h128 : ¬ (128 ≤ h % 256) := by omega
  unfold encodeScriptNum
  simp [habs, hbytes, splitLast, hnotneg, h0, h128]

private theorem num2bin_small_pos (h : Nat) (hlo : 1 ≤ h) (hhi : h ≤ 127) (sz : Nat) (hsz : 1 ≤ sz) :
    num2bin (encodeScriptNum (h : Int)) sz =
      some (UInt8.ofNat h :: List.replicate (sz - 1) 0x00) := by
  have henc := encodeScriptNum_small_pos h hlo hhi
  have hmin : encodeScriptNum (decodeScriptNum (encodeScriptNum (h : Int))) = [UInt8.ofNat h] := by
    rw [decode_encode_roundtrip, henc]
  have hlt128 : ¬ ((UInt8.ofNat h).toNat ≥ 128) := by
    rw [UInt8.toNat_ofNat']; omega
  unfold num2bin
  simp only [hmin, List.length_singleton, gt_iff_lt, Nat.not_lt.mpr hsz, ↓reduceIte]
  by_cases h1 : sz = 1
  · subst h1; simp
  · have hne : (1 == sz) = false := beq_false_of_ne (by omega)
    have hsub : sz - 1 = (sz - 1 - 1) + 1 := by omega
    simp only [hne, Bool.false_eq_true, ↓reduceIte, splitLast, decide_eq_false hlt128,
      List.nil_append, List.cons_append]
    congr 1
    conv => rhs; rw [hsub, List.replicate_succ']

/-- **Theorem 1h (`slhdsa_xmss_hoisted_tree_adrs_equiv`)**:
`<2> <8> OP_NUM2BIN` produces the exact 8-byte XMSS TREE compressed-ADRS suffix
`[0x02] (ADRS_TYPE_TREE) ++ [0x00, 0x00, 0x00, 0x00] (kp = 0) ++ [0x00, 0x00, 0x00] (hoisted)`. -/
theorem slhdsa_xmss_hoisted_tree_adrs_equiv
    (oracle : CryptoOracle) (fuel : Nat) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) :
    evalProgram oracle fuel [ .opNum 2, .opNum 8, .opNum2Bin ]
      { stack := rest, altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := ([0x02] ++ List.replicate 4 0x00 ++ List.replicate 3 0x00) :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hdec8 : decodeScriptNum (encodeScriptNum 8) = 8 := decode_encode_roundtrip 8
  have hnn : ¬ ((8 : Int) < 0) := by decide
  have hnum : num2bin (encodeScriptNum 2) 8 =
      some [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] := by
    simpa using num2bin_small_pos 2 (by decide) (by decide) 8 (by decide)
  simp [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum, hdec8, hnn, hnum]

/-- **Theorem 1i (`slhdsa_hoisted_height_adrs_equiv`)**:
For every tree height `1 ≤ h ≤ 127` (covering FORS `1..12` and XMSS `1..9`), appending
`<1> OP_NUM2BIN` onto hoisted `0x000000` equals big-endian `reverse(num2bin(h, 4))`. -/
theorem slhdsa_hoisted_height_adrs_equiv :
    ∀ h : Nat, 1 ≤ h → h ≤ 127 →
      (match num2bin (encodeScriptNum (h : Int)) 1 with
       | some b1 => some ([0x00, 0x00, 0x00] ++ b1)
       | none => none) =
      (match num2bin (encodeScriptNum (h : Int)) 4 with
       | some b4 => some b4.reverse
       | none => none) := by
  intro h hlo hhi
  rw [num2bin_small_pos h hlo hhi 1 (by decide), num2bin_small_pos h hlo hhi 4 (by decide)]
  rfl

/-- First definition inside `294 B` `slhdsa_init`: `<0x77> <0x534c480f> OP_DEFINE` (`d = 15`). -/
def slhFn15Id : Bytes := [0x53, 0x4c, 0x48, 0x0f]

def slhInitFirstDef : Program :=
  [ .opPush slhFn15Id, .opDefine [.opNip] ]

/-- **Theorem 1j (`slhdsa_init_double_define_aborts`)**:
Invoking 1-shot `slhdsa_cds_body` (`slhdsa_init ++ slhdsa_cds_core`) a second time in one
script execution when `0x534c480f` is already registered deterministically aborts with
`.error .functionOverwriteDisallowed` (Pattern 3A MAST double-invocation rejection). -/
theorem slhdsa_init_double_define_aborts
    (oracle : CryptoOracle) (fuel : Nat) (bodyTail : Program) (st : VmState)
    (halready : ∃ body, lookupFn st.fnTable slhFn15Id = some body) :
    evalProgram oracle fuel (slhInitFirstDef ++ bodyTail) st =
    .error .functionOverwriteDisallowed := by
  obtain ⟨existing, hlookup⟩ := halready
  unfold slhFn15Id at hlookup
  simp [slhInitFirstDef, slhFn15Id, evalProgram_cons, evalOpcode, evalSimple, maxFnIdSize, hlookup]

/-! ============================================================================
    PART 2: `56 B` `hybrid_prefix` `pq_tag` DISPATCH & EMPTY `pq_sig` REJECTION
    ============================================================================ -/

/-- **Theorem 2a (`hybrid_prefix_pq_tag_mismatch_aborts`)**:
If `compoundPk = secpPk ++ [actualTag] ++ pqPk` (`secpPk.length = 33`) and `actualTag ≠ expectedTag`,
then the `56 B` `hybrid_prefix` deterministically aborts with `.error .equalVerifyFailed` on any
non-empty `compoundSig` (prevents cross-scheme substitution across `0x08` SLH-DSA, `0x09` LMS-M32,
`0x0a` LMS-M24, `0x0b` FN-DSA-512). -/
theorem hybrid_prefix_pq_tag_mismatch_aborts
    (oracle : CryptoOracle) (fuel : Nat)
    (expectedTag actualTag : UInt8) (secpPk pqPk mid compoundSig : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hdepth : depth < maxControlDepth)
    (hsecpLen : secpPk.length = 33)
    (hnonempty : compoundSig.length > 0)
    (htagNeq : actualTag ≠ expectedTag) :
    evalProgram oracle fuel hybridPrefix56
      { stack := [expectedTag] :: (secpPk ++ [actualTag] ++ pqPk) :: mid :: compoundSig :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .error .equalVerifyFailed := by
  have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  have hbool : castToBool (encodeScriptNum (compoundSig.length : Int)) = true :=
    castToBool_encode_pos hnonempty
  have h33nn : ¬ ((33 : Int) < 0) := by decide
  have h1nn : ¬ ((1 : Int) < 0) := by decide
  have h33toNat : (33 : Int).toNat = 33 := rfl
  have h1toNat : (1 : Int).toNat = 1 := rfl
  have h33le : ¬ (33 > (secpPk ++ [actualTag] ++ pqPk).length) := by simp [hsecpLen]
  have hdrop33 : (secpPk ++ [actualTag] ++ pqPk).drop 33 = actualTag :: pqPk := by
    rw [List.append_assoc, List.drop_left' hsecpLen]; rfl
  have h1le : ¬ (1 > (actualTag :: pqPk).length) := by simp
  have htake1 : (actualTag :: pqPk).take 1 = [actualTag] := rfl
  have hneq : (([actualTag] : Bytes) == [expectedTag]) = false := by
    apply beq_false_of_ne
    intro h
    simp only [List.cons.injEq, and_true] at h
    exact htagNeq h
  simp only [hybridPrefix56, evalProgram_cons, evalOpcode, evalSimple, Opcode.opNum,
    hnotge, ↓reduceIte, hbool, decode_encode_roundtrip, h33nn, h1nn, h33toNat, h1toNat,
    decide_false, Bool.false_or, h33le, hdrop33, h1le, htake1, hneq, Bool.false_eq_true]

/-- **Theorem 2b (`hybrid_prefix_rejects_empty_pq_sig`)**:
Empty `pq_sig` smuggling rejection:
1. A 66-byte `compoundSig = [0x40] ++ schnorr64 ++ [] ++ [htByte]` (valid framing + empty `pq_sig`
   + 1-byte `ht`) deterministically aborts with `.error .verifyFailed` at `OP_SIZE OP_1SUB OP_DUP OP_VERIFY`.
2. A 65-byte `compoundSig = [0x40] ++ schnorr64` (empty `pq_sig` and missing `ht`) deterministically
   aborts with `.error .invalidSplitRange` at `OP_SPLIT` (`pos = -1 < 0`). -/
theorem hybrid_prefix_rejects_empty_pq_sig
    (oracle : CryptoOracle) (fuel : Nat)
    (pqTag htByte : UInt8) (secpPk pqPk mid schnorr64 : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hdepth : depth < maxControlDepth)
    (hsecpLen : secpPk.length = 33)
    (hsLen : schnorr64.length = 64) :
    evalProgram oracle fuel hybridPrefix56
      { stack := [pqTag] :: (secpPk ++ [pqTag] ++ pqPk) :: mid ::
                 ([0x40] ++ schnorr64 ++ [htByte]) :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
      .error .verifyFailed ∧
    evalProgram oracle fuel hybridPrefix56
      { stack := [pqTag] :: (secpPk ++ [pqTag] ++ pqPk) :: mid ::
                 ([0x40] ++ schnorr64) :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
      .error .invalidSplitRange := by
  have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  have h33nn : ¬ ((33 : Int) < 0) := by decide
  have h1nn : ¬ ((1 : Int) < 0) := by decide
  have h64nn : ¬ ((64 : Int) < 0) := by decide
  have h33toNat : (33 : Int).toNat = 33 := rfl
  have h1toNat : (1 : Int).toNat = 1 := rfl
  have h64toNat : (64 : Int).toNat = 64 := rfl
  have h33le : ¬ (33 > (secpPk ++ [pqTag] ++ pqPk).length) := by simp [hsecpLen]
  have hdrop33 : (secpPk ++ [pqTag] ++ pqPk).drop 33 = pqTag :: pqPk := by
    rw [List.append_assoc, List.drop_left' hsecpLen]; rfl
  have h1lePk : ¬ (1 > (pqTag :: pqPk).length) := by simp
  have htake1Pk : (pqTag :: pqPk).take 1 = [pqTag] := rfl
  constructor
  · have hpos66 : ([0x40] ++ schnorr64 ++ [htByte]).length > 0 := by simp
    have hbool66 : castToBool (encodeScriptNum (([0x40] ++ schnorr64 ++ [htByte]).length : Int)) = true :=
      castToBool_encode_pos hpos66
    have h1leSig : ¬ (1 > ([0x40] ++ schnorr64 ++ [htByte]).length) := by simp
    have htake1 : ([0x40] ++ schnorr64 ++ [htByte]).take 1 = [0x40] := by simp
    have hdrop1 : ([0x40] ++ schnorr64 ++ [htByte]).drop 1 = schnorr64 ++ [htByte] := by simp
    have h64le : ¬ (64 > (schnorr64 ++ [htByte]).length) := by simp [hsLen]
    have hdrop64 : (schnorr64 ++ [htByte]).drop 64 = [htByte] := by
      rw [List.drop_left' hsLen]
    have hlen1 : (([htByte] : Bytes).length : Int) = 1 := rfl
    have hsub0 : ((1 : Int) - 1) = 0 := by decide
    have hfalse0 : castToBool (encodeScriptNum 0) = false := rfl
    simp only [hybridPrefix56, evalProgram_cons, evalOpcode, evalSimple, Opcode.opNum,
      hnotge, ↓reduceIte, hbool66, decode_encode_roundtrip, h33nn, h1nn, h64nn,
      h33toNat, h1toNat, h64toNat, decide_false, Bool.false_or, h33le, hdrop33,
      h1lePk, htake1Pk, beq_self_eq_true, h1leSig, htake1, hdrop1, h64le, hdrop64,
      hlen1, hsub0, hfalse0, Bool.false_eq_true]
  · have hpos65 : ([0x40] ++ schnorr64).length > 0 := by simp
    have hbool65 : castToBool (encodeScriptNum (([0x40] ++ schnorr64).length : Int)) = true :=
      castToBool_encode_pos hpos65
    have h1leSig : ¬ (1 > ([0x40] ++ schnorr64).length) := by simp
    have htake1 : ([0x40] ++ schnorr64).take 1 = [0x40] := by simp
    have hdrop1 : ([0x40] ++ schnorr64).drop 1 = schnorr64 := by simp
    have h64le : ¬ (64 > schnorr64.length) := by omega
    have hdrop64 : schnorr64.drop 64 = [] := List.drop_eq_nil_of_le (by omega)
    have hlen0 : (([] : Bytes).length : Int) = 0 := rfl
    have hsubm1 : ((0 : Int) - 1) = -1 := by decide
    have hm1Bool : castToBool (encodeScriptNum (-1)) = true := castToBool_encode_ne_zero (by decide)
    have hm1Neg : (-1 : Int) < 0 := by decide
    simp only [hybridPrefix56, evalProgram_cons, evalOpcode, evalSimple, Opcode.opNum,
      hnotge, ↓reduceIte, hbool65, decode_encode_roundtrip, h33nn, h1nn, h64nn,
      h33toNat, h1toNat, h64toNat, decide_false, Bool.false_or, Bool.false_eq_true,
      h33le, hdrop33, h1lePk, htake1Pk, beq_self_eq_true, h1leSig, htake1, hdrop1,
      h64le, hdrop64, hlen0, hsubm1, hm1Bool, decide_eq_true hm1Neg, Bool.true_or]

/-- **Theorem 2c (`hybrid_prefix_slhdsa_empty_passthrough`)**:
End-to-end empty-signature passthrough: composing `56 B` `hybridPrefix56` with
`slhdsaNullfailGate rootBody` on `compoundSig = []` cleanly returns `[] :: rest` (`<0>`)
with `alt` and `fnTable` untouched. -/
theorem hybrid_prefix_slhdsa_empty_passthrough
    (oracle : CryptoOracle) (fuel : Nat) (rootBody : Program)
    (pqTag compoundPk mid : Bytes) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hdepth : depth < maxControlDepth) :
    evalProgram oracle fuel (hybridPrefix56 ++ slhdsaNullfailGate rootBody)
      { stack := pqTag :: compoundPk :: mid :: ([] : Bytes) :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := ([] : Bytes) :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  rw [evalProgram_append]
  rw [hybrid_prefix_empty_passthrough oracle fuel pqTag compoundPk mid rest alt fnTable depth hdepth]
  exact slhdsa_nullfail_empty oracle fuel rootBody mid compoundPk rest alt fnTable depth hdepth

/-! ============================================================================
    PART 3: `317 B` UNIVERSAL HYBRID + Q-DAY ESCAPE ROUTER (`HYB-MIG\x02` & 0-SIGCHECK)
    ============================================================================ -/

/-- Exact 8-byte domain tag `'HYB-MIG\x02'` from `buildHybridEscapeBuilder` (`composite-script.ts:485`). -/
def hybMigV2Domain : Bytes :=
  [0x48, 0x59, 0x42, 0x2d, 0x4d, 0x49, 0x47, 0x02]

/-- Structured fields hashed into the exact 131-byte final `'HYB-MIG\x02'` preimage
(`buildHybridEscapeBuilder`, `composite-script.ts:988-996`). -/
structure HybMigV2Fields where
  txVersion5  : Bytes
  txLocktime5 : Bytes
  inputIdx4   : Bytes
  inCount4    : Bytes
  outCount4   : Bytes
  currTxHash32 : Bytes
  currVout5   : Bytes
  accIn32     : Bytes
  accOut32    : Bytes
  hVerLen     : txVersion5.length = 5
  hLockLen    : txLocktime5.length = 5
  hIdxLen     : inputIdx4.length = 4
  hInLen      : inCount4.length = 4
  hOutLen     : outCount4.length = 4
  hTxLen      : currTxHash32.length = 32
  hVoutLen    : currVout5.length = 5
  hAccInLen   : accIn32.length = 32
  hAccOutLen  : accOut32.length = 32

/-- Exact 131-byte preimage hashed by `OP_SHA256` at the end of `escape_builder` (`'HYB-MIG\x02'`). -/
def hybMigV2Preimage (f : HybMigV2Fields) : Bytes :=
  hybMigV2Domain ++ f.txVersion5 ++ f.txLocktime5 ++ f.inputIdx4 ++
  f.inCount4 ++ f.outCount4 ++ f.currTxHash32 ++ f.currVout5 ++
  f.accIn32 ++ f.accOut32

/-- **Theorem 3a (`hyb_mig_v2_preimage_length`)**:
Every `'HYB-MIG\x02'` escape commitment preimage has exact length `131` bytes. -/
theorem hyb_mig_v2_preimage_length (f : HybMigV2Fields) :
    (hybMigV2Preimage f).length = 131 := by
  simp [hybMigV2Preimage, hybMigV2Domain, f.hVerLen, f.hLockLen, f.hIdxLen, f.hInLen,
    f.hOutLen, f.hTxLen, f.hVoutLen, f.hAccInLen, f.hAccOutLen]

private theorem append_eq_of_same_len {α : Type} {a b c d : List α}
    (hlen : a.length = c.length) (heq : a ++ b = c ++ d) : a = c ∧ b = d := by
  have ha : a = c := by
    have ht := congrArg (List.take a.length) heq
    rw [List.take_left, hlen, List.take_left] at ht
    exact ht
  subst ha
  exact ⟨rfl, List.append_cancel_left heq⟩

/-- **Theorem 3b (`hyb_mig_v2_preimage_injective`)**:
Fixed-width structural injectivity: if two `'HYB-MIG\x02'` escape preimages are equal,
then EVERY ONE of the 9 transaction commitment fields (`txVersion`, `txLocktime`, `inputIndex`,
`inCount`, `outCount`, `currTxHash`, `currVout`, `accIn`, `accOut`) is pairwise equal! -/
theorem hyb_mig_v2_preimage_injective (f g : HybMigV2Fields)
    (heq : hybMigV2Preimage f = hybMigV2Preimage g) :
    f.txVersion5 = g.txVersion5 ∧
    f.txLocktime5 = g.txLocktime5 ∧
    f.inputIdx4 = g.inputIdx4 ∧
    f.inCount4 = g.inCount4 ∧
    f.outCount4 = g.outCount4 ∧
    f.currTxHash32 = g.currTxHash32 ∧
    f.currVout5 = g.currVout5 ∧
    f.accIn32 = g.accIn32 ∧
    f.accOut32 = g.accOut32 := by
  unfold hybMigV2Preimage at heq
  simp only [List.append_assoc] at heq
  have h1 := List.append_cancel_left heq
  obtain ⟨hVer, h2⟩ := append_eq_of_same_len (f.hVerLen.trans g.hVerLen.symm) h1
  obtain ⟨hLock, h3⟩ := append_eq_of_same_len (f.hLockLen.trans g.hLockLen.symm) h2
  obtain ⟨hIdx, h4⟩ := append_eq_of_same_len (f.hIdxLen.trans g.hIdxLen.symm) h3
  obtain ⟨hIn, h5⟩ := append_eq_of_same_len (f.hInLen.trans g.hInLen.symm) h4
  obtain ⟨hOut, h6⟩ := append_eq_of_same_len (f.hOutLen.trans g.hOutLen.symm) h5
  obtain ⟨hTx, h7⟩ := append_eq_of_same_len (f.hTxLen.trans g.hTxLen.symm) h6
  obtain ⟨hVout, h8⟩ := append_eq_of_same_len (f.hVoutLen.trans g.hVoutLen.symm) h7
  obtain ⟨hAccIn, hAccOut⟩ := append_eq_of_same_len (f.hAccInLen.trans g.hAccInLen.symm) h8
  exact ⟨hVer, hLock, hIdx, hIn, hOut, hTx, hVout, hAccIn, hAccOut⟩

/-- **Theorem 3c (`hyb_mig_v2_domain_separation_from_hybrid`)**:
Domain separation between Branch `<1>` (Hybrid CS+CDS, hashing `32 B` `mid`) and Branch `<0>`
(Q-Day Escape, hashing `131 B` `'HYB-MIG\x02'` preimage): under SHA-256 collision resistance,
NO Branch `<1>` digest can EVER equal ANY Branch `<0>` escape digest! -/
theorem hyb_mig_v2_domain_separation_from_hybrid
    (oracle : CryptoOracle)
    (hcr : ∀ a b : Bytes, oracle.sha256Bytes a = oracle.sha256Bytes b → a = b)
    (mid : Bytes) (hmid32 : mid.length = 32) (f : HybMigV2Fields) :
    oracle.sha256Bytes mid ≠ oracle.sha256Bytes (hybMigV2Preimage f) := by
  intro heq
  have hpre : mid = hybMigV2Preimage f := hcr mid (hybMigV2Preimage f) heq
  have hlen := congrArg List.length hpre
  rw [hmid32, hyb_mig_v2_preimage_length] at hlen
  omega

/-! ### 0-SigCheck Escape Path Semantics & Router Soundness -/

mutual
  /-- Syntactic predicate: an opcode contains ZERO `OP_CHECKSIG(VERIFY)` or
  `OP_CHECKDATASIG(VERIFY)` instructions (even nested inside branches, loops, or `OP_DEFINE`). -/
  def opcodeSigCheckFree : Opcode → Bool
    | .opCheckSig => false
    | .opCheckSigVerify => false
    | .opCheckDataSig => false
    | .opCheckDataSigVerify => false
    | .opIf t e => programSigCheckFree t && programSigCheckFree e
    | .opBeginUntil b => programSigCheckFree b
    | .opDefine b => programSigCheckFree b
    | _ => true

  /-- Syntactic predicate: a program contains ZERO signature-check opcodes. -/
  def programSigCheckFree : Program → Bool
    | [] => true
    | op :: rest => opcodeSigCheckFree op && programSigCheckFree rest
end

/-- Every registered function body in `fnTable` is `programSigCheckFree`. -/
def fnTableSigCheckFree : FnTable → Bool
  | [] => true
  | (_, body) :: rest => programSigCheckFree body && fnTableSigCheckFree rest

private theorem lookupFn_sigCheckFree {tbl : FnTable} {fnId : Bytes} {body : Program}
    (htbl : fnTableSigCheckFree tbl = true) (hlookup : lookupFn tbl fnId = some body) :
    programSigCheckFree body = true := by
  induction tbl with
  | nil => simp [lookupFn] at hlookup
  | cons entry rest ih =>
    rcases entry with ⟨k, v⟩
    simp only [fnTableSigCheckFree, Bool.and_eq_true] at htbl
    simp only [lookupFn] at hlookup
    by_cases heq : (k == fnId) = true
    · simp only [heq, ↓reduceIte, Option.some.injEq] at hlookup
      rw [← hlookup]
      exact htbl.1
    · simp only [heq, Bool.false_eq_true, ↓reduceIte] at hlookup
      exact ih htbl.2 hlookup

private theorem programSigCheckFree_append (p1 p2 : Program) :
    programSigCheckFree (p1 ++ p2) = (programSigCheckFree p1 && programSigCheckFree p2) := by
  induction p1 with
  | nil => simp [programSigCheckFree]
  | cons op rest ih =>
    simp [List.cons_append, programSigCheckFree, ih, Bool.and_assoc]

/-- Two `CryptoOracle`s agree on hashing and introspection (ignoring `checkSig` / `checkDataSig`). -/
def OracleHashIntroEq (o1 o2 : CryptoOracle) : Prop :=
  o1.sha256 = o2.sha256 ∧
  o1.hash256 = o2.hash256 ∧
  o1.hash160 = o2.hash160 ∧
  o1.activeBytecode = o2.activeBytecode ∧
  o1.inputIndex = o2.inputIndex ∧
  o1.utxoBytecode = o2.utxoBytecode

/-- Disable all classical `OP_CHECKSIG*` and `OP_CHECKDATASIG*` checks (modeling Q-Day secp256k1 removal). -/
def disableSigChecks (o : CryptoOracle) : CryptoOracle :=
  { o with
    checkSig := fun _ _ => false
    checkDataSig := fun _ _ _ => false }

theorem disableSigChecks_hashIntroEq (o : CryptoOracle) :
    OracleHashIntroEq o (disableSigChecks o) :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

private theorem evalSimple_sigCheckFree_indep
    (o1 o2 : CryptoOracle) (hEq : OracleHashIntroEq o1 o2)
    (op : Opcode) (st : VmState)
    (hop : opcodeSigCheckFree op = true)
    (htbl : fnTableSigCheckFree st.fnTable = true) :
    evalSimple o1 op st = evalSimple o2 op st ∧
    (∀ st', evalSimple o1 op st = .ok st' → fnTableSigCheckFree st'.fnTable = true) := by
  obtain ⟨hsha, hh256, hh160, hab, hidx, hutxo⟩ := hEq
  cases op with
  | opCheckSig => simp [opcodeSigCheckFree] at hop
  | opCheckSigVerify => simp [opcodeSigCheckFree] at hop
  | opCheckDataSig => simp [opcodeSigCheckFree] at hop
  | opCheckDataSigVerify => simp [opcodeSigCheckFree] at hop
  | opSha256 =>
    cases hst : st.stack with
    | nil => simp [evalSimple, hst]
    | cons a rest =>
      simp [evalSimple, hst, CryptoOracle.sha256Bytes, hsha, htbl]
  | opHash256 =>
    cases hst : st.stack with
    | nil => simp [evalSimple, hst]
    | cons a rest =>
      simp [evalSimple, hst, CryptoOracle.hash256Bytes, hh256, htbl]
  | opHash160 =>
    cases hst : st.stack with
    | nil => simp [evalSimple, hst]
    | cons a rest =>
      simp [evalSimple, hst, CryptoOracle.hash160Bytes, hh160, htbl]
  | opActiveBytecode =>
    simp [evalSimple, hab, htbl]
  | opInputIndex =>
    simp [evalSimple, hidx, htbl]
  | opUtxoBytecode =>
    cases hst : st.stack with
    | nil => simp [evalSimple, hst]
    | cons idxB rest =>
      simp only [evalSimple, hst, hutxo]
      split
      · simp
      · split <;> simp [htbl]
  | opDefine body =>
    simp only [opcodeSigCheckFree] at hop
    cases hst : st.stack with
    | nil => simp [evalSimple, hst]
    | cons fnId rest =>
      simp only [evalSimple, hst]
      split
      · simp
      · split
        · simp
        · simp [fnTableSigCheckFree, hop, htbl]
  | opPush _ | opDup | opDrop | opSwap | opOver | opRot | opNip | opTuck
  | opPick | opRoll | op2Drop | op2Dup | op2Swap | opToAltStack | opFromAltStack
  | opSize | opReverseBytes | opVerify | opEqual | opEqualVerify
  | opNumEqual | opNumEqualVerify | opAdd | opSub | op1Add | op1Sub | opMul
  | opLessThan | opGreaterThan | opLessThanOrEqual | opGreaterThanOrEqual
  | opNot | opLShiftNum | opRShiftNum | opNum2Bin | opBin2Num | opSplit | opCat
  | opAnd | opOr | opXor | opIf _ _ | opBeginUntil _ | opInvoke =>
    refine ⟨rfl, ?_⟩
    intro st' hok
    cases st with
    | mk stk alt tbl dep =>
      simp only [evalSimple] at hok
      repeat (first | split at hok | cases stk | cases alt) <;>
        (try cases hok) <;>
        (try (subst hok; exact htbl)) <;>
        simp_all

private theorem programWeight_cons (op : Opcode) (rest : Program) :
    programWeight (op :: rest) = 1 + opcodeWeight op + programWeight rest := by
  rw [programWeight]

private theorem opcodeWeight_if (t e : Program) :
    opcodeWeight (.opIf t e) = 1 + programWeight t + programWeight e := by
  rw [opcodeWeight]

private theorem evalOpcode_beginUntil_eq (oracle : CryptoOracle) (fuel : Nat) (body : Program) (st : VmState) :
    evalOpcode oracle fuel (.opBeginUntil body) st =
      if st.controlDepth ≥ maxControlDepth then
        .error .controlDepthExceeded
      else
        match fuel with
        | 0 => .error .outOfFuel
        | fuel' + 1 =>
          let stIn := { st with controlDepth := st.controlDepth + 1 }
          match evalProgram oracle fuel' body stIn with
          | .error e => .error e
          | .ok stBody =>
            match stBody.stack with
            | [] => .error .stackUnderflow
            | cond :: rest =>
              let stAfter := { stBody with stack := rest, controlDepth := st.controlDepth }
              if castToBool cond then
                .ok stAfter
              else
                evalOpcode oracle fuel' (.opBeginUntil body) stAfter := by
  conv => lhs; unfold evalOpcode
  rfl

private theorem evalOpcode_invoke_eq (oracle : CryptoOracle) (fuel : Nat) (st : VmState) :
    evalOpcode oracle fuel .opInvoke st =
      if st.controlDepth ≥ maxControlDepth then
        .error .controlDepthExceeded
      else
        match fuel with
        | 0 => .error .outOfFuel
        | fuel' + 1 =>
          match st.stack with
          | [] => .error .stackUnderflow
          | fnId :: rest =>
            if fnId.length > maxFnIdSize then
              .error .invalidFunctionId
            else
              match lookupFn st.fnTable fnId with
              | none => .error .undefinedFunction
              | some fnBody =>
                let stIn := { st with stack := rest, controlDepth := st.controlDepth + 1 }
                match evalProgram oracle fuel' fnBody stIn with
                | .error e => .error e
                | .ok stOut => .ok { stOut with controlDepth := st.controlDepth } := by
  conv => lhs; unfold evalOpcode
  rfl

mutual
  /-- **Theorem 3d (`evalProgram_sigCheckFree_indep`)**:
  Any `sigCheckFree` CashVM program running with a `sigCheckFree` function table yields the
  EXACT same execution outcome regardless of `checkSig` / `checkDataSig` (0 SigChecks executed!). -/
  theorem evalProgram_sigCheckFree_indep
      (o1 o2 : CryptoOracle) (hEq : OracleHashIntroEq o1 o2)
      (fuel : Nat) (prog : Program) (st : VmState)
      (hprog : programSigCheckFree prog = true)
      (htbl : fnTableSigCheckFree st.fnTable = true) :
      evalProgram o1 fuel prog st = evalProgram o2 fuel prog st ∧
      (∀ st', evalProgram o1 fuel prog st = .ok st' → fnTableSigCheckFree st'.fnTable = true) := by
    cases prog with
    | nil =>
      simp [evalProgram_nil, htbl]
    | cons op rest =>
      simp only [programSigCheckFree, Bool.and_eq_true] at hprog
      have ⟨hopEq, hopTbl⟩ :=
        evalOpcode_sigCheckFree_indep o1 o2 hEq fuel op st hprog.1 htbl
      rw [evalProgram_cons, evalProgram_cons, hopEq]
      cases h1 : evalOpcode o2 fuel op st with
      | error e =>
        simp
      | ok st1 =>
        have h1o1 : evalOpcode o1 fuel op st = .ok st1 := hopEq.trans h1
        have htbl1 : fnTableSigCheckFree st1.fnTable = true := hopTbl st1 h1o1
        exact evalProgram_sigCheckFree_indep o1 o2 hEq fuel rest st1 hprog.2 htbl1
  termination_by (fuel, programWeight prog)
  decreasing_by
    · subst_vars; exact Prod.Lex.right _ (by rw [programWeight_cons]; omega)
    · subst_vars; exact Prod.Lex.right _ (by rw [programWeight_cons]; omega)

  theorem evalOpcode_sigCheckFree_indep
      (o1 o2 : CryptoOracle) (hEq : OracleHashIntroEq o1 o2)
      (fuel : Nat) (op : Opcode) (st : VmState)
      (hop : opcodeSigCheckFree op = true)
      (htbl : fnTableSigCheckFree st.fnTable = true) :
      evalOpcode o1 fuel op st = evalOpcode o2 fuel op st ∧
      (∀ st', evalOpcode o1 fuel op st = .ok st' → fnTableSigCheckFree st'.fnTable = true) := by
    cases op with
    | opIf thenB elseB =>
      simp only [opcodeSigCheckFree, Bool.and_eq_true] at hop
      simp only [evalOpcode]
      by_cases hdep : st.controlDepth ≥ maxControlDepth
      · simp [hdep]
      · simp only [hdep, ↓reduceIte]
        cases hstk : st.stack with
        | nil => simp
        | cons cond rest =>
          simp only
          by_cases hc : castToBool cond = true
          · simp only [hc, ↓reduceIte]
            have ⟨heqB, htblB⟩ := evalProgram_sigCheckFree_indep o1 o2 hEq fuel thenB
              { st with stack := rest, controlDepth := st.controlDepth + 1 } hop.1 htbl
            rw [heqB]
            cases hb : evalProgram o2 fuel thenB
                { st with stack := rest, controlDepth := st.controlDepth + 1 } with
            | error e => simp
            | ok stOut =>
              have hbo1 := heqB.trans hb
              have htblOut := htblB stOut hbo1
              simp [htblOut]
          · simp only [hc, Bool.false_eq_true, ↓reduceIte]
            have ⟨heqB, htblB⟩ := evalProgram_sigCheckFree_indep o1 o2 hEq fuel elseB
              { st with stack := rest, controlDepth := st.controlDepth + 1 } hop.2 htbl
            rw [heqB]
            cases hb : evalProgram o2 fuel elseB
                { st with stack := rest, controlDepth := st.controlDepth + 1 } with
            | error e => simp
            | ok stOut =>
              have hbo1 := heqB.trans hb
              have htblOut := htblB stOut hbo1
              simp [htblOut]
    | opBeginUntil body =>
      simp only [opcodeSigCheckFree] at hop
      rw [evalOpcode_beginUntil_eq, evalOpcode_beginUntil_eq]
      by_cases hdep : st.controlDepth ≥ maxControlDepth
      · simp [hdep]
      · simp only [hdep, ↓reduceIte]
        cases fuel with
        | zero => simp
        | succ fuel' =>
          simp only
          have ⟨heqB, htblB⟩ := evalProgram_sigCheckFree_indep o1 o2 hEq fuel' body
            { st with controlDepth := st.controlDepth + 1 } hop htbl
          rw [heqB]
          cases hb : evalProgram o2 fuel' body
              { st with controlDepth := st.controlDepth + 1 } with
          | error e => simp
          | ok stBody =>
            have hbo1 := heqB.trans hb
            have htblBody := htblB stBody hbo1
            cases hstk : stBody.stack with
            | nil => simp [hstk]
            | cons cond rest =>
              simp only [hstk]
              by_cases hc : castToBool cond = true
              · simp [hc, htblBody]
              · simp only [hc, Bool.false_eq_true, ↓reduceIte]
                exact evalOpcode_sigCheckFree_indep o1 o2 hEq fuel' (.opBeginUntil body)
                  { stBody with stack := rest, controlDepth := st.controlDepth } hop htblBody
    | opInvoke =>
      rw [evalOpcode_invoke_eq, evalOpcode_invoke_eq]
      by_cases hdep : st.controlDepth ≥ maxControlDepth
      · simp [hdep]
      · simp only [hdep, ↓reduceIte]
        cases fuel with
        | zero => simp
        | succ fuel' =>
          cases hstk : st.stack with
          | nil => simp
          | cons fnId rest =>
            simp only
            by_cases hlen : fnId.length > maxFnIdSize
            · simp [hlen]
            · simp only [hlen, ↓reduceIte]
              cases hlk : lookupFn st.fnTable fnId with
              | none => simp
              | some fnBody =>
                have hfnFree : programSigCheckFree fnBody = true :=
                  lookupFn_sigCheckFree htbl hlk
                have ⟨heqF, htblF⟩ := evalProgram_sigCheckFree_indep o1 o2 hEq fuel' fnBody
                  { st with stack := rest, controlDepth := st.controlDepth + 1 } hfnFree htbl
                simp only [heqF]
                cases hf : evalProgram o2 fuel' fnBody
                    { st with stack := rest, controlDepth := st.controlDepth + 1 } with
                | error e => simp
                | ok stOut =>
                  have hfo1 := heqF.trans hf
                  have htblOut := htblF stOut hfo1
                  simp [htblOut]
    | opPush _ | opDup | opDrop | opSwap | opOver | opRot | opNip | opTuck
    | opPick | opRoll | op2Drop | op2Dup | op2Swap | opToAltStack | opFromAltStack
    | opSize | opReverseBytes | opVerify | opEqual | opEqualVerify
    | opNumEqual | opNumEqualVerify | opAdd | opSub | op1Add | op1Sub | opMul
    | opLessThan | opGreaterThan | opLessThanOrEqual | opGreaterThanOrEqual
    | opNot | opLShiftNum | opRShiftNum | opNum2Bin | opBin2Num | opSplit | opCat
    | opAnd | opOr | opXor | opSha256 | opHash256 | opHash160
    | opCheckSig | opCheckSigVerify | opCheckDataSig | opCheckDataSigVerify
    | opActiveBytecode | opInputIndex | opUtxoBytecode | opDefine _ =>
      simp only [evalOpcode]
      exact evalSimple_sigCheckFree_indep o1 o2 hEq _ st hop htbl
  termination_by (fuel, opcodeWeight op)
  decreasing_by
    · subst_vars; exact Prod.Lex.right _ (by rw [opcodeWeight_if]; omega)
    · subst_vars; exact Prod.Lex.right _ (by rw [opcodeWeight_if]; omega)
    · subst_vars; exact Prod.Lex.left _ _ (Nat.lt_succ_self _)
    · subst_vars; exact Prod.Lex.left _ _ (Nat.lt_succ_self _)
    · subst_vars; exact Prod.Lex.left _ _ (Nat.lt_succ_self _)
end

/-- Router MAST Function IDs (`composite-script.ts:504-506`). -/
def fnHybCds : Bytes := [0x48, 0x59, 0x42, 0x2d, 0x43, 0x44, 0x53] -- 'HYB-CDS'
def fnEscBld : Bytes := [0x45, 0x53, 0x43, 0x2d, 0x42, 0x4c, 0x44] -- 'ESC-BLD'
def fnEscCds : Bytes := [0x45, 0x53, 0x43, 0x2d, 0x43, 0x44, 0x53] -- 'ESC-CDS'

/-- Exact Branch `<0>` (Q-Day Escape) of the `317 B` Universal Hybrid + Q-Day Escape router
(`composite-script.ts:1389-1396`), parameterized by the verified `escBuilderProg` (`118 B`
`'HYB-MIG\x02'`) and `escCdsProg` (`613 B` `slhdsa_cds_body` or any `(3 -> 1)` PQ CDS plug-in). -/
def universalEscapeBranch0
    (escBuilderHash escCdsHash escPkHash : Bytes)
    (escBuilderProg escCdsProg : Program) : Program :=
  filler800Check ++
  [ .opDup, .opSha256, .opPush escBuilderHash, .opEqualVerify
  , .opDrop, .opPush fnEscBld, .opDefine escBuilderProg, .opPush fnEscBld, .opInvoke
  , .opNum 3, .opPick, .opEqualVerify
  , .opDup, .opSha256, .opPush escCdsHash, .opEqualVerify
  , .opDrop, .opPush fnEscCds, .opDefine escCdsProg
  , .opDup, .opHash256, .opPush escPkHash, .opEqualVerify
  , .opPush fnEscCds, .opInvoke
  ]

/-- Full `317 B` Universal Hybrid + Q-Day Escape router (`composite-script.ts:1377-1398`)
using `P2SH32` self-pinning, canonical `OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF` branch guard,
Branch `<1>` Hybrid CS+CDS, and Branch `<0>` 0-SigCheck Q-Day Escape. -/
def universalHybridEscapeRouter
    (hybridBranch : Program)
    (escBuilderHash escCdsHash escPkHash : Bytes)
    (escBuilderProg escCdsProg : Program) : Program :=
  p2sh32SelfPinPreamble ++
  universalRouterBranchGuard
    hybridBranch
    (universalEscapeBranch0 escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg)

/-- **Theorem 3e (`escape_branch_sigCheckFree`)**:
Both the `P2SH32` / `P2SH20` self-pinning preambles AND the entire Branch `<0>` Q-Day Escape
program contain ZERO `OP_CHECKSIG*` / `OP_CHECKDATASIG*` instructions whenever `escBuilderProg`
and `escCdsProg` are `sigCheckFree`. -/
theorem escape_branch_sigCheckFree
    (escBuilderHash escCdsHash escPkHash : Bytes)
    (escBuilderProg escCdsProg : Program)
    (hbld : programSigCheckFree escBuilderProg = true)
    (hcds : programSigCheckFree escCdsProg = true) :
    programSigCheckFree p2sh32SelfPinPreamble = true ∧
    programSigCheckFree p2sh20SelfPinPreamble = true ∧
    programSigCheckFree (universalEscapeBranch0 escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg) = true := by
  refine ⟨rfl, rfl, ?_⟩
  simp [universalEscapeBranch0, filler800Check, programSigCheckFree, opcodeSigCheckFree,
    Opcode.op0, Opcode.opNum, hbld, hcds]

/-- **Theorem 3f (`escape_branch_zero_sigchecks_indep`)**:
0-SigCheck Q-Day Escape Independence: executing the `317 B` Universal Hybrid + Q-Day Escape
router on Branch `<0>` (`flag = []`) produces the EXACT same result when ALL classical
`OP_CHECKSIG*` and `OP_CHECKDATASIG*` checks are completely disabled (`disableSigChecks oracle`),
for ANY `hybridBranch` (even though Branch `<1>` uses `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY`!). -/
theorem escape_branch_zero_sigchecks_indep
    (oracle : CryptoOracle) (fuel : Nat)
    (hybridBranch : Program)
    (escBuilderHash escCdsHash escPkHash : Bytes)
    (escBuilderProg escCdsProg : Program)
    (hbld : programSigCheckFree escBuilderProg = true)
    (hcds : programSigCheckFree escCdsProg = true)
    (st : VmState) (rest : List Bytes)
    (htbl : fnTableSigCheckFree st.fnTable = true) :
    evalProgram oracle fuel
      (universalHybridEscapeRouter hybridBranch escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg)
      { st with stack := ([] : Bytes) :: rest } =
    evalProgram (disableSigChecks oracle) fuel
      (universalHybridEscapeRouter hybridBranch escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg)
      { st with stack := ([] : Bytes) :: rest } := by
  have hEq := disableSigChecks_hashIntroEq oracle
  have ⟨hp32, _, hescFree⟩ :=
    escape_branch_sigCheckFree escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg hbld hcds
  unfold universalHybridEscapeRouter
  rw [evalProgram_append, evalProgram_append]
  have ⟨hpinEq, hpinTbl⟩ :=
    evalProgram_sigCheckFree_indep oracle (disableSigChecks oracle) hEq fuel p2sh32SelfPinPreamble
      { st with stack := ([] : Bytes) :: rest } hp32 htbl
  rw [hpinEq]
  cases hpin : evalProgram (disableSigChecks oracle) fuel p2sh32SelfPinPreamble
      { st with stack := ([] : Bytes) :: rest } with
  | error e => rfl
  | ok stPin =>
    have hpinO1 : evalProgram oracle fuel p2sh32SelfPinPreamble
        { st with stack := ([] : Bytes) :: rest } = .ok stPin := hpinEq.trans hpin
    have ⟨_, hstPin⟩ := (p2sh32_self_pin_sound oracle fuel { st with stack := ([] : Bytes) :: rest } stPin).mp hpinO1
    subst hstPin
    have henc0 : encodeScriptNum (([] : Bytes).length : Int) = [] := rfl
    simp only [universalRouterBranchGuard, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      henc0, beq_self_eq_true, ↓reduceIte]
    by_cases hdep : st.controlDepth ≥ maxControlDepth
    · simp [hdep]
    · simp only [hdep, ↓reduceIte, castToBool, Bool.false_eq_true]
      have ⟨hescEq, _⟩ := evalProgram_sigCheckFree_indep oracle (disableSigChecks oracle) hEq fuel
        (universalEscapeBranch0 escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg)
        { st with stack := rest, controlDepth := st.controlDepth + 1 } hescFree htbl
      rw [hescEq]

/-- **Theorem 3g (`escape_branch_commitments_sound`)**:
Passing Branch `<0>` (`universalEscapeBranch0`) guarantees EVERY commitment before invoking
`ESC-CDS`:
1. Exact `800 B` zero filler (`escFiller = 0x00^800`)
2. Exact `SHA256(escBuilderBytes) = escBuilderHash`
3. Exact `'HYB-MIG\x02'` digest match (`computedDigest = escMsgHash`)
4. Exact `SHA256(escCdsBytes) = escCdsHash`
5. Exact `HASH256(escPk) = escPkHash`
and hands `escPk :: escMsgHash :: escSig :: rest` to `escCdsProg`! -/
theorem escape_branch_commitments_sound
    (oracle : CryptoOracle) (fuel : Nat)
    (escBuilderHash escCdsHash escPkHash : Bytes)
    (escBuilderProg escCdsProg : Program)
    (escFiller escBuilderBytes escCdsBytes escPk escMsgHash escSig : Bytes)
    (rest alt : List Bytes) (depth : Nat) (st' : VmState)
    (computedDigest : Bytes)
    (hbldEval : ∀ f d, evalProgram oracle f escBuilderProg
      { stack := escCdsBytes :: escPk :: escMsgHash :: escSig :: rest
      , altstack := alt
      , fnTable := [(fnEscBld, escBuilderProg)]
      , controlDepth := d } =
      .ok { stack := computedDigest :: escCdsBytes :: escPk :: escMsgHash :: escSig :: rest
          , altstack := alt
          , fnTable := [(fnEscBld, escBuilderProg)]
          , controlDepth := d })
    (hok : evalProgram oracle (fuel + 1)
      (universalEscapeBranch0 escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg)
      { stack := escFiller :: escBuilderBytes :: escCdsBytes :: escPk :: escMsgHash :: escSig :: rest
      , altstack := alt, fnTable := [], controlDepth := depth } = .ok st') :
    escFiller = List.replicate 800 0x00 ∧
    oracle.sha256Bytes escBuilderBytes = escBuilderHash ∧
    computedDigest = escMsgHash ∧
    oracle.sha256Bytes escCdsBytes = escCdsHash ∧
    oracle.hash256Bytes escPk = escPkHash ∧
    ∃ stMid,
      evalProgram oracle fuel escCdsProg
        { stack := escPk :: escMsgHash :: escSig :: rest
        , altstack := alt
        , fnTable := [(fnEscCds, escCdsProg), (fnEscBld, escBuilderProg)]
        , controlDepth := depth + 1 } = .ok stMid ∧
      st' = { stMid with controlDepth := depth } := by
  let p1 := filler800Check
  let p2a : Program := [.opDup, .opSha256, .opPush escBuilderHash, .opEqualVerify]
  let p2b : Program := [.opDrop, .opPush fnEscBld, .opDefine escBuilderProg, .opPush fnEscBld, .opInvoke]
  let p3 : Program := [.opNum 3, .opPick, .opEqualVerify]
  let p4a : Program := [.opDup, .opSha256, .opPush escCdsHash, .opEqualVerify]
  let p4b : Program := [.opDrop, .opPush fnEscCds, .opDefine escCdsProg]
  let p5a : Program := [.opDup, .opHash256, .opPush escPkHash, .opEqualVerify]
  let p5b : Program := [.opPush fnEscCds, .opInvoke]
  have hsplit : universalEscapeBranch0 escBuilderHash escCdsHash escPkHash escBuilderProg escCdsProg =
      p1 ++ (p2a ++ (p2b ++ (p3 ++ (p4a ++ (p4b ++ (p5a ++ p5b)))))) := rfl
  rw [hsplit] at hok
  obtain ⟨st1, h1, hok⟩ := eval_append_ok hok
  obtain ⟨hfiller, hst1⟩ := filler800_check_sound oracle (fuel + 1) escFiller
    (escBuilderBytes :: escCdsBytes :: escPk :: escMsgHash :: escSig :: rest) alt [] depth st1 h1
  subst hst1
  obtain ⟨st2a, h2a, hok⟩ := eval_append_ok hok
  simp only [p2a, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple] at h2a
  have hstep2a : oracle.sha256Bytes escBuilderBytes = escBuilderHash ∧
      st2a = { stack := escBuilderBytes :: escCdsBytes :: escPk :: escMsgHash :: escSig :: rest
             , altstack := alt, fnTable := [], controlDepth := depth } := by
    by_cases hbh : (oracle.sha256Bytes escBuilderBytes == escBuilderHash) = true
    · simp only [hbh, ↓reduceIte, Except.ok.injEq] at h2a
      exact ⟨beq_iff_eq.mp hbh, h2a.symm⟩
    · simp [hbh] at h2a
  obtain ⟨hbldHash, hst2a⟩ := hstep2a
  subst hst2a
  obtain ⟨st2b, h2b, hok⟩ := eval_append_ok hok
  have hfnBldLen : ¬ (fnEscBld.length > maxFnIdSize) := by decide
  have hfnCdsLen : ¬ (fnEscCds.length > maxFnIdSize) := by decide
  have hfnNeq : (fnEscBld == fnEscCds) = false := by decide
  simp only [p2b, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, lookupFn,
    hfnBldLen, ↓reduceIte] at h2b
  have hstep2b : depth < maxControlDepth ∧
      st2b = { stack := computedDigest :: escCdsBytes :: escPk :: escMsgHash :: escSig :: rest
             , altstack := alt, fnTable := [(fnEscBld, escBuilderProg)], controlDepth := depth } := by
    by_cases hdep : depth ≥ maxControlDepth
    · simp [hdep] at h2b
    · have hlt : depth < maxControlDepth := Nat.lt_of_not_le hdep
      simp only [hdep, ↓reduceIte, beq_self_eq_true, hbldEval fuel (depth + 1),
        Except.ok.injEq] at h2b
      exact ⟨hlt, h2b.symm⟩
  obtain ⟨hdepLt, hst2b⟩ := hstep2b
  subst hst2b
  obtain ⟨st3, h3, hok⟩ := eval_append_ok hok
  have hdec3 : decodeScriptNum (encodeScriptNum 3) = 3 := decode_encode_roundtrip 3
  have h3nn : ¬ ((3 : Int) < 0) := by decide
  have h3toNat : (3 : Int).toNat = 3 := rfl
  simp only [p3, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
    hdec3, h3nn, h3toNat, ↓reduceIte, List.getElem?_cons_succ, List.getElem?_cons_zero] at h3
  have hstep3 : computedDigest = escMsgHash ∧
      st3 = { stack := escCdsBytes :: escPk :: escMsgHash :: escSig :: rest
            , altstack := alt, fnTable := [(fnEscBld, escBuilderProg)], controlDepth := depth } := by
    by_cases hdm : (computedDigest == escMsgHash) = true
    · simp only [hdm, ↓reduceIte, Except.ok.injEq] at h3
      exact ⟨beq_iff_eq.mp hdm, h3.symm⟩
    · simp [hdm] at h3
  obtain ⟨hdigEq, hst3⟩ := hstep3
  subst hst3
  obtain ⟨st4a, h4a, hok⟩ := eval_append_ok hok
  simp only [p4a, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple] at h4a
  have hstep4a : oracle.sha256Bytes escCdsBytes = escCdsHash ∧
      st4a = { stack := escCdsBytes :: escPk :: escMsgHash :: escSig :: rest
             , altstack := alt, fnTable := [(fnEscBld, escBuilderProg)], controlDepth := depth } := by
    by_cases hch : (oracle.sha256Bytes escCdsBytes == escCdsHash) = true
    · simp only [hch, ↓reduceIte, Except.ok.injEq] at h4a
      exact ⟨beq_iff_eq.mp hch, h4a.symm⟩
    · simp [hch] at h4a
  obtain ⟨hcdsHash, hst4a⟩ := hstep4a
  subst hst4a
  obtain ⟨st4b, h4b, hok⟩ := eval_append_ok hok
  simp only [p4b, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, lookupFn,
    hfnCdsLen, hfnNeq, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at h4b
  subst h4b
  obtain ⟨st5a, h5a, h5b⟩ := eval_append_ok hok
  simp only [p5a, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple] at h5a
  have hstep5a : oracle.hash256Bytes escPk = escPkHash ∧
      st5a = { stack := escPk :: escMsgHash :: escSig :: rest
             , altstack := alt
             , fnTable := [(fnEscCds, escCdsProg), (fnEscBld, escBuilderProg)]
             , controlDepth := depth } := by
    by_cases hpkh : (oracle.hash256Bytes escPk == escPkHash) = true
    · simp only [hpkh, ↓reduceIte, Except.ok.injEq] at h5a
      exact ⟨beq_iff_eq.mp hpkh, h5a.symm⟩
    · simp [hpkh] at h5a
  obtain ⟨hpkHash, hst5a⟩ := hstep5a
  subst hst5a
  have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepLt
  simp only [p5b, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, lookupFn,
    hfnCdsLen, hnotge, beq_self_eq_true, ↓reduceIte] at h5b
  cases hc : evalProgram oracle fuel escCdsProg
      { stack := escPk :: escMsgHash :: escSig :: rest
      , altstack := alt
      , fnTable := [(fnEscCds, escCdsProg), (fnEscBld, escBuilderProg)]
      , controlDepth := depth + 1 } with
  | error e => rw [hc] at h5b; cases h5b
  | ok stMid =>
    rw [hc] at h5b
    simp only [Except.ok.injEq] at h5b
    exact ⟨hfiller, hbldHash, hdigEq, hcdsHash, hpkHash, stMid, rfl, h5b.symm⟩

end CashVM.Proofs.UniversalHybrid
