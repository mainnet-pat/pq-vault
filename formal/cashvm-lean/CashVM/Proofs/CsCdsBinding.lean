import CashVM.Semantics

/-!
# Formal Verification of Universal Hybrid (`hybrid`) CS+CDS Primitives

Formalizes the CURRENT production `hybrid` contract primitives from
`src/lib/vault/composite-script.ts`:
1. **Both 12-byte Self-Pinning Preambles (`P2SH32` & `P2SH20`) + Cross-Format Disjointness**:
   - `P2SH32` (`02aa20c1aa01877e7ec0c788`):
     `[0xaa, 0x20] OP_ACTIVEBYTECODE OP_HASH256 [0x87] OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY`
   - `P2SH20` (`02a914c1a901877e7ec0c788`):
     `[0xa9, 0x14] OP_ACTIVEBYTECODE OP_HASH160 [0x87] OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY`
   - Proves exact soundness for both formats and proves cross-format disjointness
     (a `P2SH32` contract rejects `P2SH20` wrapping and vice versa).
2. **Canonical Universal Router Branch Guard (`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF`)**:
   - Proves the exact byte-vector fixed-point theorem `flag = encodeScriptNum flag.length ↔ flag = [] ∨ flag = [0x01]`.
   - Proves `[0x01]` is the UNIQUE truthy branch selector (entering Branch `<1>`) and `[]` is the
     UNIQUE falsy branch selector (entering Branch `<0>`), eliminating non-`MINIMALIF` malleability.
3. **Current `56 B` Universal `hybrid_prefix` + `800 B` Non-Malleable Zero Filler Check**:
   - `<0> <800> OP_NUM2BIN OP_EQUALVERIFY` forces exact `0x00^800`.
   - `56 B` `hybrid_prefix` enforces `pq_tag` dispatch (`compound_pk = secp_pk(33) || pq_tag(1) || pq_pk`),
     strict `0x40` 64-byte BCH Schnorr framing (`compound_sig = 0x40 || schnorr64 || pq_sig || ht`),
     strict non-empty `pq_sig` via `OP_SIZE OP_1SUB OP_DUP OP_VERIFY OP_SPLIT` (`pq_sig.length ≥ 1`,
     closing empty-`pq_sig` NULLFAIL smuggling), valid `OP_CHECKSIGVERIFY` + `OP_CHECKDATASIGVERIFY`,
     32-byte `mid`, and post-quantum sighash binding `SHA256(mid) = txSighash(ht)`.

All theorems are machine-checked in pure Lean 4 `Init` with zero `sorry` and zero custom axioms.
-/

namespace CashVM.Proofs.CsCdsBinding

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

private theorem step_split_nat {oracle : CryptoOracle} {fuel : Nat}
    {n : Nat} {x : Bytes} {rest alt : List Bytes} {fnTable : FnTable} {depth : Nat} {st' : VmState}
    (h : evalProgram oracle fuel [.opNum n, .opSplit]
           { stack := x :: rest, altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    n ≤ x.length ∧
    st' = { stack := x.drop n :: x.take n :: rest
          , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hnn : ¬ ((n : Int) < 0) := by omega
  have htoNat : (n : Int).toNat = n := rfl
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
    decode_encode_roundtrip, hnn, htoNat, decide_false, Bool.false_or] at h
  by_cases hgt : decide (n > x.length) = true
  · simp [hgt] at h
  · simp only [hgt, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at h
    have hle : n ≤ x.length := by
      have : ¬ (n > x.length) := by simpa using hgt
      omega
    exact ⟨hle, h.symm⟩

private theorem step_swap_eq_verify {oracle : CryptoOracle} {fuel : Nat}
    {a b expected : Bytes} {rest alt : List Bytes} {fnTable : FnTable} {depth : Nat} {st' : VmState}
    (h : evalProgram oracle fuel [.opSwap, .opPush expected, .opEqualVerify]
           { stack := a :: b :: rest, altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    b = expected ∧
    st' = { stack := a :: rest, altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple] at h
  by_cases heq : (b == expected) = true
  · simp only [heq, ↓reduceIte, Except.ok.injEq] at h
    exact ⟨beq_iff_eq.mp heq, h.symm⟩
  · simp [heq] at h

private theorem castToBool_encode_pos {n : Nat} (hn : n > 0) :
    castToBool (encodeScriptNum (n : Int)) = true := by
  cases h : castToBool (encodeScriptNum (n : Int)) with
  | true => rfl
  | false =>
    have h0 := (castToBool_eq_false_iff_decode_zero _).mp h
    rw [decode_encode_roundtrip] at h0
    omega

/-! ============================================================================
    PART 1: 12-BYTE SELF-PINNING PREAMBLES (`P2SH32` & `P2SH20`) + DISJOINTNESS
    ============================================================================ -/

/-- Exact 12-byte `P2SH32` self-pinning preamble (`02aa20c1aa01877e7ec0c788`). -/
def p2sh32SelfPinPreamble : Program :=
  [ .opPush [0xaa, 0x20]
  , .opActiveBytecode
  , .opHash256
  , .opPush [0x87]
  , .opCat
  , .opCat
  , .opInputIndex
  , .opUtxoBytecode
  , .opEqualVerify
  ]

/-- Exact 12-byte `P2SH20` self-pinning preamble (`02a914c1a901877e7ec0c788`). -/
def p2sh20SelfPinPreamble : Program :=
  [ .opPush [0xa9, 0x14]
  , .opActiveBytecode
  , .opHash160
  , .opPush [0x87]
  , .opCat
  , .opCat
  , .opInputIndex
  , .opUtxoBytecode
  , .opEqualVerify
  ]

/-- **Theorem 1a (`p2sh32_self_pin_sound`)**:
Passing the 12-byte `P2SH32` self-pinning preamble (`02aa20c1aa01877e7ec0c788`) is
equivalent to the spent UTXO locking script matching exact
`[0xaa, 0x20] ++ HASH256(activeBytecode) ++ [0x87]`, leaving `VmState` unchanged. -/
theorem p2sh32_self_pin_sound
    (oracle : CryptoOracle) (fuel : Nat) (st st' : VmState) :
    evalProgram oracle fuel p2sh32SelfPinPreamble st = .ok st' ↔
      oracle.utxoBytecode oracle.inputIndex =
        some ([0xaa, 0x20] ++ oracle.hash256Bytes oracle.activeBytecode ++ [0x87]) ∧
      st' = st := by
  have hnn : ¬ ((oracle.inputIndex : Int) < 0) := by omega
  have htoNat : (oracle.inputIndex : Int).toNat = oracle.inputIndex := rfl
  cases st with
  | mk stk alt tbl dep =>
    simp only [p2sh32SelfPinPreamble, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      decode_encode_roundtrip, hnn, htoNat, ↓reduceIte, List.append_assoc]
    cases hu : oracle.utxoBytecode oracle.inputIndex with
    | none => simp
    | some spk =>
      simp only
      by_cases hspk : (0xaa :: 0x20 :: (oracle.hash256Bytes oracle.activeBytecode ++ [0x87])) = spk
      · subst hspk
        simp [eq_comm]
      · have hne : spk ≠ 0xaa :: 0x20 :: (oracle.hash256Bytes oracle.activeBytecode ++ [0x87]) :=
          Ne.symm hspk
        simp [hspk, hne]

/-- **Theorem 1b (`p2sh20_self_pin_sound`)**:
Passing the 12-byte `P2SH20` self-pinning preamble (`02a914c1a901877e7ec0c788`) is
equivalent to the spent UTXO locking script matching exact
`[0xa9, 0x14] ++ HASH160(activeBytecode) ++ [0x87]`, leaving `VmState` unchanged. -/
theorem p2sh20_self_pin_sound
    (oracle : CryptoOracle) (fuel : Nat) (st st' : VmState) :
    evalProgram oracle fuel p2sh20SelfPinPreamble st = .ok st' ↔
      oracle.utxoBytecode oracle.inputIndex =
        some ([0xa9, 0x14] ++ oracle.hash160Bytes oracle.activeBytecode ++ [0x87]) ∧
      st' = st := by
  have hnn : ¬ ((oracle.inputIndex : Int) < 0) := by omega
  have htoNat : (oracle.inputIndex : Int).toNat = oracle.inputIndex := rfl
  cases st with
  | mk stk alt tbl dep =>
    simp only [p2sh20SelfPinPreamble, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      decode_encode_roundtrip, hnn, htoNat, ↓reduceIte, List.append_assoc]
    cases hu : oracle.utxoBytecode oracle.inputIndex with
    | none => simp
    | some spk =>
      simp only
      by_cases hspk : (0xa9 :: 0x14 :: (oracle.hash160Bytes oracle.activeBytecode ++ [0x87])) = spk
      · subst hspk
        simp [eq_comm]
      · have hne : spk ≠ 0xa9 :: 0x14 :: (oracle.hash160Bytes oracle.activeBytecode ++ [0x87]) :=
          Ne.symm hspk
        simp [hspk, hne]

/-- **Theorem 1c (`p2sh20_p2sh32_self_pin_disjoint`)**:
Cross-format disjointness: NO UTXO locking script (for ANY oracle, ANY hash output, ANY
`activeBytecode`) can simultaneously satisfy both `p2sh32SelfPinPreamble` and
`p2sh20SelfPinPreamble`. -/
theorem p2sh20_p2sh32_self_pin_disjoint
    (oracle : CryptoOracle) (fuel : Nat) (st st1 st2 : VmState)
    (h32 : evalProgram oracle fuel p2sh32SelfPinPreamble st = .ok st1)
    (h20 : evalProgram oracle fuel p2sh20SelfPinPreamble st = .ok st2) :
    False := by
  have ⟨hu32, _⟩ := (p2sh32_self_pin_sound oracle fuel st st1).mp h32
  have ⟨hu20, _⟩ := (p2sh20_self_pin_sound oracle fuel st st2).mp h20
  rw [hu32] at hu20
  simp only [Option.some.injEq, List.cons_append, List.cons.injEq] at hu20
  exact absurd hu20.1 (by decide)

/-- **Theorem 1d (`p2sh32_self_pin_rejects_p2sh20`)**:
A `P2SH20`-wrapped UTXO deterministically fails `p2sh32SelfPinPreamble` with
`.error .equalVerifyFailed`. -/
theorem p2sh32_self_pin_rejects_p2sh20
    (oracle : CryptoOracle) (fuel : Nat) (st : VmState) (h20 : Bytes)
    (hutxo : oracle.utxoBytecode oracle.inputIndex = some ([0xa9, 0x14] ++ h20 ++ [0x87])) :
    evalProgram oracle fuel p2sh32SelfPinPreamble st = .error .equalVerifyFailed := by
  have hnn : ¬ ((oracle.inputIndex : Int) < 0) := by omega
  have htoNat : (oracle.inputIndex : Int).toNat = oracle.inputIndex := rfl
  simp [p2sh32SelfPinPreamble, evalProgram_cons, evalOpcode, evalSimple,
    decode_encode_roundtrip, hnn, htoNat, hutxo]

/-- **Theorem 1e (`p2sh20_self_pin_rejects_p2sh32`)**:
A `P2SH32`-wrapped UTXO deterministically fails `p2sh20SelfPinPreamble` with
`.error .equalVerifyFailed`. -/
theorem p2sh20_self_pin_rejects_p2sh32
    (oracle : CryptoOracle) (fuel : Nat) (st : VmState) (h32 : Bytes)
    (hutxo : oracle.utxoBytecode oracle.inputIndex = some ([0xaa, 0x20] ++ h32 ++ [0x87])) :
    evalProgram oracle fuel p2sh20SelfPinPreamble st = .error .equalVerifyFailed := by
  have hnn : ¬ ((oracle.inputIndex : Int) < 0) := by omega
  have htoNat : (oracle.inputIndex : Int).toNat = oracle.inputIndex := rfl
  simp [p2sh20SelfPinPreamble, evalProgram_cons, evalOpcode, evalSimple,
    decode_encode_roundtrip, hnn, htoNat, hutxo]

/-! ============================================================================
    PART 2: CANONICAL UNIVERSAL ROUTER BRANCH GUARD (`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF`)
    ============================================================================ -/

/-- Exact 4-byte canonical branch guard in the 317 B Universal Hybrid + Q-Day Escape router
(`src/lib/vault/composite-script.ts`): `OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF`. -/
def universalRouterBranchGuard (hybridBranch escapeBranch : Program) : Program :=
  [ .opDup
  , .opSize
  , .opEqualVerify
  , .opIf hybridBranch escapeBranch
  ]

private theorem add_two_lt_pow256 (k : Nat) (hk : k ≥ 1) : k + 2 < 256 ^ k := by
  induction k with
  | zero => omega
  | succ m ih =>
    cases m with
    | zero => decide
    | succ m' =>
      have hprev : (m' + 1) + 2 < 256 ^ (m' + 1) := ih (by omega)
      have hpow : 256 ^ (m' + 2) = 256 ^ (m' + 1) * 256 := Nat.pow_succ 256 (m' + 1)
      omega

private theorem encodeScriptNum_nat_length_lt (n : Nat) (hn : n ≥ 2) :
    (encodeScriptNum (n : Int)).length < n := by
  have hne : (n : Int) ≠ 0 := by omega
  have hnotneg : ¬ ((n : Int) < 0) := by omega
  have habs : (n : Int).natAbs = n := rfl
  have hnz : n ≠ 0 := by omega
  obtain ⟨init, last, hraw, hlastPos⟩ := bytesLEOfNat_last_pos n hnz
  have hsplit : splitLast (bytesLEOfNat n) = some (init, last) :=
    (splitLast_eq_some_iff _ _ _).mpr hraw
  have hnat : natOfBytesLE init + 256 ^ init.length * last.toNat = n := by
    rw [← natOfBytesLE_append_singleton, ← hraw, natOfBytesLE_bytesLEOfNat]
  have hlenRaw : (bytesLEOfNat n).length = init.length + 1 := by
    rw [hraw]; simp
  unfold encodeScriptNum
  simp only [hne, ↓reduceIte, habs, hsplit, decide_eq_false hnotneg, Bool.false_eq_true]
  by_cases hhi : last.toNat ≥ 128
  · simp only [hhi, ↓reduceIte, List.length_append, List.length_singleton, hlenRaw]
    cases hinit : init.length with
    | zero =>
      rw [hinit] at hnat
      simp only [Nat.pow_zero, Nat.one_mul] at hnat
      omega
    | succ m =>
      have hlt := add_two_lt_pow256 (m + 1) (by omega)
      have hge : 256 ^ (m + 1) ≤ 256 ^ (m + 1) * last.toNat :=
        Nat.le_mul_of_pos_right _ hlastPos
      rw [hinit] at hnat
      omega
  · simp only [hhi, ↓reduceIte, hlenRaw]
    cases hinit : init.length with
    | zero => omega
    | succ m =>
      have hlt := add_two_lt_pow256 (m + 1) (by omega)
      have hge : 256 ^ (m + 1) ≤ 256 ^ (m + 1) * last.toNat :=
        Nat.le_mul_of_pos_right _ hlastPos
      rw [hinit] at hnat
      omega

private theorem encodeScriptNum_one : encodeScriptNum 1 = [0x01] := by
  have hb : bytesLEOfNat 1 = [0x01] := by
    unfold bytesLEOfNat
    simp only [Nat.one_ne_zero, ↓reduceDIte]
    unfold bytesLEOfNat
    simp
  unfold encodeScriptNum
  simp [hb, splitLast]

/-- **Theorem 2a (`bytes_eq_encode_length_iff`)**:
A byte string `flag` equals the minimal `ScriptNum` encoding of its own byte length
(`OP_DUP OP_SIZE OP_EQUALVERIFY`) IF AND ONLY IF `flag = []` or `flag = [0x01]`. -/
theorem bytes_eq_encode_length_iff (flag : Bytes) :
    flag = encodeScriptNum (flag.length : Int) ↔ flag = [] ∨ flag = [0x01] := by
  constructor
  · intro heq
    cases flag with
    | nil => exact Or.inl rfl
    | cons b rest =>
      cases rest with
      | nil =>
        have henc1 : encodeScriptNum (([b] : Bytes).length : Int) = [0x01] := encodeScriptNum_one
        rw [henc1] at heq
        exact Or.inr heq
      | cons b2 rest2 =>
        have hge2 : (b :: b2 :: rest2).length ≥ 2 := by simp
        have hlt := encodeScriptNum_nat_length_lt (b :: b2 :: rest2).length hge2
        have hlenEq := congrArg List.length heq
        omega
  · rintro (rfl | rfl)
    · rfl
    · exact encodeScriptNum_one.symm

/-- **Theorem 2b (`router_branch_guard_canonical`)**:
Under BCH consensus semantics (WITHOUT `SCRIPT_VERIFY_MINIMALIF`), passing
`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF` forces `flag = [0x01]` or `flag = []`. -/
theorem router_branch_guard_canonical
    (oracle : CryptoOracle) (fuel : Nat) (hybridBranch escapeBranch : Program)
    (st st' : VmState) (flag : Bytes) (rest : List Bytes)
    (hok : evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
             { st with stack := flag :: rest } = .ok st') :
    flag = [0x01] ∨ flag = [] := by
  have hsplit : universalRouterBranchGuard hybridBranch escapeBranch =
      [.opDup, .opSize, .opEqualVerify] ++ [.opIf hybridBranch escapeBranch] := rfl
  rw [hsplit] at hok
  obtain ⟨st1, h1, _⟩ := eval_append_ok hok
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple] at h1
  by_cases heq : (flag == encodeScriptNum (flag.length : Int)) = true
  · have hfix : flag = encodeScriptNum (flag.length : Int) := beq_iff_eq.mp heq
    rcases (bytes_eq_encode_length_iff flag).mp hfix with rfl | rfl
    · exact Or.inr rfl
    · exact Or.inl rfl
  · simp [heq] at h1

/-- **Theorem 2c (`router_branch_guard_hybrid_unique`)**:
`[0x01]` is the UNIQUE truthy branch selector entering Branch `<1>` (Hybrid CS+CDS). -/
theorem router_branch_guard_hybrid_unique
    (oracle : CryptoOracle) (fuel : Nat) (hybridBranch escapeBranch : Program)
    (st st' : VmState) (flag : Bytes) (rest : List Bytes)
    (hflag : castToBool flag = true)
    (hok : evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
             { st with stack := flag :: rest } = .ok st') :
    flag = [0x01] ∧
    st.controlDepth < maxControlDepth ∧
    ∃ stMid,
      evalProgram oracle fuel hybridBranch
        { st with stack := rest, controlDepth := st.controlDepth + 1 } = .ok stMid ∧
      st' = { stMid with controlDepth := st.controlDepth } := by
  have hcan := router_branch_guard_canonical oracle fuel hybridBranch escapeBranch st st' flag rest hok
  rcases hcan with rfl | rfl
  · by_cases hdepth : st.controlDepth < maxControlDepth
    · have hnotge : ¬ (st.controlDepth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
      have henc1 : encodeScriptNum (([0x01] : Bytes).length : Int) = [0x01] := encodeScriptNum_one
      simp only [universalRouterBranchGuard, evalProgram_cons, evalProgram_nil, evalOpcode,
        evalSimple, henc1, beq_self_eq_true, ↓reduceIte, hnotge, hflag] at hok
      cases hb : evalProgram oracle fuel hybridBranch
          { st with stack := rest, controlDepth := st.controlDepth + 1 } with
      | error e => rw [hb] at hok; cases hok
      | ok stMid =>
        rw [hb] at hok
        simp only [Except.ok.injEq] at hok
        exact ⟨rfl, hdepth, stMid, rfl, hok.symm⟩
    · have hge : st.controlDepth ≥ maxControlDepth := Nat.le_of_not_lt hdepth
      simp [universalRouterBranchGuard, evalProgram_cons, evalOpcode, evalSimple,
        encodeScriptNum_one, hge] at hok
  · simp [castToBool] at hflag

/-- **Theorem 2d (`router_branch_guard_escape_unique`)**:
`[]` (`OP_0`) is the UNIQUE falsy branch selector entering Branch `<0>` (Q-Day Escape). -/
theorem router_branch_guard_escape_unique
    (oracle : CryptoOracle) (fuel : Nat) (hybridBranch escapeBranch : Program)
    (st st' : VmState) (flag : Bytes) (rest : List Bytes)
    (hflag : castToBool flag = false)
    (hok : evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
             { st with stack := flag :: rest } = .ok st') :
    flag = [] ∧
    st.controlDepth < maxControlDepth ∧
    ∃ stMid,
      evalProgram oracle fuel escapeBranch
        { st with stack := rest, controlDepth := st.controlDepth + 1 } = .ok stMid ∧
      st' = { stMid with controlDepth := st.controlDepth } := by
  have hcan := router_branch_guard_canonical oracle fuel hybridBranch escapeBranch st st' flag rest hok
  rcases hcan with rfl | rfl
  · simp [castToBool] at hflag
  · by_cases hdepth : st.controlDepth < maxControlDepth
    · have hnotge : ¬ (st.controlDepth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
      have henc0 : encodeScriptNum (([] : Bytes).length : Int) = [] := rfl
      simp only [universalRouterBranchGuard, evalProgram_cons, evalProgram_nil, evalOpcode,
        evalSimple, henc0, beq_self_eq_true, ↓reduceIte, hnotge, castToBool, Bool.false_eq_true] at hok
      cases hb : evalProgram oracle fuel escapeBranch
          { st with stack := rest, controlDepth := st.controlDepth + 1 } with
      | error e => rw [hb] at hok; cases hok
      | ok stMid =>
        rw [hb] at hok
        simp only [Except.ok.injEq] at hok
        exact ⟨rfl, hdepth, stMid, rfl, hok.symm⟩
    · have hge : st.controlDepth ≥ maxControlDepth := Nat.le_of_not_lt hdepth
      simp [universalRouterBranchGuard, evalProgram_cons, evalOpcode, evalSimple,
        encodeScriptNum, hge] at hok

/-- **Theorem 2e (`router_branch_guard_rejects_malleable_flags`)**:
Every non-canonical branch flag (`[0x02]`, `[0x81]`, `[0x00]`, `[0x80]`, `[0x00, 0x00]`,
`[0x01, 0x00]`) deterministically aborts with `.error .equalVerifyFailed` under
`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF`, eliminating non-`MINIMALIF` malleability. -/
theorem router_branch_guard_rejects_malleable_flags
    (oracle : CryptoOracle) (fuel : Nat) (hybridBranch escapeBranch : Program)
    (st : VmState) (rest : List Bytes) :
    evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
      { st with stack := [0x02] :: rest } = .error .equalVerifyFailed ∧
    evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
      { st with stack := [0x81] :: rest } = .error .equalVerifyFailed ∧
    evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
      { st with stack := [0x00] :: rest } = .error .equalVerifyFailed ∧
    evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
      { st with stack := [0x80] :: rest } = .error .equalVerifyFailed ∧
    evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
      { st with stack := [0x00, 0x00] :: rest } = .error .equalVerifyFailed ∧
    evalProgram oracle fuel (universalRouterBranchGuard hybridBranch escapeBranch)
      { st with stack := [0x01, 0x00] :: rest } = .error .equalVerifyFailed := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [universalRouterBranchGuard, evalProgram_cons, evalOpcode, evalSimple, encodeScriptNum,
      bytesLEOfNat, splitLast]

/-! ============================================================================
    PART 3: `800 B` ZERO-FILLER CHECK & `56 B` UNIVERSAL `hybrid_prefix` CS+CDS
    ============================================================================ -/

/-- Exact 6-byte non-malleable `800 B` zero-filler check (`composite-script.ts:640-644`). -/
def filler800Check : Program :=
  [ .op0, .opNum 800, .opNum2Bin, .opEqualVerify ]

/-- Exact `56 B` Universal CHIP-2026-06 `hybrid_prefix` (`composite-script.ts:812-830`).
Entry stack (top -> bottom): `pqTag :: compoundPk :: mid :: compoundSig :: rest`.
Exit stack:
- Non-empty `compoundSig`: `pqPk :: SHA256(mid) :: pqSig :: rest` (with `pqSig.length ≥ 1`, `alt` restored).
- Empty `compoundSig = []`: `compoundPk :: mid :: [] :: rest` (`alt` restored). -/
def hybridPrefix56 : Program :=
  [ .opToAltStack
  , .opRot
  , .opSize
  , .opIf
      [ .opSwap, .opNum 33, .opSplit, .opNum 1, .opSplit
      , .opSwap, .opFromAltStack, .opEqualVerify, .opToAltStack
      , .opSwap, .opNum 1, .opSplit, .opSwap, .opPush [0x40], .opEqualVerify
      , .opNum 64, .opSplit, .opSize, .op1Sub, .opDup, .opVerify, .opSplit
      , .opSwap, .opToAltStack
      , .opOver, .opSwap, .opCat, .opNum 2, .opPick, .opCheckSigVerify
      , .opNum 2, .opPick, .opSize, .opNum 32, .opNumEqualVerify
      , .opNum 2, .opRoll, .opCheckDataSigVerify
      , .opSha256, .opFromAltStack, .opSwap, .opFromAltStack
      ]
      [ .opFromAltStack, .opDrop, .opRot, .opRot ]
  ]

/-- Current `hybrid` Branch `<1>` CS+CDS prefix combining the `800 B` zero-filler check,
compound public key `HASH256` commitment check, 1-byte `pq_tag` push, and `56 B` `hybrid_prefix`. -/
def hybridBranch1Prefix (pkHash : Bytes) (pqTag : UInt8) : Program :=
  filler800Check ++
  [ .opDup, .opHash256, .opPush pkHash, .opEqualVerify
  , .opPush [pqTag]
  ] ++ hybridPrefix56

/-- **Theorem 3a (`filler800_check_sound`)**:
Passing `<0> <800> OP_NUM2BIN OP_EQUALVERIFY` forces `filler = List.replicate 800 0x00`
and cleanly pops `filler` without disturbing any other VM state. -/
theorem filler800_check_sound
    (oracle : CryptoOracle) (fuel : Nat) (filler : Bytes) (rest alt : List Bytes)
    (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hok : evalProgram oracle fuel filler800Check
            { stack := filler :: rest, altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    filler = List.replicate 800 0x00 ∧
    st' = { stack := rest, altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hnum : num2bin [] (800 : Int).toNat = some (List.replicate 800 0x00) := num2bin_zero 800
  have hdec : decodeScriptNum (encodeScriptNum 800) = 800 := decode_encode_roundtrip 800
  have hnn : ¬ ((800 : Int) < 0) := by decide
  generalize hz : List.replicate 800 (0x00 : UInt8) = z800 at hnum ⊢
  simp only [filler800Check, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    Opcode.op0, Opcode.opNum, hdec, hnn, ↓reduceIte, hnum] at hok
  by_cases heq : (filler == z800) = true
  · simp only [heq, ↓reduceIte, Except.ok.injEq] at hok
    exact ⟨beq_iff_eq.mp heq, hok.symm⟩
  · simp [heq] at hok

/-- **Theorem 3b (`hybrid_prefix_empty_passthrough`)**:
When `compoundSig = []`, the `56 B` `hybrid_prefix` skips Schnorr/CDS checks, drops `pqTag`,
restores `alt`, and cleanly hands `compoundPk :: mid :: [] :: rest` to the PQ CDS verifier. -/
theorem hybrid_prefix_empty_passthrough
    (oracle : CryptoOracle) (fuel : Nat) (pqTag compoundPk mid : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hdepth : depth < maxControlDepth) :
    evalProgram oracle fuel hybridPrefix56
      { stack := pqTag :: compoundPk :: mid :: ([] : Bytes) :: rest
      , altstack := alt, fnTable := fnTable, controlDepth := depth } =
    .ok { stack := compoundPk :: mid :: ([] : Bytes) :: rest
        , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  simp [hybridPrefix56, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    hnotge, encodeScriptNum, castToBool]

private theorem step_prefix56_parse_pk
    (oracle : CryptoOracle) (fuel : Nat) (compoundSig compoundPk mid pqTag : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hok : evalProgram oracle fuel
            [ .opSwap, .opNum 33, .opSplit, .opNum 1, .opSplit
            , .opSwap, .opFromAltStack, .opEqualVerify, .opToAltStack ]
            { stack := compoundSig :: compoundPk :: mid :: rest
            , altstack := pqTag :: alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    ∃ secpPk pqPk : Bytes,
      secpPk.length = 33 ∧
      pqTag.length = 1 ∧
      compoundPk = secpPk ++ pqTag ++ pqPk ∧
      st' = { stack := secpPk :: compoundSig :: mid :: rest
            , altstack := pqPk :: alt, fnTable := fnTable, controlDepth := depth } := by
  have hsplit :
      ([ .opSwap, .opNum 33, .opSplit, .opNum 1, .opSplit
       , .opSwap, .opFromAltStack, .opEqualVerify, .opToAltStack ] : Program) =
      [.opSwap] ++ ([.opNum 33, .opSplit] ++ ([.opNum 1, .opSplit] ++
      [.opSwap, .opFromAltStack, .opEqualVerify, .opToAltStack])) := rfl
  rw [hsplit] at hok
  obtain ⟨st1, h1, hok⟩ := eval_append_ok hok
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Except.ok.injEq] at h1
  subst h1
  obtain ⟨st2, h2, hok⟩ := eval_append_ok hok
  obtain ⟨h33, hst2⟩ := step_split_nat h2
  subst hst2
  obtain ⟨st3, h3, h4⟩ := eval_append_ok hok
  obtain ⟨h1len, hst3⟩ := step_split_nat h3
  subst hst3
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple] at h4
  by_cases heq : ((compoundPk.drop 33).take 1 == pqTag) = true
  · simp only [heq, ↓reduceIte, Except.ok.injEq] at h4
    have htag : (compoundPk.drop 33).take 1 = pqTag := beq_iff_eq.mp heq
    refine ⟨compoundPk.take 33, (compoundPk.drop 33).drop 1, ?_, ?_, ?_, h4.symm⟩
    · simp [List.length_take, Nat.min_eq_left h33]
    · rw [← htag, List.length_take]; exact Nat.min_eq_left h1len
    · calc
        compoundPk = compoundPk.take 33 ++ compoundPk.drop 33 :=
          (List.take_append_drop 33 compoundPk).symm
        _ = compoundPk.take 33 ++ ((compoundPk.drop 33).take 1 ++ (compoundPk.drop 33).drop 1) := by
          rw [List.take_append_drop 1 (compoundPk.drop 33)]
        _ = compoundPk.take 33 ++ pqTag ++ (compoundPk.drop 33).drop 1 := by
          rw [htag, List.append_assoc]
  · simp [heq] at h4

private theorem step_prefix56_split_pq_ht
    (oracle : CryptoOracle) (fuel : Nat) (pqAndHt schnorr64 secpPk mid : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hok : evalProgram oracle fuel
            [ .opSize, .op1Sub, .opDup, .opVerify, .opSplit ]
            { stack := pqAndHt :: schnorr64 :: secpPk :: mid :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    pqAndHt.length ≥ 2 ∧
    st' = { stack := pqAndHt.drop (pqAndHt.length - 1) :: pqAndHt.take (pqAndHt.length - 1) ::
                     schnorr64 :: secpPk :: mid :: rest
          , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    decode_encode_roundtrip] at hok
  by_cases hbool : castToBool (encodeScriptNum ((pqAndHt.length : Int) - 1)) = true
  · simp only [hbool, ↓reduceIte, decode_encode_roundtrip] at hok
    have hne1 : pqAndHt.length ≠ 1 := by
      intro h1
      rw [h1] at hbool
      simp [encodeScriptNum, castToBool] at hbool
    by_cases hneg : ((pqAndHt.length : Int) - 1) < 0
    · simp [hneg] at hok
    · have hge2 : pqAndHt.length ≥ 2 := by omega
      have htoNat : ((pqAndHt.length : Int) - 1).toNat = pqAndHt.length - 1 := by omega
      have hnotgt : ¬ (pqAndHt.length - 1 > pqAndHt.length) := by omega
      simp only [hneg, decide_false, Bool.false_or, htoNat, hnotgt, Bool.false_eq_true,
        ↓reduceIte, Except.ok.injEq] at hok
      exact ⟨hge2, hok.symm⟩
  · simp [hbool] at hok

private theorem step_prefix56_parse_sig
    (oracle : CryptoOracle) (fuel : Nat) (secpPk compoundSig mid : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hok : evalProgram oracle fuel
            [ .opSwap, .opNum 1, .opSplit, .opSwap, .opPush [0x40], .opEqualVerify
            , .opNum 64, .opSplit, .opSize, .op1Sub, .opDup, .opVerify, .opSplit
            , .opSwap, .opToAltStack ]
            { stack := secpPk :: compoundSig :: mid :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    ∃ schnorr64 pqSig ht : Bytes,
      schnorr64.length = 64 ∧
      pqSig.length ≥ 1 ∧
      ht.length = 1 ∧
      compoundSig = [0x40] ++ schnorr64 ++ pqSig ++ ht ∧
      st' = { stack := ht :: schnorr64 :: secpPk :: mid :: rest
            , altstack := pqSig :: alt, fnTable := fnTable, controlDepth := depth } := by
  have hsplit :
      ([ .opSwap, .opNum 1, .opSplit, .opSwap, .opPush [0x40], .opEqualVerify
       , .opNum 64, .opSplit, .opSize, .op1Sub, .opDup, .opVerify, .opSplit
       , .opSwap, .opToAltStack ] : Program) =
      [.opSwap] ++ ([.opNum 1, .opSplit] ++ ([.opSwap, .opPush [0x40], .opEqualVerify] ++
      ([.opNum 64, .opSplit] ++ ([.opSize, .op1Sub, .opDup, .opVerify, .opSplit] ++
      [.opSwap, .opToAltStack])))) := rfl
  rw [hsplit] at hok
  obtain ⟨st1, h1, hok⟩ := eval_append_ok hok
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Except.ok.injEq] at h1
  subst h1
  obtain ⟨st2, h2, hok⟩ := eval_append_ok hok
  obtain ⟨_, hst2⟩ := step_split_nat h2
  subst hst2
  obtain ⟨st3, h3, hok⟩ := eval_append_ok hok
  obtain ⟨hhdr, hst3⟩ := step_swap_eq_verify h3
  subst hst3
  obtain ⟨st4, h4, hok⟩ := eval_append_ok hok
  obtain ⟨h64, hst4⟩ := step_split_nat h4
  subst hst4
  obtain ⟨st5, h5, h6⟩ := eval_append_ok hok
  obtain ⟨hge2, hst5⟩ := step_prefix56_split_pq_ht oracle fuel ((compoundSig.drop 1).drop 64)
    ((compoundSig.drop 1).take 64) secpPk mid rest alt fnTable depth st5 h5
  subst hst5
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Except.ok.injEq] at h6
  let sigRest := compoundSig.drop 1
  let pqAndHt := sigRest.drop 64
  refine ⟨sigRest.take 64, pqAndHt.take (pqAndHt.length - 1), pqAndHt.drop (pqAndHt.length - 1),
    ?_, ?_, ?_, ?_, h6.symm⟩
  · simp only [sigRest, List.length_take]; exact Nat.min_eq_left h64
  · rw [List.length_take]
    have hge2' : pqAndHt.length ≥ 2 := hge2
    omega
  · rw [List.length_drop]
    have hge2' : pqAndHt.length ≥ 2 := hge2
    omega
  · calc
      compoundSig = compoundSig.take 1 ++ sigRest := (List.take_append_drop 1 compoundSig).symm
      _ = [0x40] ++ (sigRest.take 64 ++ pqAndHt) := by
        rw [hhdr, List.take_append_drop 64 sigRest]
      _ = [0x40] ++ (sigRest.take 64 ++
            (pqAndHt.take (pqAndHt.length - 1) ++ pqAndHt.drop (pqAndHt.length - 1))) := by
        rw [List.take_append_drop (pqAndHt.length - 1) pqAndHt]
      _ = [0x40] ++ sigRest.take 64 ++ pqAndHt.take (pqAndHt.length - 1) ++
            pqAndHt.drop (pqAndHt.length - 1) := by
        simp [List.append_assoc]

private theorem step_prefix56_cs_cds
    (oracle : CryptoOracle) (fuel : Nat) (ht schnorr64 secpPk mid pqSig pqPk : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hok : evalProgram oracle fuel
            [ .opOver, .opSwap, .opCat, .opNum 2, .opPick, .opCheckSigVerify
            , .opNum 2, .opPick, .opSize, .opNum 32, .opNumEqualVerify
            , .opNum 2, .opRoll, .opCheckDataSigVerify
            , .opSha256, .opFromAltStack, .opSwap, .opFromAltStack ]
            { stack := ht :: schnorr64 :: secpPk :: mid :: rest
            , altstack := pqSig :: pqPk :: alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    mid.length = 32 ∧
    oracle.checkSigBytes (schnorr64 ++ ht) secpPk = true ∧
    oracle.checkDataSigBytes schnorr64 mid secpPk = true ∧
    st' = { stack := pqPk :: oracle.sha256Bytes mid :: pqSig :: rest
          , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hdec2 : decodeScriptNum (encodeScriptNum 2) = 2 := decode_encode_roundtrip 2
  have h2nn : ¬ ((2 : Int) < 0) := by decide
  have h2toNat : (2 : Int).toNat = 2 := rfl
  have hsplit :
      ([ .opOver, .opSwap, .opCat, .opNum 2, .opPick, .opCheckSigVerify
       , .opNum 2, .opPick, .opSize, .opNum 32, .opNumEqualVerify
       , .opNum 2, .opRoll, .opCheckDataSigVerify
       , .opSha256, .opFromAltStack, .opSwap, .opFromAltStack ] : Program) =
      [.opOver, .opSwap, .opCat, .opNum 2, .opPick, .opCheckSigVerify] ++
      ([.opNum 2, .opPick] ++ ([.opSize, .opNum 32, .opNumEqualVerify] ++
      [.opNum 2, .opRoll, .opCheckDataSigVerify, .opSha256, .opFromAltStack, .opSwap, .opFromAltStack])) := rfl
  rw [hsplit] at hok
  obtain ⟨st1, h1, hok⟩ := eval_append_ok hok
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
    hdec2, h2nn, h2toNat, ↓reduceIte, List.getElem?_cons_succ, List.getElem?_cons_zero] at h1
  have hcs_ok : oracle.checkSigBytes (schnorr64 ++ ht) secpPk = true ∧
      st1 = { stack := schnorr64 :: secpPk :: mid :: rest
            , altstack := pqSig :: pqPk :: alt, fnTable := fnTable, controlDepth := depth } := by
    by_cases hcs : oracle.checkSigBytes (schnorr64 ++ ht) secpPk = true
    · simp only [hcs, ↓reduceIte, Except.ok.injEq] at h1
      exact ⟨hcs, h1.symm⟩
    · simp [hcs] at h1
  obtain ⟨hcs, hst1⟩ := hcs_ok
  subst hst1
  obtain ⟨st2, h2, hok⟩ := eval_append_ok hok
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
    hdec2, h2nn, h2toNat, ↓reduceIte, List.getElem?_cons_succ, List.getElem?_cons_zero,
    Except.ok.injEq] at h2
  subst h2
  obtain ⟨st3, h3, h4⟩ := eval_append_ok hok
  obtain ⟨hmidLen, hst3⟩ := step_size_check h3
  subst hst3
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, Opcode.opNum,
    hdec2, h2nn, h2toNat, ↓reduceIte, removeAt] at h4
  by_cases hcds : oracle.checkDataSigBytes schnorr64 mid secpPk = true
  · simp only [hcds, ↓reduceIte, Except.ok.injEq] at h4
    exact ⟨hmidLen, hcs, hcds, h4.symm⟩
  · simp [hcds] at h4

/-- **Theorem 3c (`hybrid_prefix_nonempty_sound`)**:
Passing the `56 B` universal `hybrid_prefix` with ANY non-empty `compoundSig` guarantees EVERY
scheme-agnostic CHIP-2026-06 framing & CS+CDS invariant:
1. `pqTag.length = 1` and `compoundPk = secpPk(33) ++ pqTag ++ pqPk`
2. `compoundSig = [0x40] ++ schnorr64(64) ++ pqSig ++ ht(1)` with `pqSig.length ≥ 1` (non-empty!)
3. `mid.length = 32`
4. Valid `OP_CHECKSIGVERIFY` over `schnorr64 ++ ht` and `OP_CHECKDATASIGVERIFY` over `mid`
5. Clean handoff stack `pqPk :: oracle.sha256Bytes mid :: pqSig :: rest` with `alt` restored! -/
theorem hybrid_prefix_nonempty_sound
    (oracle : CryptoOracle) (fuel : Nat) (pqTag compoundPk mid compoundSig : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hnonempty : compoundSig.length > 0)
    (hok : evalProgram oracle fuel hybridPrefix56
            { stack := pqTag :: compoundPk :: mid :: compoundSig :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    mid.length = 32 ∧
    pqTag.length = 1 ∧
    ∃ secpPk pqPk schnorr64 pqSig ht : Bytes,
      secpPk.length = 33 ∧
      compoundPk = secpPk ++ pqTag ++ pqPk ∧
      schnorr64.length = 64 ∧
      pqSig.length ≥ 1 ∧
      ht.length = 1 ∧
      compoundSig = [0x40] ++ schnorr64 ++ pqSig ++ ht ∧
      oracle.checkSigBytes (schnorr64 ++ ht) secpPk = true ∧
      oracle.checkDataSigBytes schnorr64 mid secpPk = true ∧
      st' = { stack := pqPk :: oracle.sha256Bytes mid :: pqSig :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hbool : castToBool (encodeScriptNum (compoundSig.length : Int)) = true :=
    castToBool_encode_pos hnonempty
  by_cases hdepth : depth < maxControlDepth
  · have hnotge : ¬ (depth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
    let pPk : Program :=
      [ .opSwap, .opNum 33, .opSplit, .opNum 1, .opSplit
      , .opSwap, .opFromAltStack, .opEqualVerify, .opToAltStack ]
    let pSig : Program :=
      [ .opSwap, .opNum 1, .opSplit, .opSwap, .opPush [0x40], .opEqualVerify
      , .opNum 64, .opSplit, .opSize, .op1Sub, .opDup, .opVerify, .opSplit
      , .opSwap, .opToAltStack ]
    let pCs : Program :=
      [ .opOver, .opSwap, .opCat, .opNum 2, .opPick, .opCheckSigVerify
      , .opNum 2, .opPick, .opSize, .opNum 32, .opNumEqualVerify
      , .opNum 2, .opRoll, .opCheckDataSigVerify
      , .opSha256, .opFromAltStack, .opSwap, .opFromAltStack ]
    have hbodyEq :
        ([ .opSwap, .opNum 33, .opSplit, .opNum 1, .opSplit
         , .opSwap, .opFromAltStack, .opEqualVerify, .opToAltStack
         , .opSwap, .opNum 1, .opSplit, .opSwap, .opPush [0x40], .opEqualVerify
         , .opNum 64, .opSplit, .opSize, .op1Sub, .opDup, .opVerify, .opSplit
         , .opSwap, .opToAltStack
         , .opOver, .opSwap, .opCat, .opNum 2, .opPick, .opCheckSigVerify
         , .opNum 2, .opPick, .opSize, .opNum 32, .opNumEqualVerify
         , .opNum 2, .opRoll, .opCheckDataSigVerify
         , .opSha256, .opFromAltStack, .opSwap, .opFromAltStack ] : Program) =
        pPk ++ (pSig ++ pCs) := rfl
    simp only [hybridPrefix56, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      hnotge, ↓reduceIte, hbool, hbodyEq] at hok
    cases htb : evalProgram oracle fuel (pPk ++ (pSig ++ pCs))
        { stack := compoundSig :: compoundPk :: mid :: rest
        , altstack := pqTag :: alt, fnTable := fnTable, controlDepth := depth + 1 } with
    | error e => rw [htb] at hok; cases hok
    | ok stBody =>
      rw [htb] at hok
      simp only [Except.ok.injEq] at hok
      obtain ⟨st1, h1, htb2⟩ := eval_append_ok htb
      obtain ⟨secpPk, pqPk, hsecpLen, htagLen, hcpk, hst1⟩ :=
        step_prefix56_parse_pk oracle fuel compoundSig compoundPk mid pqTag rest alt fnTable (depth + 1) st1 h1
      subst hst1
      obtain ⟨st2, h2, h3⟩ := eval_append_ok htb2
      obtain ⟨schnorr64, pqSig, ht, hsLen, hpqPos, hhtLen, hcsig, hst2⟩ :=
        step_prefix56_parse_sig oracle fuel secpPk compoundSig mid rest (pqPk :: alt) fnTable (depth + 1) st2 h2
      subst hst2
      obtain ⟨hmidLen, hcs, hcds, hstBody⟩ :=
        step_prefix56_cs_cds oracle fuel ht schnorr64 secpPk mid pqSig pqPk rest alt fnTable (depth + 1) stBody h3
      subst hstBody
      exact ⟨hmidLen, htagLen, secpPk, pqPk, schnorr64, pqSig, ht,
        hsecpLen, hcpk, hsLen, hpqPos, hhtLen, hcsig, hcs, hcds, hok.symm⟩
  · have hge : depth ≥ maxControlDepth := Nat.le_of_not_lt hdepth
    simp [hybridPrefix56, evalProgram_cons, evalOpcode, evalSimple, hge] at hok

/-- **Theorem 3d (`hybrid_branch1_prefix_sound`)**:
Passing `hybridBranch1Prefix` (800 B filler + `HASH256(compound_pk) = pk_hash` + `pq_tag` +
`56 B` `hybrid_prefix`) with non-empty `compoundSig` guarantees exact `0x00^800` filler,
exact `HASH256` pubkey commitment, exact framing, non-empty `pqSig`, valid CS+CDS, and
exact clean handoff to the PQ CDS verifier. -/
theorem hybrid_branch1_prefix_sound
    (oracle : CryptoOracle) (fuel : Nat) (pkHash : Bytes) (pqTag : UInt8)
    (filler compoundPk mid compoundSig : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hnonempty : compoundSig.length > 0)
    (hok : evalProgram oracle fuel (hybridBranch1Prefix pkHash pqTag)
            { stack := filler :: compoundPk :: mid :: compoundSig :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    filler = List.replicate 800 0x00 ∧
    oracle.hash256Bytes compoundPk = pkHash ∧
    mid.length = 32 ∧
    ∃ secpPk pqPk schnorr64 pqSig ht : Bytes,
      secpPk.length = 33 ∧
      compoundPk = secpPk ++ [pqTag] ++ pqPk ∧
      schnorr64.length = 64 ∧
      pqSig.length ≥ 1 ∧
      ht.length = 1 ∧
      compoundSig = [0x40] ++ schnorr64 ++ pqSig ++ ht ∧
      oracle.checkSigBytes (schnorr64 ++ ht) secpPk = true ∧
      oracle.checkDataSigBytes schnorr64 mid secpPk = true ∧
      st' = { stack := pqPk :: oracle.sha256Bytes mid :: pqSig :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
  have hsplit : hybridBranch1Prefix pkHash pqTag =
      filler800Check ++
      ([.opDup, .opHash256, .opPush pkHash, .opEqualVerify, .opPush [pqTag]] ++ hybridPrefix56) := by
    simp [hybridBranch1Prefix, List.append_assoc]
  rw [hsplit] at hok
  obtain ⟨st1, h1, hok⟩ := eval_append_ok hok
  obtain ⟨hfiller, hst1⟩ :=
    filler800_check_sound oracle fuel filler (compoundPk :: mid :: compoundSig :: rest) alt fnTable depth st1 h1
  subst hst1
  obtain ⟨st2, h2, h3⟩ := eval_append_ok hok
  simp only [evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple] at h2
  have hcommit : oracle.hash256Bytes compoundPk = pkHash ∧
      st2 = { stack := [pqTag] :: compoundPk :: mid :: compoundSig :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } := by
    by_cases hh : (oracle.hash256Bytes compoundPk == pkHash) = true
    · simp only [hh, ↓reduceIte, Except.ok.injEq] at h2
      exact ⟨beq_iff_eq.mp hh, h2.symm⟩
    · simp [hh] at h2
  obtain ⟨hhash, hst2⟩ := hcommit
  subst hst2
  obtain ⟨hmidLen, _, secpPk, pqPk, schnorr64, pqSig, ht,
    hsecpLen, hcpk, hsLen, hpqPos, hhtLen, hcsig, hcs, hcds, hst'⟩ :=
    hybrid_prefix_nonempty_sound oracle fuel [pqTag] compoundPk mid compoundSig rest alt fnTable depth st' hnonempty h3
  exact ⟨hfiller, hhash, hmidLen, secpPk, pqPk, schnorr64, pqSig, ht,
    hsecpLen, hcpk, hsLen, hpqPos, hhtLen, hcsig, hcs, hcds, hst'⟩

/-- **Theorem 3e (`cscds_pq_sighash_binding`)**:
Post-quantum sighash binding under CS+CDS for the current `56 B` universal `hybrid_prefix`:
even if a CRQC adversary recovers `secp_sk`, strict 64-byte BCH Schnorr (`0x40`) binds
`SHA256(mid) = txSighash(ht)`, forcing the PQ verifier to receive the exact transaction
sighash `txSighash(ht)` alongside a guaranteed non-empty `pqSig` (`pqSig.length ≥ 1`)! -/
theorem cscds_pq_sighash_binding
    (oracle : CryptoOracle) (txSighash : Bytes → Bytes)
    (hbind : ∀ (sig64 ht mid pk : Bytes),
      sig64.length = 64 →
      ht.length = 1 →
      oracle.checkSigBytes (sig64 ++ ht) pk = true →
      oracle.checkDataSigBytes sig64 mid pk = true →
      oracle.sha256Bytes mid = txSighash ht)
    (fuel : Nat) (pkHash : Bytes) (pqTag : UInt8)
    (filler compoundPk mid compoundSig : Bytes)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat) (st' : VmState)
    (hnonempty : compoundSig.length > 0)
    (hok : evalProgram oracle fuel (hybridBranch1Prefix pkHash pqTag)
            { stack := filler :: compoundPk :: mid :: compoundSig :: rest
            , altstack := alt, fnTable := fnTable, controlDepth := depth } = .ok st') :
    filler = List.replicate 800 0x00 ∧
    oracle.hash256Bytes compoundPk = pkHash ∧
    ∃ secpPk pqPk schnorr64 pqSig ht : Bytes,
      compoundPk = secpPk ++ [pqTag] ++ pqPk ∧
      compoundSig = [0x40] ++ schnorr64 ++ pqSig ++ ht ∧
      pqSig.length ≥ 1 ∧
      oracle.sha256Bytes mid = txSighash ht ∧
      st'.stack = pqPk :: txSighash ht :: pqSig :: rest := by
  obtain ⟨hfiller, hhash, _, secpPk, pqPk, schnorr64, pqSig, ht,
    _, hcpk, hsLen, hpqPos, hhtLen, hcsig, hcs, hcds, hst'⟩ :=
    hybrid_branch1_prefix_sound oracle fuel pkHash pqTag filler compoundPk mid compoundSig rest alt fnTable depth st' hnonempty hok
  have htx := hbind schnorr64 ht mid secpPk hsLen hhtLen hcs hcds
  refine ⟨hfiller, hhash, secpPk, pqPk, schnorr64, pqSig, ht, hcpk, hcsig, hpqPos, htx, ?_⟩
  rw [hst', htx]

end CashVM.Proofs.CsCdsBinding
