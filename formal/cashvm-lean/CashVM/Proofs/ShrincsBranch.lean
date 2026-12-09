import CashVM.Semantics

/-!
# Formal Verification of `shrincs-dual` Consensus Branch-Guard Gadget

Verifies the exact `shrincs-dual` branch-selection guard in `src/lib/vault/composite-script.ts`:
```
OP_DUP OP_IF
  OP_1 OP_EQUALVERIFY
  <fastPath: secp256k1 CS+CDS + LMS-256 H5>
OP_ELSE
  OP_0 OP_EQUALVERIFY
  <fallbackPath: Pattern 3A MAST lazy-loaded Universal Hybrid SLH-DSA-128s>
OP_ENDIF
```
under **BCH consensus semantics (WITHOUT `SCRIPT_VERIFY_MINIMALIF`)**.

Proves three core theorems (zero `sorry`):
1. `shrincs_fast_branch_unique`: The fast LMS branch succeeds ONLY IF `flag = [0x01]`.
2. `shrincs_fallback_branch_unique`: The MAST SLH-DSA fallback branch succeeds ONLY IF `flag = []`.
3. `shrincs_bare_if_malleable`: Concrete counterexample proving that WITHOUT `OP_1 OP_EQUALVERIFY`,
   a non-canonical flag `[0x02]` enters the true branch in BCH consensus (enabling third-party
   TXID malleability before confirmation).
-/

namespace CashVM.Proofs.ShrincsBranch

/-- Exact `shrincs-dual` consensus-hardened branch-guard gadget from `composite-script.ts`. -/
def shrincsBranchGadget (fastPath fallbackPath : Program) : Program :=
  [ .opDup
  , .opIf
      ([.op1, .opEqualVerify] ++ fastPath)
      ([.op0, .opEqualVerify] ++ fallbackPath)
  ]

/-- Unguarded (bare) `OP_IF / OP_ELSE / OP_ENDIF` branch selection without canonical flag checks. -/
def shrincsBareIfGadget (fastPath fallbackPath : Program) : Program :=
  [ .opIf fastPath fallbackPath ]

/-- Helper: stepping through `shrincsBranchGadget` when `castToBool flag = true`. -/
private theorem eval_shrincs_true_branch
    (oracle : CryptoOracle) (fuel : Nat) (fastPath fallbackPath : Program)
    (st : VmState) (flag : Bytes) (rest : List Bytes)
    (hflag : castToBool flag = true)
    (hdepth : st.controlDepth < maxControlDepth) :
    evalProgram oracle fuel (shrincsBranchGadget fastPath fallbackPath) { st with stack := flag :: rest } =
      if flag == [0x01] then
        match evalProgram oracle fuel fastPath { st with stack := rest, controlDepth := st.controlDepth + 1 } with
        | .error e => .error e
        | .ok stOut => .ok { stOut with controlDepth := st.controlDepth }
      else
        .error .equalVerifyFailed := by
  have hnotge : ¬ (st.controlDepth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  simp only [shrincsBranchGadget, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    hnotge, ↓reduceIte, hflag, List.cons_append, Opcode.op1]
  by_cases heq : (flag == [0x01]) = true
  · simp only [heq, ↓reduceIte, List.nil_append]
    cases evalProgram oracle fuel fastPath
        { stack := rest, altstack := st.altstack, fnTable := st.fnTable,
          controlDepth := st.controlDepth + 1 } <;> rfl
  · simp [heq]

/-- Helper: stepping through `shrincsBranchGadget` when `castToBool flag = false`. -/
private theorem eval_shrincs_false_branch
    (oracle : CryptoOracle) (fuel : Nat) (fastPath fallbackPath : Program)
    (st : VmState) (flag : Bytes) (rest : List Bytes)
    (hflag : castToBool flag = false)
    (hdepth : st.controlDepth < maxControlDepth) :
    evalProgram oracle fuel (shrincsBranchGadget fastPath fallbackPath) { st with stack := flag :: rest } =
      if flag == [] then
        match evalProgram oracle fuel fallbackPath { st with stack := rest, controlDepth := st.controlDepth + 1 } with
        | .error e => .error e
        | .ok stOut => .ok { stOut with controlDepth := st.controlDepth }
      else
        .error .equalVerifyFailed := by
  have hnotge : ¬ (st.controlDepth ≥ maxControlDepth) := Nat.not_le.mpr hdepth
  simp only [shrincsBranchGadget, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    hnotge, ↓reduceIte, hflag, Bool.false_eq_true, List.cons_append, Opcode.op0]
  by_cases heq : (flag == []) = true
  · simp only [heq, ↓reduceIte, List.nil_append]
    cases evalProgram oracle fuel fallbackPath
        { stack := rest, altstack := st.altstack, fnTable := st.fnTable,
          controlDepth := st.controlDepth + 1 } <;> rfl
  · simp [heq]

/-- **Theorem (`shrincs_fast_branch_unique`)**:
Under BCH consensus semantics (without `MINIMALIF`), the `shrincs-dual` fast LMS branch
succeeds ONLY IF the branch flag byte array is exact `[0x01]`. -/
theorem shrincs_fast_branch_unique
    (oracle : CryptoOracle) (fuel : Nat) (fastPath fallbackPath : Program)
    (st st' : VmState) (flag : Bytes) (rest : List Bytes)
    (hflag : castToBool flag = true)
    (hok : evalProgram oracle fuel (shrincsBranchGadget fastPath fallbackPath)
            { st with stack := flag :: rest } = .ok st') :
    flag = [0x01] := by
  by_cases hdepth : st.controlDepth < maxControlDepth
  · rw [eval_shrincs_true_branch oracle fuel fastPath fallbackPath st flag rest hflag hdepth] at hok
    by_cases heq : (flag == [0x01]) = true
    · exact beq_iff_eq.mp heq
    · simp [heq] at hok
  · have hge : st.controlDepth ≥ maxControlDepth := Nat.le_of_not_lt hdepth
    simp [shrincsBranchGadget, evalProgram_cons, evalOpcode, evalSimple, hge] at hok

/-- **Theorem (`shrincs_fallback_branch_unique`)**:
Under BCH consensus semantics (without `MINIMALIF`), the `shrincs-dual` MAST SLH-DSA
fallback branch succeeds ONLY IF the branch flag byte array is exact `[]` (`OP_0`). -/
theorem shrincs_fallback_branch_unique
    (oracle : CryptoOracle) (fuel : Nat) (fastPath fallbackPath : Program)
    (st st' : VmState) (flag : Bytes) (rest : List Bytes)
    (hflag : castToBool flag = false)
    (hok : evalProgram oracle fuel (shrincsBranchGadget fastPath fallbackPath)
            { st with stack := flag :: rest } = .ok st') :
    flag = [] := by
  by_cases hdepth : st.controlDepth < maxControlDepth
  · rw [eval_shrincs_false_branch oracle fuel fastPath fallbackPath st flag rest hflag hdepth] at hok
    by_cases heq : (flag == []) = true
    · exact beq_iff_eq.mp heq
    · simp [heq] at hok
  · have hge : st.controlDepth ≥ maxControlDepth := Nat.le_of_not_lt hdepth
    simp [shrincsBranchGadget, evalProgram_cons, evalOpcode, evalSimple, hge] at hok

/-- **Corollary (`shrincs_canonical_branch_flag`)**:
Any successful execution of `shrincsBranchGadget` under BCH consensus MUST supply
either exact `[0x01]` (fast LMS) or exact `[]` (MAST SLH-DSA fallback) - zero non-canonical
branch-flag TXID malleability is possible! -/
theorem shrincs_canonical_branch_flag
    (oracle : CryptoOracle) (fuel : Nat) (fastPath fallbackPath : Program)
    (st st' : VmState) (flag : Bytes) (rest : List Bytes)
    (hok : evalProgram oracle fuel (shrincsBranchGadget fastPath fallbackPath)
            { st with stack := flag :: rest } = .ok st') :
    flag = [0x01] ∨ flag = [] := by
  cases hflag : castToBool flag with
  | true => exact Or.inl (shrincs_fast_branch_unique oracle fuel fastPath fallbackPath st st' flag rest hflag hok)
  | false => exact Or.inr (shrincs_fallback_branch_unique oracle fuel fastPath fallbackPath st st' flag rest hflag hok)

/-- **Theorem (`shrincs_bare_if_malleable`)**:
Counterexample theorem proving that WITHOUT `OP_1 OP_EQUALVERIFY`, the non-canonical flag
`[0x02]` (`≠ [0x01]`) enters the `then` branch (`fastPath`) and produces the exact same
post-state as `[0x01]` under BCH consensus semantics! -/
theorem shrincs_bare_if_malleable
    (oracle : CryptoOracle) (fuel : Nat) (fastPath fallbackPath : Program)
    (st : VmState) (rest : List Bytes) :
    ([0x02] : Bytes) ≠ [0x01] ∧
      evalProgram oracle fuel (shrincsBareIfGadget fastPath fallbackPath)
        { st with stack := [0x02] :: rest } =
      evalProgram oracle fuel (shrincsBareIfGadget fastPath fallbackPath)
        { st with stack := [0x01] :: rest } := by
  refine ⟨by decide, ?_⟩
  simp [shrincsBareIfGadget, evalProgram_cons, evalProgram_nil, evalOpcode, castToBool]

/-- Concrete witness: `[0x02]` succeeds on bare `OP_IF <OP_1> OP_ELSE <OP_0> OP_ENDIF`
while being rejected (`equalVerifyFailed`) by `shrincsBranchGadget`! -/
theorem shrincs_bare_if_malleable_witness (oracle : CryptoOracle) :
    evalProgram oracle 1 (shrincsBareIfGadget [.op1] [.op0]) { stack := [[0x02]] } =
      .ok { stack := [[0x01]] } ∧
    evalProgram oracle 1 (shrincsBranchGadget [.op1] [.op0]) { stack := [[0x02]] } =
      .error .equalVerifyFailed := by
  constructor <;>
    simp [shrincsBareIfGadget, shrincsBranchGadget, evalProgram_cons, evalProgram_nil,
      evalOpcode, evalSimple, Opcode.op0, Opcode.op1, castToBool, maxControlDepth]

/-- Counterexample for the false branch: `[0x00]` and `[0x80]` (negative zero) both enter
the `else` branch under bare `OP_IF`, whereas `shrincsBranchGadget` rejects both! -/
theorem shrincs_bare_else_malleable_witness (oracle : CryptoOracle) :
    evalProgram oracle 1 (shrincsBareIfGadget [.op0] [.op1]) { stack := [[0x80]] } =
      .ok { stack := [[0x01]] } ∧
    evalProgram oracle 1 (shrincsBranchGadget [.op0] [.op1]) { stack := [[0x80]] } =
      .error .equalVerifyFailed := by
  constructor <;>
    simp [shrincsBareIfGadget, shrincsBranchGadget, evalProgram_cons, evalProgram_nil,
      evalOpcode, evalSimple, Opcode.op0, Opcode.op1, castToBool, maxControlDepth]

end CashVM.Proofs.ShrincsBranch
