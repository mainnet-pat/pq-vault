import CashVM.Semantics

/-!
# Formal Verification of Parameterized CashVM Merkle Root Reconstruction

Formalizes BOTH:
1. Parameterized `specComputeRoot` matching NIST FIPS 205 `computeRoot` (`buildPqFnMerkle`
   in `src/lib/vault/composite-script.ts`) for arbitrary `height : Nat`, `idx < 2 ^ height`,
   node size `nodeSize : Nat`, and ANY abstract hash function `hash : ByteArray → ByteArray`.
2. RFC 8554 LMS `r = 2^h + q` `OP_UNTIL (r == 1)` Merkle walk (`buildLmsVerifyBody` lines
   819–826), including the height-5 `LMS_SHA256_M32_H5` (`q < 32`) specialization.

Proves `merkle_eval_equiv` and `lms_merkle_eval_equiv` by induction on `height` with ZERO `sorry`.
-/

namespace CashVM.Proofs.Merkle

/-! ## Reference Specification (`specComputeRoot`) -/

/-- Reference Merkle root reconstruction matching NIST FIPS 205 `computeRoot` and RFC 8554
Merkle authentication path folding, parameterized by any abstract `hash : ByteArray → ByteArray`. -/
def specComputeRoot (hash : ByteArray → ByteArray) (node : ByteArray) :
    (height : Nat) → (idx : Nat) → (authPath : List ByteArray) → ByteArray
  | 0, _, _ => node
  | _ + 1, _, [] => node
  | h + 1, idx, sib :: rest =>
    let combined := if idx % 2 = 1 then baConcat sib node else baConcat node sib
    specComputeRoot hash (hash combined) h (idx / 2) rest

/-- Flatten an authentication path (`List ByteArray`) into the contiguous byte buffer
passed on the CashVM stack. -/
def flattenAuthPath : List ByteArray → Bytes
  | [] => []
  | sib :: rest => baToBytes sib ++ flattenAuthPath rest

/-- Build a `CryptoOracle` whose `sha256` is the given abstract `hash : ByteArray → ByteArray`. -/
def oracleWithHash (hash : ByteArray → ByteArray) : CryptoOracle where
  sha256 := hash
  hash256 := fun b => hash (hash b)
  checkSig := fun _ _ => false
  checkDataSig := fun _ _ _ => false

/-! ## CashVM Merkle Loop Programs (`BCH_2026_05`) -/

/-- Single iteration body of the CashVM Merkle walk using the exact `BCH_2026_05` bit-extraction
gadget (`OP_DUP OP_1 OP_RSHIFTNUM OP_TUCK OP_1 OP_LSHIFTNUM OP_SUB`) and `OP_IF OP_SWAP OP_ENDIF`.
Entry stack:  `rem :: idx :: node :: authBytes :: rest`
Exit stack:   `(rem-1 == 0) :: (rem-1) :: (idx/2) :: nextNode :: authTail :: rest` -/
def merkleLoopBody (nodeSize : Nat) : Program :=
  [ .op1Sub
  , .opToAltStack
  , .opDup, .op1, .opRShiftNum, .opTuck, .op1, .opLShiftNum, .opSub
  , .opSwap, .opToAltStack
  , .opRot, .opNum nodeSize, .opSplit, .opToAltStack
  , .opSwap, .opIf [.opSwap] [], .opCat, .opSha256
  , .opFromAltStack, .opSwap
  , .opFromAltStack
  , .opFromAltStack
  , .opDup, .opNot
  ]

/-- Full CashVM Merkle root program for `height ≥ 0` (handles `height = 0` cleanly via `OP_DUP OP_IF`).
Entry stack:  `height :: idx :: leaf :: authBytes :: rest`
Exit stack:   `root :: rest` -/
def merkleProg (nodeSize : Nat) : Program :=
  [ .opDup
  , .opIf
      [ .opBeginUntil (merkleLoopBody nodeSize)
      , .op2Drop, .opNip
      ]
      [ .op2Drop, .opNip ]
  ]

/-- RFC 8554 LMS Merkle loop body (`buildLmsVerifyBody` lines 819–826) walking `r = 2^h + q`
up to `r == 1`.
Entry stack: `r :: node :: authBytes :: rest`
Exit stack:  `(r/2 == 1) :: (r/2) :: nextNode :: authTail :: rest` -/
def lmsMerkleLoopBody (nodeSize : Nat) : Program :=
  [ .opDup, .op1, .opRShiftNum, .opTuck, .op1, .opLShiftNum, .opSub
  , .opSwap, .opToAltStack
  , .opRot, .opNum nodeSize, .opSplit, .opToAltStack
  , .opSwap, .opIf [.opSwap] [], .opCat, .opSha256
  , .opFromAltStack, .opSwap
  , .opFromAltStack
  , .opDup, .op1, .opNumEqual
  ]

/-- Full RFC 8554 LMS Merkle root program (`r = 2^h + q`, `h ≥ 1`).
Entry stack: `r :: leaf :: authBytes :: rest`
Exit stack:  `root :: rest` -/
def lmsMerkleProg (nodeSize : Nat) : Program :=
  [ .opBeginUntil (lmsMerkleLoopBody nodeSize)
  , .opDrop, .opNip
  ]

/-! ## Arithmetic & Bit-Extraction Lemmas for CashVM Shifts -/

theorem cashvm_bit_extract (idx : Nat) :
    ((idx : Int) - ((idx / 2 : Nat) : Int) * 2) = ((idx % 2 : Nat) : Int) := by
  omega

theorem encode_nat_nonneg (n : Nat) : ¬ (decodeScriptNum (encodeScriptNum (n : Int)) < 0) := by
  rw [decode_encode_roundtrip]
  omega

theorem castToBool_encode_nat_eq_true {n : Nat} (hn : n > 0) :
    castToBool (encodeScriptNum (n : Int)) = true := by
  cases h : castToBool (encodeScriptNum (n : Int)) with
  | true => rfl
  | false =>
    have h0 := (castToBool_eq_false_iff_decode_zero _).mp h
    rw [decode_encode_roundtrip] at h0
    omega

theorem castToBool_mod2 (idx : Nat) :
    castToBool (encodeScriptNum ((idx % 2 : Nat) : Int)) = decide (idx % 2 = 1) := by
  have hlt : idx % 2 < 2 := Nat.mod_lt idx (by decide)
  by_cases h0 : idx % 2 = 0
  · simp [h0, encodeScriptNum, castToBool]
  · have h1 : idx % 2 = 1 := by omega
    simp [h1, encodeScriptNum, bytesLEOfNat, splitLast, castToBool]

private theorem flatten_take_drop (sib : ByteArray) (rest : List ByteArray) (n : Nat)
    (hsib : sib.size = n) :
    (flattenAuthPath (sib :: rest)).take n = baToBytes sib ∧
    (flattenAuthPath (sib :: rest)).drop n = flattenAuthPath rest := by
  have hlen : (baToBytes sib).length = n := by simpa using hsib
  simp only [flattenAuthPath]
  constructor
  · rw [List.take_append_of_le_length (by omega), ← hlen, List.take_length]
  · rw [List.drop_append_of_le_length (by omega), ← hlen, List.drop_length, List.nil_append]

private theorem eval_merkleLoopBody
    (hash : ByteArray → ByteArray) (fuel nodeSize : Nat)
    (h : Nat) (idx : Nat) (node sib : ByteArray) (authRest : List ByteArray)
    (rest : List Bytes) (alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hsib : sib.size = nodeSize)
    (hdepth : depth < maxControlDepth) :
    evalProgram (oracleWithHash hash) fuel (merkleLoopBody nodeSize)
      { stack := encodeScriptNum ((h + 1 : Nat) : Int) ::
                 encodeScriptNum (idx : Int) ::
                 baToBytes node ::
                 flattenAuthPath (sib :: authRest) :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := depth } =
    .ok
      { stack := boolToBytes (h == 0) ::
                 encodeScriptNum (h : Int) ::
                 encodeScriptNum ((idx / 2 : Nat) : Int) ::
                 baToBytes (hash (if idx % 2 = 1 then baConcat sib node else baConcat node sib)) ::
                 flattenAuthPath authRest :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := depth } := by
  have hnotle : ¬ (maxControlDepth ≤ depth) := Nat.not_le.mpr hdepth
  have hlen_ge : nodeSize ≤ (flattenAuthPath (sib :: authRest)).length := by
    simp [flattenAuthPath, hsib]
  have hnotgt : ¬ (nodeSize > (flattenAuthPath (sib :: authRest)).length) := Nat.not_lt.mpr hlen_ge
  have ⟨htake, hdrop⟩ := flatten_take_drop sib authRest nodeSize hsib
  have hsub1 : ((h + 1 : Nat) : Int) - 1 = (h : Int) := by omega
  have hfdiv : Int.fdiv (idx : Int) ((2 ^ 1 : Nat) : Int) = ((idx / 2 : Nat) : Int) := by
    cases idx <;> rfl
  have hbit : (idx : Int) - ((idx / 2 : Nat) : Int) * ((2 ^ 1 : Nat) : Int) = ((idx % 2 : Nat) : Int) := by
    omega
  have hnotneg_n : ¬ ((nodeSize : Int) < 0) := by omega
  have htoNat_n : (nodeSize : Int).toNat = nodeSize := rfl
  have h1_nonneg : ¬ ((1 : Int) < 0) := by decide
  have h1_toNat : (1 : Int).toNat = 1 := rfl
  have hdec1 : decodeScriptNum [0x01] = 1 := rfl
  have hbool1 : castToBool (encodeScriptNum (1 : Int)) = true :=
    castToBool_encode_nat_eq_true (by decide)
  have hbool0 : castToBool (encodeScriptNum (0 : Int)) = false := rfl
  simp only [merkleLoopBody, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    Opcode.op1, Opcode.opNum, decode_encode_roundtrip, hsub1, hdec1, h1_nonneg, h1_toNat,
    hfdiv, hbit, hnotneg_n, htoNat_n, hnotgt, Bool.false_or, decide_false, ↓reduceIte,
    htake, hdrop]
  by_cases hodd : idx % 2 = 1
  · simp [hodd, hnotle, hbool1, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      oracleWithHash, CryptoOracle.sha256Bytes, baConcat, boolToBytes, decode_encode_roundtrip]
  · have heven : idx % 2 = 0 := by omega
    simp [heven, hnotle, hbool0, evalProgram_nil,
      oracleWithHash, CryptoOracle.sha256Bytes, baConcat, boolToBytes, decode_encode_roundtrip]

/-- Inductive core: `OP_BEGIN (merkleLoopBody nodeSize) OP_UNTIL` folds `height + 1` levels
and leaves `[] :: finalIdx :: root :: [] :: rest`. -/
private theorem merkle_loop_equiv
    (hash : ByteArray → ByteArray) (nodeSize : Nat) :
    ∀ (height : Nat) (extraFuel : Nat) (idx : Nat) (node : ByteArray)
      (authPath : List ByteArray) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat),
      authPath.length = height + 1 →
      (∀ sib ∈ authPath, sib.size = nodeSize) →
      depth + 1 < maxControlDepth →
      evalOpcode (oracleWithHash hash) (height + 1 + extraFuel)
        (.opBeginUntil (merkleLoopBody nodeSize))
        { stack := encodeScriptNum ((height + 1 : Nat) : Int) ::
                   encodeScriptNum (idx : Int) ::
                   baToBytes node ::
                   flattenAuthPath authPath :: rest
        , altstack := alt
        , fnTable := fnTable
        , controlDepth := depth } =
      .ok
        { stack := encodeScriptNum 0 ::
                   encodeScriptNum ((idx / 2 ^ (height + 1) : Nat) : Int) ::
                   baToBytes (specComputeRoot hash node (height + 1) idx authPath) ::
                   [] :: rest
        , altstack := alt
        , fnTable := fnTable
        , controlDepth := depth } := by
  intro height
  induction height with
  | zero =>
    intro extraFuel idx node authPath rest alt fnTable depth hlen hsibs hdepth
    cases authPath with
    | nil => simp at hlen
    | cons sib tail =>
      cases tail with
      | cons _ _ => simp at hlen
      | nil =>
        have hsib : sib.size = nodeSize := hsibs sib (by simp)
        have hnotge : ¬ (depth ≥ maxControlDepth) := by omega
        have hfuel : 0 + 1 + extraFuel = extraFuel + 1 := by omega
        rw [hfuel, evalOpcode]
        simp only [hnotge, ↓reduceIte]
        rw [eval_merkleLoopBody hash extraFuel nodeSize 0 idx node sib [] rest alt fnTable (depth + 1) hsib hdepth]
        simp [boolToBytes, castToBool, specComputeRoot, flattenAuthPath]
  | succ h ih =>
    intro extraFuel idx node authPath rest alt fnTable depth hlen hsibs hdepth
    cases authPath with
    | nil => simp at hlen
    | cons sib tail =>
      have hsib : sib.size = nodeSize := hsibs sib (by simp)
      have htail_len : tail.length = h + 1 := by simp at hlen; exact hlen
      have htail_sibs : ∀ s ∈ tail, s.size = nodeSize := fun s hs => hsibs s (by simp [hs])
      have hnotge : ¬ (depth ≥ maxControlDepth) := by omega
      have hfuel : h + 1 + 1 + extraFuel = (h + 1 + extraFuel) + 1 := by omega
      rw [hfuel, evalOpcode]
      simp only [hnotge, ↓reduceIte]
      rw [eval_merkleLoopBody hash (h + 1 + extraFuel) nodeSize (h + 1) idx node sib tail rest alt fnTable (depth + 1) hsib hdepth]
      have hne0 : ((h + 1 == 0) : Bool) = false := by simp
      simp only [hne0, boolToBytes, castToBool, Bool.false_eq_true, ↓reduceIte]
      let nextNode := hash (if idx % 2 = 1 then baConcat sib node else baConcat node sib)
      have hrec := ih extraFuel (idx / 2) nextNode tail rest alt fnTable depth htail_len htail_sibs hdepth
      rw [hrec]
      have hdiv : (idx / 2) / 2 ^ (h + 1) = idx / 2 ^ (h + 1 + 1) := by
        rw [Nat.div_div_eq_div_mul]
        congr 1
        rw [Nat.mul_comm, ← Nat.pow_succ]
      simp only [specComputeRoot, nextNode, hdiv]

/-- **Theorem (`merkle_eval_equiv`)**:
For ANY abstract `hash : ByteArray → ByteArray`, ANY `nodeSize : Nat`, ANY `height : Nat`,
ANY leaf index `idx < 2 ^ height`, ANY `leaf : ByteArray`, and ANY authentication path
`authPath` of length `height` with `nodeSize`-byte siblings:
evaluating `merkleProg nodeSize` on CashVM with `fuel ≥ height` computes the EXACT reference
root `specComputeRoot hash leaf height idx authPath`! -/
theorem merkle_eval_equiv
    (hash : ByteArray → ByteArray) (nodeSize height extraFuel idx : Nat)
    (_hidx : idx < 2 ^ height)
    (leaf : ByteArray) (authPath : List ByteArray)
    (rest alt : List Bytes) (fnTable : FnTable)
    (hlen : authPath.length = height)
    (hsibs : ∀ sib ∈ authPath, sib.size = nodeSize) :
    evalProgram (oracleWithHash hash) (height + extraFuel) (merkleProg nodeSize)
      { stack := encodeScriptNum (height : Int) ::
                 encodeScriptNum (idx : Int) ::
                 baToBytes leaf ::
                 flattenAuthPath authPath :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := 0 } =
    .ok
      { stack := baToBytes (specComputeRoot hash leaf height idx authPath) :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := 0 } := by
  cases height with
  | zero =>
    cases authPath with
    | cons _ _ => simp at hlen
    | nil =>
      have hdepth : ¬ (0 ≥ maxControlDepth) := by decide
      simp [merkleProg, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
        encodeScriptNum, castToBool, hdepth, specComputeRoot]
  | succ h =>
    have hdepth0 : ¬ (0 ≥ maxControlDepth) := by decide
    have hdepth1 : 1 + 1 < maxControlDepth := by decide
    have htrue : castToBool (encodeScriptNum ((h + 1 : Nat) : Int)) = true :=
      castToBool_encode_nat_eq_true (Nat.succ_pos h)
    simp only [merkleProg, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      hdepth0, ↓reduceIte, htrue]
    rw [merkle_loop_equiv hash nodeSize h extraFuel idx leaf authPath rest alt fnTable 1 hlen hsibs hdepth1]

/-! ## RFC 8554 LMS `r = 2^h + q` Merkle Walk Equivalence -/

/-- Exact RFC 8554 LMS node-index arithmetic: for `r = 2^(h+1) + q` with `q < 2^(h+1)`,
`r % 2 = q % 2`, `r / 2 = 2^h + q / 2`, and `r / 2 = 1 ↔ h = 0`. -/
theorem lms_index_step (h q : Nat) (hq : q < 2 ^ (h + 1)) :
    (2 ^ (h + 1) + q) % 2 = q % 2 ∧
    (2 ^ (h + 1) + q) / 2 = 2 ^ h + q / 2 ∧
    q / 2 < 2 ^ h ∧
    ((2 ^ h + q / 2 == 1) = (h == 0)) := by
  have hpow : 2 ^ (h + 1) = 2 * 2 ^ h := by rw [Nat.pow_succ, Nat.mul_comm]
  have hpow_pos : 2 ^ h ≥ 1 := Nat.one_le_two_pow
  refine ⟨by omega, by omega, by omega, ?_⟩
  cases h with
  | zero =>
    have hq0 : q / 2 = 0 := by omega
    simp [hq0]
  | succ h' =>
    have hge2 : 2 ^ (h' + 1) ≥ 2 := by
      have : 2 ^ h' ≥ 1 := Nat.one_le_two_pow
      rw [Nat.pow_succ]
      omega
    have hne1 : 2 ^ (h' + 1) + q / 2 ≠ 1 := by omega
    simp [beq_eq_false_iff_ne.mpr hne1]

private theorem eval_lmsMerkleLoopBody
    (hash : ByteArray → ByteArray) (fuel nodeSize : Nat)
    (r : Nat) (node sib : ByteArray) (authRest : List ByteArray)
    (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat)
    (hsib : sib.size = nodeSize)
    (hdepth : depth < maxControlDepth) :
    evalProgram (oracleWithHash hash) fuel (lmsMerkleLoopBody nodeSize)
      { stack := encodeScriptNum (r : Int) ::
                 baToBytes node ::
                 flattenAuthPath (sib :: authRest) :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := depth } =
    .ok
      { stack := boolToBytes (r / 2 == 1) ::
                 encodeScriptNum ((r / 2 : Nat) : Int) ::
                 baToBytes (hash (if r % 2 = 1 then baConcat sib node else baConcat node sib)) ::
                 flattenAuthPath authRest :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := depth } := by
  have hnotle : ¬ (maxControlDepth ≤ depth) := Nat.not_le.mpr hdepth
  have hlen_ge : nodeSize ≤ (flattenAuthPath (sib :: authRest)).length := by
    simp [flattenAuthPath, hsib]
  have hnotgt : ¬ (nodeSize > (flattenAuthPath (sib :: authRest)).length) := Nat.not_lt.mpr hlen_ge
  have ⟨htake, hdrop⟩ := flatten_take_drop sib authRest nodeSize hsib
  have hfdiv : Int.fdiv (r : Int) ((2 ^ 1 : Nat) : Int) = ((r / 2 : Nat) : Int) := by
    cases r <;> rfl
  have hbit : (r : Int) - ((r / 2 : Nat) : Int) * ((2 ^ 1 : Nat) : Int) = ((r % 2 : Nat) : Int) := by
    omega
  have hnotneg_n : ¬ ((nodeSize : Int) < 0) := by omega
  have htoNat_n : (nodeSize : Int).toNat = nodeSize := rfl
  have h1_nonneg : ¬ ((1 : Int) < 0) := by decide
  have h1_toNat : (1 : Int).toNat = 1 := rfl
  have hdec1 : decodeScriptNum [0x01] = 1 := rfl
  have hbool1 : castToBool (encodeScriptNum (1 : Int)) = true :=
    castToBool_encode_nat_eq_true (by decide)
  have hbool0 : castToBool (encodeScriptNum (0 : Int)) = false := rfl
  simp only [lmsMerkleLoopBody, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
    Opcode.op1, Opcode.opNum, decode_encode_roundtrip, hdec1, h1_nonneg, h1_toNat,
    hfdiv, hbit, hnotneg_n, htoNat_n, hnotgt, Bool.false_or, decide_false, ↓reduceIte,
    htake, hdrop]
  have hr_eq1 : (((r : Int) / 2) = 1) ↔ (r / 2 = 1) := by omega
  by_cases hodd : r % 2 = 1
  · simp [hodd, hnotle, hbool1, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple,
      oracleWithHash, CryptoOracle.sha256Bytes, baConcat, boolToBytes, decode_encode_roundtrip,
      hdec1, hr_eq1]
  · have heven : r % 2 = 0 := by omega
    simp [heven, hnotle, hbool0, evalProgram_nil,
      oracleWithHash, CryptoOracle.sha256Bytes, baConcat, boolToBytes, decode_encode_roundtrip,
      hdec1, hr_eq1]

private theorem lms_merkle_loop_equiv
    (hash : ByteArray → ByteArray) (nodeSize : Nat) :
    ∀ (h : Nat) (extraFuel q : Nat) (node : ByteArray)
      (authPath : List ByteArray) (rest alt : List Bytes) (fnTable : FnTable) (depth : Nat),
      q < 2 ^ (h + 1) →
      authPath.length = h + 1 →
      (∀ sib ∈ authPath, sib.size = nodeSize) →
      depth + 1 < maxControlDepth →
      evalOpcode (oracleWithHash hash) (h + 1 + extraFuel)
        (.opBeginUntil (lmsMerkleLoopBody nodeSize))
        { stack := encodeScriptNum ((2 ^ (h + 1) + q : Nat) : Int) ::
                   baToBytes node ::
                   flattenAuthPath authPath :: rest
        , altstack := alt
        , fnTable := fnTable
        , controlDepth := depth } =
      .ok
        { stack := encodeScriptNum 1 ::
                   baToBytes (specComputeRoot hash node (h + 1) q authPath) ::
                   [] :: rest
        , altstack := alt
        , fnTable := fnTable
        , controlDepth := depth } := by
  intro h
  induction h with
  | zero =>
    intro extraFuel q node authPath rest alt fnTable depth hq hlen hsibs hdepth
    cases authPath with
    | nil => simp at hlen
    | cons sib tail =>
      cases tail with
      | cons _ _ => simp at hlen
      | nil =>
        have hsib : sib.size = nodeSize := hsibs sib (by simp)
        have hnotge : ¬ (depth ≥ maxControlDepth) := by omega
        have hfuel : 0 + 1 + extraFuel = extraFuel + 1 := by omega
        obtain ⟨hmod, hdiv, _, heq1⟩ := lms_index_step 0 q hq
        rw [hfuel, evalOpcode]
        simp only [hnotge, ↓reduceIte]
        rw [eval_lmsMerkleLoopBody hash extraFuel nodeSize (2 ^ 1 + q) node sib [] rest alt fnTable (depth + 1) hsib hdepth]
        have hdiv1 : (2 ^ 1 + q) / 2 = 1 := by omega
        simp [hdiv1, hmod, boolToBytes, castToBool, specComputeRoot, flattenAuthPath]
  | succ h' ih =>
    intro extraFuel q node authPath rest alt fnTable depth hq hlen hsibs hdepth
    cases authPath with
    | nil => simp at hlen
    | cons sib tail =>
      have hsib : sib.size = nodeSize := hsibs sib (by simp)
      have htail_len : tail.length = h' + 1 := by simp at hlen; exact hlen
      have htail_sibs : ∀ s ∈ tail, s.size = nodeSize := fun s hs => hsibs s (by simp [hs])
      have hnotge : ¬ (depth ≥ maxControlDepth) := by omega
      have hfuel : h' + 1 + 1 + extraFuel = (h' + 1 + extraFuel) + 1 := by omega
      obtain ⟨hmod, hdiv, hq', heq1⟩ := lms_index_step (h' + 1) q hq
      rw [hfuel, evalOpcode]
      simp only [hnotge, ↓reduceIte]
      rw [eval_lmsMerkleLoopBody hash (h' + 1 + extraFuel) nodeSize (2 ^ (h' + 2) + q) node sib tail rest alt fnTable (depth + 1) hsib hdepth]
      rw [hdiv, hmod, heq1]
      have hfalse : ((h' + 1 == 0) : Bool) = false := by simp
      simp only [hfalse, boolToBytes, castToBool, Bool.false_eq_true, ↓reduceIte]
      let nextNode := hash (if q % 2 = 1 then baConcat sib node else baConcat node sib)
      have hrec := ih extraFuel (q / 2) nextNode tail rest alt fnTable depth hq' htail_len htail_sibs hdepth
      rw [hrec]
      simp [specComputeRoot, nextNode]

/-- **Theorem (`lms_merkle_eval_equiv`)**:
The RFC 8554 LMS `r = 2^h + q` `OP_UNTIL (r == 1)` Merkle loop computes the exact reference
Merkle root for ANY abstract `hash : ByteArray → ByteArray`, ANY height `h + 1 ≥ 1`, and ANY
leaf index `q < 2 ^ (h + 1)` (covering `LMS_SHA256_M32_H5` at `h = 4`, `nodeSize = 32`, `q < 32`). -/
theorem lms_merkle_eval_equiv
    (hash : ByteArray → ByteArray) (nodeSize h extraFuel q : Nat)
    (hq : q < 2 ^ (h + 1))
    (leaf : ByteArray) (authPath : List ByteArray)
    (rest alt : List Bytes) (fnTable : FnTable)
    (hlen : authPath.length = h + 1)
    (hsibs : ∀ sib ∈ authPath, sib.size = nodeSize) :
    evalProgram (oracleWithHash hash) (h + 1 + extraFuel) (lmsMerkleProg nodeSize)
      { stack := encodeScriptNum ((2 ^ (h + 1) + q : Nat) : Int) ::
                 baToBytes leaf ::
                 flattenAuthPath authPath :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := 0 } =
    .ok
      { stack := baToBytes (specComputeRoot hash leaf (h + 1) q authPath) :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := 0 } := by
  have hdepth : 0 + 1 < maxControlDepth := by decide
  simp only [lmsMerkleProg, evalProgram_cons, evalProgram_nil]
  rw [lms_merkle_loop_equiv hash nodeSize h extraFuel q leaf authPath rest alt fnTable 0 hq hlen hsibs hdepth]
  simp [evalOpcode, evalSimple]

/-- Concrete corollary for RFC 8554 `LMS_SHA256_M32_H5` (`height = 5`, `nodeSize = 32`, `q < 32`). -/
theorem lms_h5_merkle_eval_equiv
    (hash : ByteArray → ByteArray) (q : Nat) (hq : q < 32)
    (leaf : ByteArray) (authPath : List ByteArray)
    (rest alt : List Bytes) (fnTable : FnTable)
    (hlen : authPath.length = 5)
    (hsibs : ∀ sib ∈ authPath, sib.size = 32) :
    evalProgram (oracleWithHash hash) 5 (lmsMerkleProg 32)
      { stack := encodeScriptNum ((32 + q : Nat) : Int) ::
                 baToBytes leaf ::
                 flattenAuthPath authPath :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := 0 } =
    .ok
      { stack := baToBytes (specComputeRoot hash leaf 5 q authPath) :: rest
      , altstack := alt
      , fnTable := fnTable
      , controlDepth := 0 } :=
  lms_merkle_eval_equiv hash 32 4 0 q hq leaf authPath rest alt fnTable hlen hsibs

end CashVM.Proofs.Merkle
