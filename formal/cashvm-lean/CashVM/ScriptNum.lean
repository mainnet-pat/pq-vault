/-!
# CashVM `BCH_2026_05` Signed-Magnitude `ScriptNum` Formalization

Formalizes Bitcoin Cash arbitrary-precision signed-magnitude integer encoding (`CScriptNum` /
`ScriptBigInt`), `CastToBool`, minimal encoding (`IsMinimallyEncoded`), and `OP_NUM2BIN`.

All theorems are machine-checked in pure Lean 4 `Init` with zero `sorry` and zero Mathlib
dependencies.
-/

namespace CashVM

/-- Byte string on the CashVM stack (head = byte 0, matching BCH little-endian byte order). -/
abbrev Bytes := List UInt8

/-- Convert `Bytes` (`List UInt8`) to Lean's `ByteArray`. -/
def bytesToBA (bs : Bytes) : ByteArray :=
  ⟨bs.toArray⟩

/-- Convert Lean's `ByteArray` to `Bytes` (`List UInt8`). -/
def baToBytes (b : ByteArray) : Bytes :=
  b.data.toList

@[simp] theorem baToBytes_bytesToBA (bs : Bytes) : baToBytes (bytesToBA bs) = bs := by
  simp [baToBytes, bytesToBA]

@[simp] theorem bytesToBA_baToBytes (b : ByteArray) : bytesToBA (baToBytes b) = b := by
  cases b with
  | mk data => simp [baToBytes, bytesToBA]

@[simp] theorem bytesToBA_size (bs : Bytes) : (bytesToBA bs).size = bs.length := by
  simp [bytesToBA, ByteArray.size]

@[simp] theorem baToBytes_length (b : ByteArray) : (baToBytes b).length = b.size := by
  exact Array.length_toList

/-- Pure list-backed concatenation on `ByteArray` (definitional bridge for byte reasoning). -/
def baConcat (a b : ByteArray) : ByteArray :=
  bytesToBA (baToBytes a ++ baToBytes b)

@[simp] theorem baToBytes_baConcat (a b : ByteArray) :
    baToBytes (baConcat a b) = baToBytes a ++ baToBytes b := by
  simp [baConcat]

/-! ## Helper: Splitting the Final Element of a Non-Empty List -/

/-- Split a non-empty list into `(init, last)` where `init ++ [last] = xs`. -/
def splitLast {α : Type} : List α → Option (List α × α)
  | [] => none
  | [x] => some ([], x)
  | x :: y :: rest =>
    match splitLast (y :: rest) with
    | none => none
    | some (init, last) => some (x :: init, last)

theorem splitLast_cons {α : Type} (x : α) (xs : List α) :
    ∃ init last, splitLast (x :: xs) = some (init, last) ∧ init ++ [last] = x :: xs := by
  induction xs generalizing x with
  | nil => exact ⟨[], x, rfl, rfl⟩
  | cons y rest ih =>
    obtain ⟨init, last, hsplit, happ⟩ := ih y
    refine ⟨x :: init, last, ?_, ?_⟩
    · simp [splitLast, hsplit]
    · simp [happ]

theorem splitLast_eq_some_iff {α : Type} (xs : List α) (init : List α) (last : α) :
    splitLast xs = some (init, last) ↔ xs = init ++ [last] := by
  constructor
  · intro h
    induction xs generalizing init last with
    | nil => simp [splitLast] at h
    | cons x rest ih =>
      cases rest with
      | nil =>
        simp [splitLast] at h
        obtain ⟨rfl, rfl⟩ := h
        rfl
      | cons y ys =>
        simp only [splitLast] at h
        cases hsp : splitLast (y :: ys) with
        | none => simp [hsp] at h
        | some p =>
          simp [hsp] at h
          obtain ⟨rfl, rfl⟩ := h
          have heq := ih p.1 p.2 hsp
          simp [heq]
  · rintro rfl
    induction init with
    | nil => rfl
    | cons x rest ih =>
      cases rest with
      | nil => rfl
      | cons y ys =>
        simp only [List.cons_append, splitLast]
        rw [← List.cons_append, ih]

/-! ## Unsigned Little-Endian Byte Encoding -/

/-- Decode a little-endian byte list as a natural number. -/
def natOfBytesLE : Bytes → Nat
  | [] => 0
  | b :: bs => b.toNat + 256 * natOfBytesLE bs

/-- Minimal unsigned little-endian byte encoding of a natural number (`0 ↦ []`). -/
def bytesLEOfNat (n : Nat) : Bytes :=
  if h : n = 0 then []
  else UInt8.ofNat (n % 256) :: bytesLEOfNat (n / 256)
termination_by n
decreasing_by omega

theorem natOfBytesLE_bytesLEOfNat (n : Nat) : natOfBytesLE (bytesLEOfNat n) = n := by
  unfold bytesLEOfNat
  split
  · next h => simp [natOfBytesLE, h]
  · next h =>
    have ih := natOfBytesLE_bytesLEOfNat (n / 256)
    have hbyte : (UInt8.ofNat (n % 256)).toNat = n % 256 := by
      rw [UInt8.toNat_ofNat']
      omega
    simp only [natOfBytesLE, ih, hbyte]
    omega
termination_by n
decreasing_by omega

theorem natOfBytesLE_lt (bs : Bytes) : natOfBytesLE bs < 256 ^ bs.length := by
  induction bs with
  | nil => simp [natOfBytesLE]
  | cons b rest ih =>
    simp only [natOfBytesLE, List.length_cons, Nat.pow_succ]
    have hb : b.toNat < 256 := b.toNat_lt
    omega

theorem natOfBytesLE_append_singleton (bs : Bytes) (b : UInt8) :
    natOfBytesLE (bs ++ [b]) = natOfBytesLE bs + 256 ^ bs.length * b.toNat := by
  induction bs with
  | nil => simp [natOfBytesLE]
  | cons x rest ih =>
    simp only [List.cons_append, natOfBytesLE, ih, List.length_cons, Nat.pow_succ]
    have hmul : 256 * (natOfBytesLE rest + 256 ^ rest.length * b.toNat) =
        256 * natOfBytesLE rest + 256 ^ rest.length * 256 * b.toNat := by
      rw [Nat.mul_add]
      congr 1
      rw [← Nat.mul_assoc, Nat.mul_comm 256 (256 ^ rest.length)]
    omega

theorem natOfBytesLE_append_zeros (bs : Bytes) (k : Nat) :
    natOfBytesLE (bs ++ List.replicate k 0x00) = natOfBytesLE bs := by
  induction k generalizing bs with
  | zero => simp
  | succ k ih =>
    have hrep : List.replicate (k + 1) (0x00 : UInt8) = [0x00] ++ List.replicate k 0x00 := rfl
    rw [hrep, ← List.append_assoc, ih (bs ++ [0x00]), natOfBytesLE_append_singleton]
    simp

theorem bytesLEOfNat_last_pos (n : Nat) (hn : n ≠ 0) :
    ∃ init last, bytesLEOfNat n = init ++ [last] ∧ last.toNat > 0 := by
  unfold bytesLEOfNat
  simp only [hn, ↓reduceDIte]
  by_cases hdiv : n / 256 = 0
  · refine ⟨[], UInt8.ofNat (n % 256), ?_, ?_⟩
    · unfold bytesLEOfNat
      simp [hdiv]
    · rw [UInt8.toNat_ofNat']
      omega
  · obtain ⟨init', last, heq, hpos⟩ := bytesLEOfNat_last_pos (n / 256) hdiv
    refine ⟨UInt8.ofNat (n % 256) :: init', last, ?_, hpos⟩
    simp [heq]
termination_by n
decreasing_by omega

/-! ## BCH Signed-Magnitude `ScriptNum` Encoding & Decoding -/

/-- Structural signed-magnitude decoder returning `(magnitude, isNegative)`. -/
def decodeScriptNumAux : Bytes → Nat × Bool
  | [] => (0, false)
  | [b] =>
    if b.toNat ≥ 128 then (b.toNat - 128, true)
    else (b.toNat, false)
  | b :: b2 :: rest =>
    let (hi, neg) := decodeScriptNumAux (b2 :: rest)
    (b.toNat + 256 * hi, neg)

/-- Decode a BCH signed-magnitude byte array to a mathematical integer `Int`. -/
def decodeScriptNum (bs : Bytes) : Int :=
  let (mag, neg) := decodeScriptNumAux bs
  if neg then -(mag : Int) else (mag : Int)

/-- Minimally encode an integer `n : Int` into BCH signed-magnitude little-endian bytes. -/
def encodeScriptNum (n : Int) : Bytes :=
  if n = 0 then
    []
  else
    let mag := n.natAbs
    let neg := decide (n < 0)
    let raw := bytesLEOfNat mag
    match splitLast raw with
    | none => []
    | some (init, last) =>
      if last.toNat ≥ 128 then
        raw ++ [if neg then 0x80 else 0x00]
      else if neg then
        init ++ [UInt8.ofNat (last.toNat + 128)]
      else
        raw

theorem decodeScriptNumAux_append_singleton (xs : Bytes) (last : UInt8) :
    decodeScriptNumAux (xs ++ [last]) =
      (natOfBytesLE xs + 256 ^ xs.length *
        (if last.toNat ≥ 128 then last.toNat - 128 else last.toNat),
       decide (last.toNat ≥ 128)) := by
  induction xs with
  | nil =>
    simp only [List.nil_append, decodeScriptNumAux, natOfBytesLE, List.length_nil, Nat.pow_zero,
      Nat.one_mul, Nat.zero_add]
    split <;> simp_all
  | cons b rest ih =>
    cases hrest : rest ++ [last] with
    | nil =>
      exact False.elim (List.append_ne_nil_of_right_ne_nil rest (by simp) hrest)
    | cons y ys =>
      simp only [List.cons_append, hrest, decodeScriptNumAux]
      rw [← hrest, ih]
      simp only [natOfBytesLE, List.length_cons, Nat.pow_succ]
      congr 1
      have hmul :
          256 * (natOfBytesLE rest +
            256 ^ rest.length * (if last.toNat ≥ 128 then last.toNat - 128 else last.toNat)) =
          256 * natOfBytesLE rest +
            256 ^ rest.length * 256 * (if last.toNat ≥ 128 then last.toNat - 128 else last.toNat) := by
        rw [Nat.mul_add]
        congr 1
        rw [← Nat.mul_assoc, Nat.mul_comm 256 (256 ^ rest.length)]
      omega

/-- **Theorem (`decode_encode_roundtrip`)**: Decoding `encodeScriptNum n` recovers `n` for all `n : Int`. -/
theorem decode_encode_roundtrip (n : Int) : decodeScriptNum (encodeScriptNum n) = n := by
  unfold encodeScriptNum
  split
  · next h0 =>
    subst h0
    rfl
  · next hne =>
    have hmag_ne : n.natAbs ≠ 0 := Int.natAbs_ne_zero.mpr hne
    obtain ⟨init, last, hraw, _hpos⟩ := bytesLEOfNat_last_pos n.natAbs hmag_ne
    have hsplit : splitLast (bytesLEOfNat n.natAbs) = some (init, last) :=
      (splitLast_eq_some_iff _ _ _).mpr hraw
    have hnat : natOfBytesLE (bytesLEOfNat n.natAbs) = n.natAbs :=
      natOfBytesLE_bytesLEOfNat n.natAbs
    have hnat_split : natOfBytesLE init + 256 ^ init.length * last.toNat = n.natAbs := by
      rw [← natOfBytesLE_append_singleton, ← hraw, hnat]
    simp only [hsplit]
    by_cases hhi : last.toNat ≥ 128
    · simp only [hhi, ↓reduceIte, decodeScriptNum]
      by_cases hneg : n < 0
      · simp only [decide_eq_true hneg, ↓reduceIte]
        rw [decodeScriptNumAux_append_singleton]
        have h80 : (0x80 : UInt8).toNat = 128 := rfl
        simp only [h80, ge_iff_le, Nat.le_refl, ↓reduceIte, Nat.sub_self, Nat.mul_zero,
          Nat.add_zero, decide_true, hnat]
        omega
      · simp only [decide_eq_false hneg, Bool.false_eq_true, ↓reduceIte]
        rw [decodeScriptNumAux_append_singleton]
        have h00 : (0x00 : UInt8).toNat = 0 := rfl
        simp only [h00, ge_iff_le, Nat.not_le.mpr (by decide : 0 < 128), ↓reduceIte,
          Nat.mul_zero, Nat.add_zero, decide_false, Bool.false_eq_true, hnat]
        omega
    · simp only [hhi, ↓reduceIte]
      by_cases hneg : n < 0
      · simp only [decide_eq_true hneg, ↓reduceIte, decodeScriptNum]
        rw [decodeScriptNumAux_append_singleton]
        have hlt : last.toNat < 128 := by omega
        have hbyte : (UInt8.ofNat (last.toNat + 128)).toNat = last.toNat + 128 := by
          rw [UInt8.toNat_ofNat']
          omega
        simp only [hbyte, ge_iff_le, Nat.le_add_left, ↓reduceIte, Nat.add_sub_cancel,
          decide_true, hnat_split]
        omega
      · simp only [decide_eq_false hneg, Bool.false_eq_true, ↓reduceIte, decodeScriptNum]
        rw [hraw, decodeScriptNumAux_append_singleton]
        simp only [hhi, ↓reduceIte, decide_false, Bool.false_eq_true, hnat_split]
        omega

/-! ## BCH `CastToBool` and Exact Zero / Negative-Zero Characterization -/

/-- Exact BCH consensus `CastToBool` (matches BCHN `interpreter.cpp::CastToBool`). -/
def castToBool : Bytes → Bool
  | [] => false
  | [b] => decide (b ≠ 0x00 ∧ b ≠ 0x80)
  | b :: b2 :: rest => decide (b ≠ 0x00) || castToBool (b2 :: rest)

theorem castToBool_eq_false_iff_mag_zero (bs : Bytes) :
    castToBool bs = false ↔ (decodeScriptNumAux bs).1 = 0 := by
  induction bs with
  | nil => simp [castToBool, decodeScriptNumAux]
  | cons b rest ih =>
    cases rest with
    | nil =>
      simp only [castToBool, decodeScriptNumAux, decide_eq_false_iff_not]
      have hb : b.toNat < 256 := b.toNat_lt
      constructor
      · intro h
        by_cases h0 : b = 0x00
        · subst h0; decide
        · by_cases h80 : b = 0x80
          · subst h80; decide
          · exact False.elim (h ⟨h0, h80⟩)
      · intro h ⟨h0, h80⟩
        split at h
        · next hge =>
          have h128 : b.toNat = (0x80 : UInt8).toNat := by
            have : (0x80 : UInt8).toNat = 128 := rfl
            omega
          exact h80 (UInt8.toNat_inj.mp h128)
        · next hlt =>
          have hz : b.toNat = (0x00 : UInt8).toNat := by
            have : (0x00 : UInt8).toNat = 0 := rfl
            omega
          exact h0 (UInt8.toNat_inj.mp hz)
    | cons b2 ys =>
      simp only [castToBool, decodeScriptNumAux, Bool.or_eq_false_iff,
        decide_eq_false_iff_not, Decidable.not_not, ih]
      constructor
      · rintro ⟨rfl, hhi⟩
        simp [hhi]
      · intro h
        have hb0 : b.toNat = (0x00 : UInt8).toNat := by
          have : (0x00 : UInt8).toNat = 0 := rfl
          omega
        have hhi0 : (decodeScriptNumAux (b2 :: ys)).1 = 0 := by omega
        exact ⟨UInt8.toNat_inj.mp hb0, hhi0⟩

theorem castToBool_eq_false_iff_decode_zero (bs : Bytes) :
    castToBool bs = false ↔ decodeScriptNum bs = 0 := by
  rw [castToBool_eq_false_iff_mag_zero]
  unfold decodeScriptNum
  cases h : decodeScriptNumAux bs with
  | mk mag neg =>
    cases neg <;> simp <;> omega

/-- **Theorem (`castToBool_zero_iff`)**: Exact structural characterization of all BCH false encodings:
`[]`, `[0x00]`, `[0x80]`, `[0x00, 0x80]`, `[0x00, ..., 0x00]`, `[0x00, ..., 0x80]`. -/
theorem castToBool_zero_iff (bs : Bytes) :
    castToBool bs = false ↔
      bs = [] ∨
        ∃ zeros last, bs = zeros ++ [last] ∧ (∀ z ∈ zeros, z = 0x00) ∧ (last = 0x00 ∨ last = 0x80) := by
  induction bs with
  | nil =>
    simp [castToBool]
  | cons b rest ih =>
    cases rest with
    | nil =>
      simp only [castToBool, decide_eq_false_iff_not]
      constructor
      · intro h
        right
        by_cases h0 : b = 0x00
        · exact ⟨[], b, rfl, by simp, Or.inl h0⟩
        · by_cases h80 : b = 0x80
          · exact ⟨[], b, rfl, by simp, Or.inr h80⟩
          · exact False.elim (h ⟨h0, h80⟩)
      · rintro (h | ⟨zeros, last, heq, _, hlast⟩)
        · cases h
        · cases zeros with
          | nil =>
            simp only [List.nil_append, List.cons.injEq, and_true] at heq
            subst heq
            intro ⟨h0, h80⟩
            rcases hlast with rfl | rfl
            · exact h0 rfl
            · exact h80 rfl
          | cons z zs =>
            simp only [List.cons_append, List.cons.injEq] at heq
            have hne := List.append_ne_nil_of_right_ne_nil zs (by simp : [last] ≠ [])
            exact False.elim (hne heq.2.symm)
    | cons b2 ys =>
      simp only [castToBool, Bool.or_eq_false_iff, decide_eq_false_iff_not, Decidable.not_not, ih]
      constructor
      · rintro ⟨rfl, hrest⟩
        rcases hrest with hnil | ⟨zeros, last, heq, hzeros, hlast⟩
        · cases hnil
        · right
          refine ⟨0x00 :: zeros, last, ?_, ?_, hlast⟩
          · simp [heq]
          · intro z hz
            simp only [List.mem_cons] at hz
            rcases hz with rfl | hz'
            · rfl
            · exact hzeros z hz'
      · rintro (hnil | ⟨zeros, last, heq, hzeros, hlast⟩)
        · cases hnil
        · cases zeros with
          | nil =>
            simp only [List.nil_append, List.cons.injEq] at heq
            cases heq.2
          | cons z zs =>
            simp only [List.cons_append, List.cons.injEq] at heq
            obtain ⟨rfl, heq2⟩ := heq
            refine ⟨hzeros b (by simp), Or.inr ⟨zs, last, heq2, ?_, hlast⟩⟩
            intro w hw
            exact hzeros w (List.mem_cons_of_mem b hw)

theorem castToBool_empty : castToBool [] = false := rfl
theorem castToBool_pos_zero : castToBool [0x00] = false := rfl
theorem castToBool_neg_zero : castToBool [0x80] = false := rfl
theorem castToBool_two_byte_neg_zero : castToBool [0x00, 0x80] = false := rfl
theorem castToBool_one : castToBool [0x01] = true := rfl
theorem castToBool_two : castToBool [0x02] = true := rfl

/-! ## Minimal Encoding Predicate (`IsMinimallyEncoded`) -/

/-- Exact BCH `CScriptNum::IsMinimallyEncoded` predicate.
A byte vector is minimal iff it is `[]` (zero), or its last byte has a non-zero low 7 bits,
or (length ≥ 2 and) its second-to-last byte has bit 7 (`0x80`) set. -/
def isMinimalScriptNum : Bytes → Bool
  | [] => true
  | [b] => decide (b.toNat % 128 ≠ 0)
  | [prev, last] => decide (last.toNat % 128 ≠ 0 ∨ prev.toNat ≥ 128)
  | _ :: b2 :: b3 :: rest => isMinimalScriptNum (b2 :: b3 :: rest)

theorem isMinimalScriptNum_append_two (xs : Bytes) (prev last : UInt8) :
    isMinimalScriptNum (xs ++ [prev, last]) = decide (last.toNat % 128 ≠ 0 ∨ prev.toNat ≥ 128) := by
  induction xs with
  | nil => rfl
  | cons a rest ih =>
    cases h : rest ++ [prev, last] with
    | nil =>
      exact False.elim (List.append_ne_nil_of_right_ne_nil rest (by simp) h)
    | cons y ys =>
      cases ys with
      | nil =>
        have hlen := congrArg List.length h
        simp at hlen
      | cons z zs =>
        simp only [List.cons_append, h, isMinimalScriptNum]
        rw [← h, ih]

theorem isMinimalScriptNum_append_singleton_of_mod_ne_zero (xs : Bytes) (last : UInt8)
    (hmod : last.toNat % 128 ≠ 0) :
    isMinimalScriptNum (xs ++ [last]) = true := by
  cases hsp : splitLast xs with
  | none =>
    cases xs with
    | nil => simp [isMinimalScriptNum, hmod]
    | cons x rest =>
      obtain ⟨init, l, hs, _⟩ := splitLast_cons x rest
      rw [hs] at hsp
      cases hsp
  | some p =>
    have heq := (splitLast_eq_some_iff xs p.1 p.2).mp hsp
    rw [heq, List.append_assoc]
    change isMinimalScriptNum (p.1 ++ [p.2, last]) = true
    rw [isMinimalScriptNum_append_two]
    simp [hmod]

/-- **Theorem (`encode_minimal`)**: `encodeScriptNum n` is always minimally encoded for every `n : Int`. -/
theorem encode_minimal (n : Int) : isMinimalScriptNum (encodeScriptNum n) = true := by
  unfold encodeScriptNum
  split
  · rfl
  · next hne =>
    have hmag_ne : n.natAbs ≠ 0 := Int.natAbs_ne_zero.mpr hne
    obtain ⟨init, last, hraw, hpos⟩ := bytesLEOfNat_last_pos n.natAbs hmag_ne
    have hsplit : splitLast (bytesLEOfNat n.natAbs) = some (init, last) :=
      (splitLast_eq_some_iff _ _ _).mpr hraw
    simp only [hsplit]
    by_cases hhi : last.toNat ≥ 128
    · simp only [hhi, ↓reduceIte]
      rw [hraw, List.append_assoc]
      change isMinimalScriptNum (init ++ [last, if decide (n < 0) then 0x80 else 0x00]) = true
      rw [isMinimalScriptNum_append_two]
      simp [hhi]
    · simp only [hhi, ↓reduceIte]
      have hlt : last.toNat < 128 := by omega
      by_cases hneg : n < 0
      · simp only [decide_eq_true hneg, ↓reduceIte]
        apply isMinimalScriptNum_append_singleton_of_mod_ne_zero
        have hbyte : (UInt8.ofNat (last.toNat + 128)).toNat = last.toNat + 128 := by
          rw [UInt8.toNat_ofNat']
          omega
        omega
      · simp only [decide_eq_false hneg, Bool.false_eq_true, ↓reduceIte]
        rw [hraw]
        apply isMinimalScriptNum_append_singleton_of_mod_ne_zero
        omega

/-! ## BCH `OP_NUM2BIN` Semantics and Bounds Soundness -/

/-- Exact BCH `OP_NUM2BIN` byte-width padding / sign-extension (matches BCHN `interpreter.cpp`). -/
def num2bin (v : Bytes) (size : Nat) : Option Bytes :=
  let minV := encodeScriptNum (decodeScriptNum v)
  if minV.length > size then
    none
  else if minV.length == size then
    some minV
  else
    match splitLast minV with
    | none => some (List.replicate size 0x00)
    | some (init, last) =>
      let neg := decide (last.toNat ≥ 128)
      let cleared : UInt8 := if neg then UInt8.ofNat (last.toNat - 128) else last
      let signByte : UInt8 := if neg then 0x80 else 0x00
      let padZeros := List.replicate (size - minV.length - 1) 0x00
      some (init ++ [cleared] ++ padZeros ++ [signByte])

theorem num2bin_zero (size : Nat) : num2bin [] size = some (List.replicate size 0x00) := by
  unfold num2bin
  have hmin : encodeScriptNum (decodeScriptNum []) = [] := rfl
  simp only [hmin, List.length_nil, gt_iff_lt, Nat.not_lt_zero, ↓reduceIte]
  cases size with
  | zero => simp
  | succ k => simp [splitLast]

theorem num2bin_length {v out : Bytes} {size : Nat} (h : num2bin v size = some out) :
    out.length = size := by
  unfold num2bin at h
  dsimp only at h
  split at h
  · cases h
  · split at h
    · next _ heq =>
      simp only [Option.some.injEq] at h
      subst h
      exact beq_iff_eq.mp heq
    · next hgt hne =>
      cases hsp : splitLast (encodeScriptNum (decodeScriptNum v)) with
      | none =>
        simp [hsp] at h
        subst h
        simp
      | some p =>
        simp only [hsp, Option.some.injEq] at h
        subst h
        have heq := (splitLast_eq_some_iff _ p.1 p.2).mp hsp
        have hlen : (encodeScriptNum (decodeScriptNum v)).length = p.1.length + 1 := by
          rw [heq]; simp
        have hlt : (encodeScriptNum (decodeScriptNum v)).length < size := by
          have hne' : (encodeScriptNum (decodeScriptNum v)).length ≠ size :=
            bne_iff_ne.mp (by simpa using hne)
          omega
        simp only [List.length_append, List.length_cons, List.length_nil, List.length_replicate]
        omega

/-- `OP_NUM2BIN` preserves the signed-magnitude integer value whenever it succeeds. -/
theorem decode_num2bin {v out : Bytes} {size : Nat} (h : num2bin v size = some out) :
    decodeScriptNum out = decodeScriptNum v := by
  unfold num2bin at h
  dsimp only at h
  split at h
  · cases h
  · split at h
    · simp only [Option.some.injEq] at h
      subst h
      exact decode_encode_roundtrip _
    · cases hsp : splitLast (encodeScriptNum (decodeScriptNum v)) with
      | none =>
        simp only [hsp, Option.some.injEq] at h
        subst h
        have hnil : encodeScriptNum (decodeScriptNum v) = [] := by
          cases hm : encodeScriptNum (decodeScriptNum v) with
          | nil => rfl
          | cons x rest =>
            obtain ⟨i, l, hs, _⟩ := splitLast_cons x rest
            rw [hm, hs] at hsp
            cases hsp
        have hv0 : decodeScriptNum v = 0 := by
          have hr := decode_encode_roundtrip (decodeScriptNum v)
          rw [hnil] at hr
          exact hr.symm
        rw [hv0]
        -- All-zero byte array decodes to 0
        have hcast : castToBool (List.replicate size 0x00) = false := by
          rw [castToBool_zero_iff]
          cases size with
          | zero => left; rfl
          | succ k =>
            right
            refine ⟨List.replicate k 0x00, 0x00, ?_, ?_, Or.inl rfl⟩
            · exact List.replicate_succ'.symm ▸ rfl
            · intro z hz
              exact (List.mem_replicate.mp hz).2
        exact (castToBool_eq_false_iff_decode_zero _).mp hcast
      | some p =>
        simp only [hsp, Option.some.injEq] at h
        subst h
        have heq := (splitLast_eq_some_iff _ p.1 p.2).mp hsp
        have hrt := decode_encode_roundtrip (decodeScriptNum v)
        rw [← hrt, heq]
        unfold decodeScriptNum
        rw [decodeScriptNumAux_append_singleton]
        rw [decodeScriptNumAux_append_singleton]
        rw [natOfBytesLE_append_zeros, natOfBytesLE_append_singleton]
        by_cases hneg : p.2.toNat ≥ 128
        · have h80 : (0x80 : UInt8).toNat = 128 := rfl
          have hclr : (UInt8.ofNat (p.2.toNat - 128)).toNat = p.2.toNat - 128 := by
            have hlt256 : p.2.toNat < 256 := p.2.toNat_lt
            rw [UInt8.toNat_ofNat']
            omega
          simp [hneg, h80, hclr]
        · have h00 : (0x00 : UInt8).toNat = 0 := rfl
          simp [hneg, h00]

/-- General `OP_NUM2BIN` top-byte-zero bounds theorem:
If `num2bin (encodeScriptNum v) (k + 1) = some out` and the final byte `out[k]` is `0x00`,
then `0 ≤ v` and `v < 2^(8 * k)` with zero sign-byte ambiguity! -/
theorem num2bin_last_zero_bounds (v : Int) (k : Nat) (out : Bytes)
    (hnum : num2bin (encodeScriptNum v) (k + 1) = some out)
    (hsplit : out.drop k = [0x00]) :
    0 ≤ v ∧ v < (2 ^ (8 * k) : Int) := by
  have hlen : out.length = k + 1 := num2bin_length hnum
  have hdec : decodeScriptNum out = v := by
    rw [decode_num2bin hnum, decode_encode_roundtrip]
  have hout : out = out.take k ++ [0x00] := by
    rw [← hsplit]
    exact (List.take_append_drop k out).symm
  have htake_len : (out.take k).length = k := by
    simp [List.length_take, hlen]
  have hval : decodeScriptNum out = (natOfBytesLE (out.take k) : Int) := by
    conv => lhs; rw [hout]
    unfold decodeScriptNum
    rw [decodeScriptNumAux_append_singleton]
    have h00 : (0x00 : UInt8).toNat = 0 := rfl
    simp [h00]
  have hlt_nat : natOfBytesLE (out.take k) < 256 ^ k := by
    have h1 := natOfBytesLE_lt (out.take k)
    rwa [htake_len] at h1
  have hpow : (256 : Nat) ^ k = 2 ^ (8 * k) := by
    have h256 : (256 : Nat) = 2 ^ 8 := by decide
    rw [h256, ← Nat.pow_mul]
  rw [hpow] at hlt_nat
  rw [hval] at hdec
  subst hdec
  constructor
  · exact Int.natCast_nonneg _
  · have hcast : ((natOfBytesLE (out.take k) : Nat) : Int) < ((2 ^ (8 * k) : Nat) : Int) :=
      Int.ofNat_lt.mpr hlt_nat
    simpa [Int.natCast_pow] using hcast

end CashVM
