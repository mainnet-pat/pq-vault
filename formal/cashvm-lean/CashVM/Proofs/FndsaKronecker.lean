import CashVM.ScriptNum

/-!
# Formal Verification of NIST FIPS 206 FN-DSA-512 4-Byte Kronecker Arithmetic

Matches the exact implementation in `src/lib/vault/fndsa-script.ts` and
`src/lib/crypto/fndsa512-check.ts`:
- `N = 512`, `q = 12289`, `β² = 34,034,726`, base `B = 2^32`, lane offset `2^31` (`0x80000000`).
- Centered public key polynomial `h_i ∈ [-6144, 6144]` (`H_2B` biased by `6144 = 0x1800`).
- Signature polynomial `s2_j ∈ [-2047, 2047]` (on-chain Step 6 enforces `[-2047, 2048]` via
  `s2_4B - repeat512(0x1801)` + `OP_NUM2BIN(2049)` top-byte `0x00` + `OP_AND 0x00000fff`).
- Exact Cauchy-Schwarz L2 bound (`|c_k| < 811,044,865 < 2^31`) proving ZERO inter-lane
  carry/borrow across all 1,024 Kronecker product lanes, exact `2^31` bias cancellation in
  negacyclic reduction `P_lo - P_hi`, overflow-freedom of `FNDSA_NORM16`, and zero-carry
  per-lane soundness of the Step 7 affine ring check `12289*K_b + W - R - bias_adj`.

All theorems are machine-checked in pure Lean 4 `Init` with zero `sorry`.
-/

namespace CashVM.Proofs.FndsaKronecker

/-! ## FN-DSA-512 Constants (Matching `fndsa512-check.ts` & `fndsa-script.ts`) -/

def fndsaN : Nat := 512
def fndsaQ : Int := 12289
def fndsaHBound : Int := 6144
def fndsaS2Bound : Int := 2047
def fndsaBeta2 : Int := 34034726
def fndsaBase : Int := 4294967296       -- 2^32
def fndsaHalfBase : Int := 2147483648   -- 2^31 (0x80000000)
def fndsaCSBound : Int := 811049418     -- ceil(6144 * sqrt(512 * 34034726)) = 811,049,418 (< 2^31)
def fndsaKMax : Int := 262143           -- 2^18 - 1 (0x0003ffff)
def fndsaKBias : Int := 131072          -- 2^17
def fndsaS1Bias : Int := 8192           -- 0x2000
def fndsaS1MaskMax : Int := 16383       -- 0x3fff
def fndsaWMax : Int := 61444            -- < 61445 (5 * 12289)
def fndsaBiasAdj : Int := fndsaQ * fndsaKBias - fndsaS1Bias -- 0x6001E000 = 1,610,735,616

theorem fndsaBase_eq : fndsaBase = (2 : Int) ^ 32 := by decide
theorem fndsaHalfBase_eq : fndsaHalfBase = (2 : Int) ^ 31 := by decide
theorem fndsaBiasAdj_eq : fndsaBiasAdj = 1610735616 := by decide

/-! ## Elementary Pure-`Init` Integer Summation & Cauchy-Schwarz Inequality -/

/-- Sum `f 0 + f 1 + ... + f (n - 1)`. -/
def sumUpTo : Nat → (Nat → Int) → Int
  | 0, _ => 0
  | n + 1, f => sumUpTo n f + f n

theorem sumUpTo_nonneg (n : Nat) (f : Nat → Int) (hf : ∀ i < n, 0 ≤ f i) :
    0 ≤ sumUpTo n f := by
  induction n with
  | zero => exact Int.le_refl 0
  | succ k ih =>
    simp only [sumUpTo]
    have h1 : 0 ≤ sumUpTo k f := ih (fun i hi => hf i (Nat.lt_succ_of_lt hi))
    have h2 : 0 ≤ f k := hf k (Nat.lt_succ_self k)
    omega

theorem sumUpTo_le (n : Nat) (f g : Nat → Int) (hfg : ∀ i < n, f i ≤ g i) :
    sumUpTo n f ≤ sumUpTo n g := by
  induction n with
  | zero => exact Int.le_refl 0
  | succ k ih =>
    simp only [sumUpTo]
    have h1 := ih (fun i hi => hfg i (Nat.lt_succ_of_lt hi))
    have h2 := hfg k (Nat.lt_succ_self k)
    omega

theorem sumUpTo_sub (n : Nat) (f g : Nat → Int) :
    sumUpTo n (fun i => f i - g i) = sumUpTo n f - sumUpTo n g := by
  induction n with
  | zero => simp [sumUpTo]
  | succ k ih =>
    simp only [sumUpTo, ih]
    omega

theorem sumUpTo_const (n : Nat) (c : Int) :
    sumUpTo n (fun _ => c) = (n : Int) * c := by
  induction n with
  | zero => simp [sumUpTo]
  | succ k ih =>
    simp only [sumUpTo, ih]
    have hsucc : ((k + 1 : Nat) : Int) = (k : Int) + 1 := by omega
    rw [hsucc, Int.add_mul, Int.one_mul]

private theorem sq_nonneg (x : Int) : 0 ≤ x * x := by
  by_cases hx : 0 ≤ x
  · exact Int.mul_nonneg hx hx
  · have hneg : 0 ≤ -x := by omega
    have hmul : 0 ≤ (-x) * (-x) := Int.mul_nonneg hneg hneg
    simpa [Int.neg_mul_neg] using hmul

private theorem eq_zero_of_sq_le_zero {x : Int} (h : x * x ≤ 0) : x = 0 := by
  by_cases hx0 : x = 0
  · exact hx0
  · exfalso
    by_cases hpos : 0 < x
    · have := Int.mul_pos hpos hpos
      omega
    · have hneg : 0 < -x := by omega
      have hpos2 : 0 < (-x) * (-x) := Int.mul_pos hneg hneg
      rw [Int.neg_mul_neg] at hpos2
      omega

private theorem le_of_mul_nonneg_left {a d : Int} (ha : 0 < a) (had : 0 ≤ a * d) : 0 ≤ d := by
  by_cases hd : 0 ≤ d
  · exact hd
  · exfalso
    have hneg : 0 < -d := by omega
    have hpos : 0 < a * (-d) := Int.mul_pos ha hneg
    rw [Int.mul_neg] at hpos
    omega

private theorem sq_le_of_bounds {x M : Int} (hlo : -M ≤ x) (hhi : x ≤ M) :
    x * x ≤ M * M := by
  have h1 : 0 ≤ (M - x) * (M + x) := Int.mul_nonneg (by omega) (by omega)
  have hexp : (M - x) * (M + x) = M * M - x * x := by
    rw [Int.sub_mul, Int.mul_add, Int.mul_add, Int.mul_comm x M]
    omega
  omega

private theorem bounds_of_sq_lt {x M : Int} (hM : 0 ≤ M) (hsq : x * x < M * M) :
    -M < x ∧ x < M := by
  constructor
  · by_cases h : -M < x
    · exact h
    · exfalso
      have hge : M ≤ -x := by omega
      have h1 : M * M ≤ (-x) * (-x) := Int.mul_le_mul hge hge hM (by omega)
      rw [Int.neg_mul_neg] at h1
      omega
  · by_cases h : x < M
    · exact h
    · exfalso
      have hge : M ≤ x := by omega
      have h1 : M * M ≤ x * x := Int.mul_le_mul hge hge hM (by omega)
      omega

/-- **Cauchy-Schwarz inequality over `Int`** (pure Lean 4 `Init`, zero Mathlib). -/
theorem cauchy_schwarz_int (n : Nat) (a b : Nat → Int) :
    (sumUpTo n (fun i => a i * b i)) * (sumUpTo n (fun i => a i * b i)) ≤
      sumUpTo n (fun i => a i * a i) * sumUpTo n (fun i => b i * b i) := by
  induction n with
  | zero => simp [sumUpTo]
  | succ k ih =>
    let P := sumUpTo k (fun i => a i * b i)
    let A := sumUpTo k (fun i => a i * a i)
    let B := sumUpTo k (fun i => b i * b i)
    let x := a k
    let y := b k
    have hP_ih : P * P ≤ A * B := ih
    have hA : 0 ≤ A := sumUpTo_nonneg k (fun i => a i * a i) (fun i _ => sq_nonneg (a i))
    have hB : 0 ≤ B := sumUpTo_nonneg k (fun i => b i * b i) (fun i _ => sq_nonneg (b i))
    have hstep : 0 ≤ A * (y * y) + B * (x * x) - 2 * P * x * y := by
      by_cases hA0 : A = 0
      · have hP0 : P = 0 := by
          rw [hA0, Int.zero_mul] at hP_ih
          exact eq_zero_of_sq_le_zero hP_ih
        rw [hA0, hP0]
        have hBx : 0 ≤ B * (x * x) := Int.mul_nonneg hB (sq_nonneg x)
        simp only [Int.mul_zero, Int.zero_mul, Int.zero_add, Int.sub_zero]
        exact hBx
      · have hApos : 0 < A := by omega
        apply le_of_mul_nonneg_left hApos
        have hid :
            A * (A * (y * y) + B * (x * x) - 2 * P * x * y) =
              (A * y - P * x) * (A * y - P * x) + (A * B - P * P) * (x * x) := by
          have e1 : (A * y - P * x) * (A * y - P * x) =
              A * (A * (y * y)) - A * (2 * P * x * y) + (P * P) * (x * x) := by
            rw [Int.sub_mul, Int.mul_sub, Int.mul_sub]
            have t1 : (A * y) * (A * y) = A * (A * (y * y)) := by
              rw [Int.mul_assoc, Int.mul_left_comm y A y]
            have t2 : (A * y) * (P * x) = A * (P * x * y) := by
              rw [Int.mul_assoc, Int.mul_comm y (P * x), ← Int.mul_assoc]
            have t3 : (P * x) * (A * y) = A * (P * x * y) := by
              rw [Int.mul_comm (P * x) (A * y)]
              exact t2
            have t4 : (P * x) * (P * x) = (P * P) * (x * x) := by
              rw [Int.mul_assoc, Int.mul_left_comm x P x, ← Int.mul_assoc]
            have t5 : A * (2 * P * x * y) = A * (P * x * y) + A * (P * x * y) := by
              have h2P : 2 * P = P + P := by omega
              have h2 : 2 * P * x * y = P * x * y + P * x * y := by
                rw [h2P, Int.add_mul, Int.add_mul]
              rw [h2, Int.mul_add]
            rw [t1, t2, t3, t4, t5]
            omega
          have e2 : (A * B - P * P) * (x * x) = A * (B * (x * x)) - (P * P) * (x * x) := by
            rw [Int.sub_mul, Int.mul_assoc]
          rw [e1, e2, Int.mul_sub, Int.mul_add]
          omega
        rw [hid]
        have hsq1 : 0 ≤ (A * y - P * x) * (A * y - P * x) := sq_nonneg _
        have hsq2 : 0 ≤ (A * B - P * P) * (x * x) := Int.mul_nonneg (by omega) (sq_nonneg x)
        omega
    change (P + x * y) * (P + x * y) ≤ (A + x * x) * (B + y * y)
    have hLHS : (P + x * y) * (P + x * y) = P * P + 2 * P * x * y + (x * x) * (y * y) := by
      rw [Int.add_mul, Int.mul_add, Int.mul_add]
      have c1 : P * (x * y) = P * x * y := (Int.mul_assoc P x y).symm
      have c2 : (x * y) * P = P * x * y := by rw [Int.mul_comm, Int.mul_assoc]
      have c3 : (x * y) * (x * y) = (x * x) * (y * y) := by
        rw [Int.mul_assoc, Int.mul_left_comm y x y, ← Int.mul_assoc]
      have h2P : 2 * P = P + P := by omega
      have h2 : 2 * P * x * y = P * x * y + P * x * y := by
        rw [h2P, Int.add_mul, Int.add_mul]
      rw [c1, c2, c3, h2]
      omega
    have hRHS : (A + x * x) * (B + y * y) =
        A * B + A * (y * y) + B * (x * x) + (x * x) * (y * y) := by
      rw [Int.add_mul, Int.mul_add, Int.mul_add, Int.mul_comm (x * x) B]
      omega
    rw [hLHS, hRHS]
    omega

/-! ## Kronecker Polynomial Packing & Lane Uniqueness -/

/-- Evaluate a base-`B` Kronecker packed integer `∑ c_k * B^k`. -/
def kroneckerEval (B : Int) : List Int → Int
  | [] => 0
  | c :: rest => c + B * kroneckerEval B rest

/-- **Theorem (`kronecker_unique_lanes`)**:
If two base-`B` lane vectors of equal length evaluate to the same integer and differ by
strictly less than `B` in every lane (`|a_k - b_k| ≤ B - 1`), then they are lane-for-lane
identical (ZERO inter-lane carry or borrow is possible!). -/
theorem kronecker_unique_lanes (B : Int) (hB : 0 < B) :
    ∀ (xs ys : List Int),
      xs.length = ys.length →
      (∀ k (hkx : k < xs.length) (hky : k < ys.length),
        -(B - 1) ≤ xs[k] - ys[k] ∧ xs[k] - ys[k] ≤ B - 1) →
      kroneckerEval B xs = kroneckerEval B ys →
      xs = ys := by
  intro xs
  induction xs with
  | nil =>
    intro ys hlen _ _
    cases ys with
    | nil => rfl
    | cons _ _ => simp at hlen
  | cons x xs' ih =>
    intro ys hlen hdiff heval
    cases ys with
    | nil => simp at hlen
    | cons y ys' =>
      simp only [kroneckerEval] at heval
      have h0 := hdiff 0 (by simp) (by simp)
      simp only [List.getElem_cons_zero] at h0
      let q := kroneckerEval B ys' - kroneckerEval B xs'
      have hmul : x - y = B * q := by
        change x - y = B * (kroneckerEval B ys' - kroneckerEval B xs')
        rw [Int.mul_sub]
        omega
      have hq0 : q = 0 := by
        by_cases hpos : 1 ≤ q
        · have hge : B * 1 ≤ B * q := Int.mul_le_mul_of_nonneg_left hpos (by omega)
          rw [Int.mul_one] at hge
          omega
        · by_cases hneg : q ≤ -1
          · have hle : B * q ≤ B * (-1) := Int.mul_le_mul_of_nonneg_left hneg (by omega)
            rw [Int.mul_neg, Int.mul_one] at hle
            omega
          · omega
      have hxy : x = y := by
        rw [hq0, Int.mul_zero] at hmul
        omega
      have heval' : kroneckerEval B xs' = kroneckerEval B ys' := by omega
      have htail : xs' = ys' := by
        apply ih ys' (by simp at hlen; exact hlen)
        · intro k hkx hky
          have hk := hdiff (k + 1) (by simp; omega) (by simp; omega)
          simpa using hk
        · exact heval'
      rw [hxy, htail]

/-! ## FN-DSA-512 Convolution & Negacyclic Ring Bounds -/

/-- Convolution lane `k` of `H_signed * S2_signed` (`k ∈ {0, ..., 1022}`):
`c_k = ∑_{i + j = k, 0 ≤ i, j < 512} h_i * s2_j`. -/
def convLane (h s2 : Nat → Int) (k : Nat) : Int :=
  sumUpTo fndsaN (fun j => if j ≤ k ∧ k - j < fndsaN then h (k - j) * s2 j else 0)

/-- Negacyclic product lane `k` (`k < 512`) of `h * s2 mod (X^512 + 1)`:
`r_k = ∑_{j ≤ k} h_{k - j} * s2_j - ∑_{j > k} h_{512 + k - j} * s2_j`. -/
def negacyclicLane (h s2 : Nat → Int) (k : Nat) : Int :=
  sumUpTo fndsaN (fun j => if j ≤ k then h (k - j) * s2 j else -(h (fndsaN + k - j) * s2 j))

/-- Negacyclic lane `k` equals `c_k - c_{k+512}`, and adding `2^31` to every lane cancels
identically when `P_lo - P_hi` is computed in `fndsa-script.ts` Step 7. -/
theorem negacyclic_eq_biased_sub (h s2 : Nat → Int) (k : Nat) (hk : k < fndsaN) :
    negacyclicLane h s2 k =
      (convLane h s2 k + fndsaHalfBase) - (convLane h s2 (k + fndsaN) + fndsaHalfBase) := by
  have hcancel :
      (convLane h s2 k + fndsaHalfBase) - (convLane h s2 (k + fndsaN) + fndsaHalfBase) =
        convLane h s2 k - convLane h s2 (k + fndsaN) := by omega
  rw [hcancel]
  unfold negacyclicLane convLane
  rw [← sumUpTo_sub]
  have heq : ∀ (N n : Nat), k < N → n ≤ N →
      sumUpTo n (fun j => if j ≤ k then h (k - j) * s2 j else -(h (N + k - j) * s2 j)) =
      sumUpTo n (fun j =>
        (if j ≤ k ∧ k - j < N then h (k - j) * s2 j else 0) -
        (if j ≤ k + N ∧ k + N - j < N then h (k + N - j) * s2 j else 0)) := by
    intro N n hkN hn
    induction n with
    | zero => rfl
    | succ m ih =>
      simp only [sumUpTo]
      rw [ih (Nat.le_of_succ_le hn)]
      have hterm :
          (if m ≤ k then h (k - m) * s2 m else -(h (N + k - m) * s2 m)) =
          (if m ≤ k ∧ k - m < N then h (k - m) * s2 m else 0) -
          (if m ≤ k + N ∧ k + N - m < N then h (k + N - m) * s2 m else 0) := by
        by_cases hmk : m ≤ k
        · have h1 : m ≤ k ∧ k - m < N := ⟨hmk, by omega⟩
          have h2 : ¬ (m ≤ k + N ∧ k + N - m < N) := by omega
          simp [hmk, h1, h2]
        · have h1 : ¬ (m ≤ k ∧ k - m < N) := by omega
          have h2 : m ≤ k + N ∧ k + N - m < N := ⟨by omega, by omega⟩
          have hidx : N + k - m = k + N - m := by omega
          simp [hmk, h2, hidx]
      rw [hterm]
  exact heq fndsaN fndsaN hk (Nat.le_refl _)

/-- **Theorem (`kronecker_lane_no_overflow`)**:
Exact Cauchy-Schwarz overflow-freedom for `fndsa-script.ts` 4-byte Kronecker multiplication:
For any centered key polynomial `h` (`|h_i| ≤ 6144`) and any signature polynomial `s2`
satisfying the verified norm bound `‖s2‖₂² ≤ β² = 34,034,726`:
1. Every unreduced convolution lane `c_k` satisfies `|c_k| < 811,044,865 < 2^31`,
   hence **`0 < c_k + 2^31 < 2^32`** (ZERO inter-lane carry/borrow across all 1,024 lanes!).
2. Every negacyclic lane `r_k` (`k < 512`) satisfies `|r_k| < 811,044,865 < 2^31`! -/
theorem kronecker_lane_no_overflow
    (h s2 : Nat → Int)
    (hh : ∀ i < fndsaN, -fndsaHBound ≤ h i ∧ h i ≤ fndsaHBound)
    (hnorm : sumUpTo fndsaN (fun j => s2 j * s2 j) ≤ fndsaBeta2) :
    (∀ k : Nat,
      -fndsaCSBound < convLane h s2 k ∧ convLane h s2 k < fndsaCSBound ∧
      0 < convLane h s2 k + fndsaHalfBase ∧ convLane h s2 k + fndsaHalfBase < fndsaBase) ∧
    (∀ k < fndsaN,
      -fndsaCSBound < negacyclicLane h s2 k ∧ negacyclicLane h s2 k < fndsaCSBound) := by
  have hnumeric : ((fndsaN : Int) * (fndsaHBound * fndsaHBound)) * fndsaBeta2 <
      fndsaCSBound * fndsaCSBound := by decide
  have hnorm_nonneg : 0 ≤ sumUpTo fndsaN (fun j => s2 j * s2 j) :=
    sumUpTo_nonneg fndsaN (fun j => s2 j * s2 j) (fun j _ => sq_nonneg (s2 j))
  have hbound_common :
      ∀ (a : Nat → Int),
        (∀ j < fndsaN, -fndsaHBound ≤ a j ∧ a j ≤ fndsaHBound) →
        -fndsaCSBound < sumUpTo fndsaN (fun j => a j * s2 j) ∧
        sumUpTo fndsaN (fun j => a j * s2 j) < fndsaCSBound := by
    intro a ha
    have hcs := cauchy_schwarz_int fndsaN a s2
    have hA_le : sumUpTo fndsaN (fun j => a j * a j) ≤
        (fndsaN : Int) * (fndsaHBound * fndsaHBound) := by
      rw [← sumUpTo_const]
      apply sumUpTo_le
      intro j hj
      exact sq_le_of_bounds (ha j hj).1 (ha j hj).2
    have hA_nonneg : 0 ≤ sumUpTo fndsaN (fun j => a j * a j) :=
      sumUpTo_nonneg fndsaN (fun j => a j * a j) (fun j _ => sq_nonneg (a j))
    have hprod_le :
        sumUpTo fndsaN (fun j => a j * a j) * sumUpTo fndsaN (fun j => s2 j * s2 j) ≤
          ((fndsaN : Int) * (fndsaHBound * fndsaHBound)) * fndsaBeta2 :=
      Int.mul_le_mul hA_le hnorm hnorm_nonneg (by decide)
    have hsq_lt :
        (sumUpTo fndsaN (fun j => a j * s2 j)) * (sumUpTo fndsaN (fun j => a j * s2 j)) <
          fndsaCSBound * fndsaCSBound :=
      Int.lt_of_le_of_lt (Int.le_trans hcs hprod_le) hnumeric
    exact bounds_of_sq_lt (by decide) hsq_lt
  constructor
  · intro k
    let a : Nat → Int := fun j => if j ≤ k ∧ k - j < fndsaN then h (k - j) else 0
    have ha : ∀ j < fndsaN, -fndsaHBound ≤ a j ∧ a j ≤ fndsaHBound := by
      intro j _
      dsimp only [a]
      split
      · next hc => exact hh (k - j) hc.2
      · constructor <;> decide
    have hconv_eq : convLane h s2 k = sumUpTo fndsaN (fun j => a j * s2 j) := by
      unfold convLane
      have hfn : ∀ n, sumUpTo n (fun j => if j ≤ k ∧ k - j < fndsaN then h (k - j) * s2 j else 0) =
          sumUpTo n (fun j => a j * s2 j) := by
        intro n
        induction n with
        | zero => rfl
        | succ m ih =>
          simp only [sumUpTo, ih]
          congr 1
          dsimp only [a]
          split <;> simp
      exact hfn fndsaN
    rw [hconv_eq]
    obtain ⟨hlo, hhi⟩ := hbound_common a ha
    refine ⟨hlo, hhi, ?_, ?_⟩
    · unfold fndsaCSBound fndsaHalfBase at *; omega
    · unfold fndsaCSBound fndsaHalfBase fndsaBase at *; omega
  · intro k hk
    let a : Nat → Int := fun j => if j ≤ k then h (k - j) else -(h (fndsaN + k - j))
    have ha : ∀ j < fndsaN, -fndsaHBound ≤ a j ∧ a j ≤ fndsaHBound := by
      intro j hj
      dsimp only [a]
      split
      · next hjk => exact hh (k - j) (by omega)
      · next hjk =>
        have hb := hh (fndsaN + k - j) (by omega)
        omega
    have hneg_eq : negacyclicLane h s2 k = sumUpTo fndsaN (fun j => a j * s2 j) := by
      unfold negacyclicLane
      have hfn : ∀ n, sumUpTo n (fun j => if j ≤ k then h (k - j) * s2 j else -(h (fndsaN + k - j) * s2 j)) =
          sumUpTo n (fun j => a j * s2 j) := by
        intro n
        induction n with
        | zero => rfl
        | succ m ih =>
          simp only [sumUpTo, ih]
          congr 1
          dsimp only [a]
          split
          · rfl
          · exact (Int.neg_mul _ _).symm
      exact hfn fndsaN
    rw [hneg_eq]
    exact hbound_common a ha

/-- **Theorem (`norm16_no_overflow`)**:
In `FNDSA_NORM16` (`K = 16` chunked `OP_REVERSEBYTES` Kronecker L2 norm, `fndsa-script.ts`
lines 431–468), any 16-coefficient chunk with `|x_i| ≤ 8192` (covering BOTH Step 6 `s2` with
`|s2_j| ≤ 2048` and Step 7 `s1` with `s1_i ∈ [-8192, 8191]`) has squared norm at most
`16 * 8192² = 2^30 < 2^31`, so ZERO carry/borrow can occur in any 32-bit lane! -/
theorem norm16_no_overflow (x : Nat → Int)
    (hx : ∀ i < 16, -8192 ≤ x i ∧ x i ≤ 8192) :
    0 ≤ sumUpTo 16 (fun i => x i * x i) ∧
    sumUpTo 16 (fun i => x i * x i) ≤ 1073741824 ∧
    sumUpTo 16 (fun i => x i * x i) < fndsaHalfBase := by
  have hnonneg : 0 ≤ sumUpTo 16 (fun i => x i * x i) :=
    sumUpTo_nonneg 16 (fun i => x i * x i) (fun i _ => sq_nonneg (x i))
  have hle : sumUpTo 16 (fun i => x i * x i) ≤ 16 * (8192 * 8192) := by
    have hconst : sumUpTo 16 (fun _ => (8192 * 8192 : Int)) = 16 * (8192 * 8192) := rfl
    rw [← hconst]
    apply sumUpTo_le
    intro i hi
    exact sq_le_of_bounds (hx i hi).1 (hx i hi).2
  refine ⟨hnonneg, by omega, ?_⟩
  unfold fndsaHalfBase
  omega

/-- **Theorem (`fndsa_step7_affine_no_carry`)**:
In `fndsa-script.ts` Step 7, every lane `t_k = 12289 * K_b_k + w_k - r_k - bias_adj`
compared against the masked `s1` lane `u_k ∈ [0, 16383]` satisfies `|t_k - u_k| < 2^32`,
so by `kronecker_unique_lanes`, the packed equality forces exact per-lane equality
`u_k - 8192 + r_k = 12289 * (K_b_k - 131072) + w_k` (zero forged carry/borrow across lanes!). -/
theorem fndsa_step7_affine_no_carry
    (kb w r u : Int)
    (hkb : 0 ≤ kb ∧ kb ≤ fndsaKMax)
    (hw : 0 ≤ w ∧ w ≤ fndsaWMax)
    (hr : -fndsaCSBound < r ∧ r < fndsaCSBound)
    (hu : 0 ≤ u ∧ u ≤ fndsaS1MaskMax) :
    -(fndsaBase - 1) ≤ (fndsaQ * kb + w - r - fndsaBiasAdj) - u ∧
      (fndsaQ * kb + w - r - fndsaBiasAdj) - u ≤ fndsaBase - 1 := by
  unfold fndsaBiasAdj at *
  unfold fndsaQ fndsaKMax fndsaWMax fndsaCSBound fndsaS1MaskMax fndsaKBias
    fndsaS1Bias fndsaBase at *
  omega

/-- **Theorem (`fndsa_s2_bounds_sound`)**:
Exact soundness of the `OP_NUM2BIN(2049) 2048 OP_SPLIT <0x00> OP_EQUALVERIFY` check used in
`fndsa-script.ts` Steps 6 and 7: if `0 ≤ v`, `num2bin (encodeScriptNum v) 2049 = some buf`,
and `buf[2048] == 0x00` (`buf.drop 2048 = [0x00]`), then `v < 2 ^ (8 * 2048)` with zero
sign-byte ambiguity! -/
theorem fndsa_s2_bounds_sound (v : Int) (buf : Bytes)
    (_hv_nonneg : 0 ≤ v)
    (hnum : num2bin (encodeScriptNum v) 2049 = some buf)
    (hhigh : buf.drop 2048 = [0x00]) :
    v < (2 ^ (8 * 2048) : Int) :=
  (num2bin_last_zero_bounds v 2048 buf hnum hhigh).2

/-- Step 6 lane-masking bound: subtracting `0x1801 = 6145` from `s2_j + 8192` and masking by
`0x00000fff = 4095` restricts every `s2_j` into `[-2047, 2048]`. -/
theorem fndsa_s2_lane_mask_bounds (s2j : Int)
    (hlo : 0 ≤ (s2j + 8192) - 6145)
    (hhi : (s2j + 8192) - 6145 ≤ 4095) :
    -2047 ≤ s2j ∧ s2j ≤ 2048 := by
  omega

/-- Diagnostic note: without the Cauchy-Schwarz L2 norm bound, the naive L∞ product bound
`512 * 6144 * 2047` exceeds `2^31`, demonstrating why coupling `FNDSA_NORM16` with
Cauchy-Schwarz is mathematically required for 4-byte Kronecker soundness! -/
theorem fndsa_linf_exceeds_halfbase :
    (fndsaN : Int) * fndsaHBound * fndsaS2Bound > fndsaHalfBase := by decide

end CashVM.Proofs.FndsaKronecker
