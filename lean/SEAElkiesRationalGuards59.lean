import SEAElkiesRationalKernel59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Every inverse guard introduced by the finite kernel-recovery syntax
is discharged by the source's explicit small-denominator bound. Guards
already present in the supplied eta target expressions are preserved. -/
namespace Cryptopals.SEAElkiesRationalGuards59

open SEAEtaRationalExpression59 SEAElkiesRationalKernel59

variable {R F : Type*} [CommRing R] [Field F]

@[simp] theorem good_atom (f : R →+* F) (a : R) : Good f (.atom a) := by simp [Good, guards]
@[simp] theorem good_zero (f : R →+* F) : Good f (0 : Expr R) := good_atom f _
@[simp] theorem good_one (f : R →+* F) : Good f (1 : Expr R) := good_atom f _
@[simp] theorem good_natural (f : R →+* F) (n : ℕ) : Good f (natural n) := good_atom f _

@[simp] theorem good_plus (f : R →+* F) (a b : Expr R) :
    Good f (a+b) ↔ Good f a ∧ Good f b := good_add f a b
@[simp] theorem good_times (f : R →+* F) (a b : Expr R) :
    Good f (a*b) ↔ Good f a ∧ Good f b := good_mul f a b
@[simp] theorem good_negative (f : R →+* F) (a : Expr R) :
    Good f (-a) ↔ Good f a := good_neg f a
@[simp] theorem good_minus (f : R →+* F) (a b : Expr R) :
    Good f (a-b) ↔ Good f a ∧ Good f b := good_add f a (-b)
@[simp] theorem good_divide (f : R →+* F) (a b : Expr R) :
    Good f (a/b) ↔ Good f a ∧ Good f b ∧ value f b ≠ 0 := by
  change Good f (.mul a (.inv b)) ↔ _
  rw [good_mul, inverse_guard_iff]

@[simp] theorem good_ite (f : R →+* F) (condition : Prop) [Decidable condition] (a b : Expr R) :
    Good f (if condition then a else b) ↔ if condition then Good f a else Good f b := by
  split_ifs <;> rfl

theorem good_sum_range (f : R →+* F) (n : ℕ) (term : ℕ → Expr R) :
    Good f (sumRange n term) ↔ ∀ k < n, Good f (term k) := by
  induction n with
  | zero => simp [sumRange]
  | succ n ih => simp only [sumRange, good_plus, ih]; constructor
                 · rintro ⟨h, last⟩ k hk
                   by_cases before : k < n
                   · exact h k before
                   · have equal : k=n := by omega
                     simpa only [equal] using last
                 · intro h
                   exact ⟨fun k hk => h k (by omega), h n (by omega)⟩

theorem good_ode_next (f : R →+* F) (u : ℕ → Expr R) (a b : Expr R) (n : ℕ)
    (aGood : Good f a) (bGood : Good f b) (cells : ∀ k, Good f (u k))
    (denominator : ((2*n+1 : ℕ) : F) ≠ 0) : Good f (odeNext u a b n) := by
  simp [odeNext, good_sum_range, cells, aGood, bGood]
  simpa using denominator

theorem good_ode_rows (f : R →+* F) (a b : Expr R) (m n : ℕ)
    (aGood : Good f a) (bGood : Good f b)
    (denominators : ∀ i ≤ m+1, ((2*i+1 : ℕ) : F) ≠ 0) :
    Good f (odeRows a b m n) := by
  induction m generalizing n with
  | zero => simp [odeRows]
  | succ m ih =>
    rw [odeRows, Function.update_apply]
    split_ifs with same
    · apply good_ode_next f _ a b (m+2) aGood bGood
      · intro k; exact ih k (fun i hi => denominators i (by omega))
      · exact denominators (m+2) (by omega)
    · exact ih n (fun i hi => denominators i (by omega))

theorem good_logarithm (f : R →+* F) (ell d n : ℕ) (coordinateSum : Expr R)
    (source target : ℕ → Expr R) (within : n ≤ d)
    (sumGood : Good f coordinateSum)
    (sourceGood : ∀ k ≤ d, Good f (source k)) (targetGood : ∀ k ≤ d, Good f (target k))
    (denominators : ∀ k, 0 < k → k ≤ 2*d+1 → (k : F) ≠ 0) :
    Good f (logarithm ell coordinateSum source target n) := by
  cases n with
  | zero => simp [logarithm]
  | succ n =>
    cases n with
    | zero => simpa only [logarithm, good_negative] using sumGood
    | succ k =>
      simp only [logarithm, good_divide, good_minus, good_times, good_natural, true_and,
        value_natural]
      refine ⟨⟨sourceGood (k+1) (by omega), targetGood (k+1) (by omega)⟩, ?_⟩
      rw [Nat.cast_mul]
      exact mul_ne_zero (denominators _ (by omega) (by omega))
        (denominators _ (by omega) (by omega))

theorem good_exponential (f : R →+* F) (log : ℕ → Expr R) (d n : ℕ) (within : n ≤ d)
    (logGood : ∀ k ≤ d, Good f (log k))
    (denominators : ∀ k, 0 < k → k ≤ d → (k : F) ≠ 0) :
    Good f (exponential log n) := by
  induction n using Nat.strong_induction_on with
  | h n earlier =>
    cases n with
    | zero => simp [exponential]
    | succ n =>
      rw [exponential, good_divide]
      refine ⟨?_, good_natural _ _, ?_⟩
      · apply (good_sum_range f _ _).mpr
        intro k member
        simp only [good_times, good_natural, true_and]
        exact ⟨logGood (k+1) (by omega), earlier (n-k) (by omega) (by omega)⟩
      · simpa only [value_natural] using denominators (n+1) (by omega) within

theorem good_power_stream (f : R →+* F) (unit : ℕ → Expr R) (i n : ℕ)
    (unitGood : ∀ k ≤ n, Good f (unit k)) : Good f (powerStreamExpr unit i n) := by
  induction i generalizing n with
  | zero => simp [powerStreamExpr]
  | succ i ih =>
    apply (good_sum_range f _ _).mpr
    intro k member
    exact (good_times f _ _).mpr
      ⟨ih k (fun j hj => unitGood j (by omega)), unitGood (n-k) (by omega)⟩

theorem good_normalized_cell (f : R →+* F) (unit coefficients : ℕ → Expr R) (d n : ℕ)
    (unitGood : ∀ k ≤ n, Good f (unit k))
    (coeffGood : ∀ k ≤ n, Good f (coefficients k)) : Good f (normalizedCell unit coefficients d n) := by
  apply (good_sum_range f _ _).mpr
  intro k member
  exact (good_times f _ _).mpr ⟨coeffGood k (by omega),
    good_power_stream f unit (d-k) (n-k) (fun j hj => unitGood j (by omega))⟩

theorem good_extraction (f : R →+* F) (unit target : ℕ → Expr R) (d steps n : ℕ)
    (unitGood : ∀ k < steps, Good f (unit k))
    (targetGood : ∀ k < steps, Good f (target k)) :
    Good f (extraction unit target d steps n) := by
  induction steps generalizing n with
  | zero => simp [extraction]
  | succ steps ih =>
    rw [extraction, Function.update_apply]
    split_ifs with same
    · apply (good_minus f _ _).mpr
      exact ⟨targetGood steps (by omega),
        good_normalized_cell f unit _ d steps (fun k hk => unitGood k (by omega))
          (fun k _ => ih k (fun i hi => unitGood i (by omega))
            (fun i hi => targetGood i (by omega)))⟩
    · exact ih n (fun i hi => unitGood i (by omega)) (fun i hi => targetGood i (by omega))

theorem good_kernel_cell (f : R →+* F) (ell d degree : ℕ) (coordinateSum : Expr R)
    (source target : ℕ → Expr R) (sumGood : Good f coordinateSum)
    (sourceGood : ∀ k ≤ d, Good f (source k)) (targetGood : ∀ k ≤ d, Good f (target k))
    (denominators : ∀ k, 0 < k → k ≤ 2*d+1 → (k : F) ≠ 0) :
    Good f (kernelCell ell d degree coordinateSum source target) := by
  unfold kernelCell
  split_ifs with within
  · apply good_extraction
    · intro k hk
      cases k with
      | zero => simp [unitStream]
      | succ k => cases k <;> simp only [unitStream, good_zero]
                  exact sourceGood _ (by omega)
    · intro k hk
      apply good_exponential f _ d k (by omega)
      · intro n hn
        exact good_logarithm f ell d n coordinateSum source target hn sumGood sourceGood targetGood denominators
      · intro n positive bound
        exact denominators n positive (by omega)
  · exact good_zero f

end Cryptopals.SEAElkiesRationalGuards59
