import SchoofPrimeProductAnalytic

set_option autoImplicit false
set_option Elab.async false

/-! Exact finite prime product with two and the characteristic excluded.
The comparison remains valid when the characteristic exceeds the prime
bound; no omitted-prime density or numerical prime table is assumed. -/
namespace Cryptopals.SchoofPrimeProductFinite

def primes (bound field : Nat) : Finset Nat :=
  (Finset.range (bound+1)).filter (fun prime => Nat.Prime prime ∧ prime ≠ 2 ∧ prime ≠ field)

def product (bound field : Nat) : Nat := ∏ prime ∈ primes bound field, prime

theorem member (bound field prime : Nat) :
    prime ∈ primes bound field ↔ prime ≤ bound ∧ Nat.Prime prime ∧ prime ≠ 2 ∧ prime ≠ field := by
  simp only [primes, Finset.mem_filter, Finset.mem_range]
  constructor
  · rintro ⟨within, meaning⟩
    exact ⟨by omega, meaning⟩
  · rintro ⟨within, meaning⟩
    exact ⟨by omega, meaning⟩

theorem two_excluded (bound field : Nat) : 2 ∉ primes bound field := by
  intro present
  exact ((member bound field 2).mp present).2.2.1 rfl

theorem characteristic_excluded (bound field : Nat) : field ∉ primes bound field := by
  intro present
  exact ((member bound field field).mp present).2.2.2 rfl

theorem product_positive (bound field : Nat) : 0 < product bound field := by
  unfold product
  exact Finset.prod_pos (fun prime present => ((member bound field prime).mp present).2.1.pos)

theorem primorial_comparison (bound field : Nat) (large : 3 ≤ field) :
    primorial bound ≤ 2*field*product bound field := by
  classical
  let original := (Finset.range (bound+1)).filter Nat.Prime
  have subset : original ⊆ insert 2 (insert field (primes bound field)) := by
    intro prime present
    have input := Finset.mem_filter.mp present
    by_cases two : prime = 2
    · simp only [two, Finset.mem_insert, true_or]
    · by_cases characteristic : prime = field
      · simp only [characteristic, Finset.mem_insert, true_or, or_true]
      · exact Finset.mem_insert_of_mem (Finset.mem_insert_of_mem ((member bound field prime).mpr
          ⟨by have range := Finset.mem_range.mp input.1; omega, input.2, two, characteristic⟩))
  have one : ∀ prime ∈ insert 2 (insert field (primes bound field)), prime ∉ original → 1 ≤ prime := by
    intro prime present _
    rcases Finset.mem_insert.mp present with two | rest
    · subst prime
      decide
    · rcases Finset.mem_insert.mp rest with characteristic | retained
      · subst prime
        omega
      · exact ((member bound field prime).mp retained).2.1.two_le.trans' (by decide)
  have compared : (∏ prime ∈ original, prime) ≤ ∏ prime ∈ insert 2 (insert field (primes bound field)), prime :=
    Finset.prod_le_prod_of_subset_of_one_le subset one
  have different : 2 ≠ field := by omega
  have twoNot : 2 ∉ insert field (primes bound field) := by
    simp only [Finset.mem_insert, not_or]
    exact ⟨different, two_excluded bound field⟩
  change primorial bound ≤ _ at compared
  rw [Finset.prod_insert twoNot, Finset.prod_insert (characteristic_excluded bound field)] at compared
  simpa only [product, Nat.mul_assoc] using compared

theorem log_comparison (bound field : Nat) (large : 3 ≤ field) :
    Chebyshev.theta bound ≤ Real.log 2+Real.log (field : ℝ)+Real.log (product bound field : ℝ) := by
  have fieldPositive : (0 : ℝ) < field := by exact_mod_cast (show 0 < field by omega)
  have productPositive : (0 : ℝ) < product bound field := by exact_mod_cast product_positive bound field
  have casted : (primorial bound : ℝ) ≤ 2*(field : ℝ)*(product bound field : ℝ) := by
    exact_mod_cast primorial_comparison bound field large
  have compared := Real.log_le_log (show (0 : ℝ) < primorial bound by exact_mod_cast primorial_pos bound) casted
  have theta : Chebyshev.theta bound = Real.log (primorial bound : ℝ) := by
    simpa only [Nat.floor_natCast] using Chebyshev.theta_eq_log_primorial (bound : ℝ)
  have logarithm : Real.log (2*(field : ℝ)*(product bound field : ℝ)) =
      Real.log 2+Real.log (field : ℝ)+Real.log (product bound field : ℝ) := by
    rw [Real.log_mul (by positivity) productPositive.ne', Real.log_mul (by norm_num) fieldPositive.ne']
  simpa only [← theta, logarithm] using compared

end Cryptopals.SchoofPrimeProductFinite
