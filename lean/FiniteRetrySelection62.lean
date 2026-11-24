import LatticeTwoTrialBound62

set_option autoImplicit false

/-! A two-run finite selector. Soundness prevents an early accepted wrong
result; completeness outside a stated bad set confines total failure to the
product of two bad events. -/
namespace Cryptopals.FiniteRetrySelection62

def choose (first second : Option Int) : Option Int :=
  match first with
  | some candidate => some candidate
  | none => second

theorem choose_correct_outside_bad_product {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (run : Ω → Option Int) (target : Int) (bad : Finset Ω)
    (sound : ∀ sample candidate, run sample = some candidate → candidate = target)
    (complete : ∀ sample, sample ∉ bad → run sample = some target)
    (pair : Ω × Ω) (notBothBad : pair ∉ bad.product bad) :
    choose (run pair.1) (run pair.2) = some target := by
  by_cases firstBad : pair.1 ∈ bad
  · have secondGood : pair.2 ∉ bad := by
      intro secondBad
      exact notBothBad (Finset.mem_product.mpr ⟨firstBad, secondBad⟩)
    cases firstRun : run pair.1 with
    | none => simp [choose, complete pair.2 secondGood]
    | some candidate =>
        have equal := sound pair.1 candidate firstRun
        simp [choose, equal]
  · simp [choose, complete pair.1 firstBad]

def failedPairs {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (run : Ω → Option Int) (target : Int) : Finset (Ω × Ω) :=
  Finset.univ.filter (fun pair => choose (run pair.1) (run pair.2) ≠ some target)

theorem failed_pairs_subset_bad_product {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (run : Ω → Option Int) (target : Int) (bad : Finset Ω)
    (sound : ∀ sample candidate, run sample = some candidate → candidate = target)
    (complete : ∀ sample, sample ∉ bad → run sample = some target) :
    failedPairs run target ⊆ bad.product bad := by
  intro pair failed
  by_contra notBothBad
  have succeeds := choose_correct_outside_bad_product run target bad sound complete pair notBothBad
  exact (Finset.mem_filter.mp failed).2 succeeds

theorem finite_failure_probability {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    [Nonempty Ω] (run : Ω → Option Int) (target : Int) (bad : Finset Ω)
    (sound : ∀ sample candidate, run sample = some candidate → candidate = target)
    (complete : ∀ sample, sample ∉ bad → run sample = some target)
    (oneTrial : bad.card * ConcreteBiasedECDSA62.q.toNat ≤ Fintype.card Ω) :
    ((failedPairs run target).card : Rat) / (Fintype.card (Ω × Ω) : Rat) ≤
      (1 : Rat) / 2 ^ 128 := by
  have subset := failed_pairs_subset_bad_product run target bad sound complete
  have cardBound : (failedPairs run target).card ≤ (bad.product bad).card :=
    Finset.card_le_card subset
  have productBound := LatticeTwoTrialBound62.concrete_product_bad_count_bound bad oneTrial
  have countBound : (failedPairs run target).card * 2 ^ 128 ≤
      Fintype.card (Ω × Ω) :=
    (Nat.mul_le_mul_right _ cardBound).trans productBound
  have positiveCard : 0 < Fintype.card Ω := Fintype.card_pos
  have positiveProduct : 0 < Fintype.card (Ω × Ω) := by
    simpa only [Fintype.card_prod] using Nat.mul_pos positiveCard positiveCard
  have positiveDenominator : (0 : Rat) < (Fintype.card (Ω × Ω) : Rat) := by
    exact_mod_cast positiveProduct
  have positivePower : (0 : Rat) < 2 ^ 128 := by positivity
  have countRat : ((failedPairs run target).card : Rat) * (2 : Rat) ^ 128 ≤
      (Fintype.card (Ω × Ω) : Rat) := by exact_mod_cast countBound
  apply (div_le_div_iff₀ positiveDenominator positivePower).mpr
  simpa only [one_mul] using countRat

end Cryptopals.FiniteRetrySelection62
