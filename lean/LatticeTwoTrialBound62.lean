import ConcreteBiasedECDSA62
import Mathlib.Data.Finset.Prod
import Mathlib.Tactic.NormNum

set_option autoImplicit false

/-! Exact counting for the product of two uniform finite trials.
The one-trial event bound and its applicability to a source sampler remain
explicit premises; this does not identify a challenge failure event. -/
namespace Cryptopals.LatticeTwoTrialBound62

theorem product_bad_count_bound {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (bad : Finset Ω) (order bits : Nat)
    (oneTrial : bad.card * order ≤ Fintype.card Ω)
    (squaredOrder : 2 ^ bits ≤ order * order) :
    (bad.product bad).card * 2 ^ bits ≤ Fintype.card (Ω × Ω) := by
  have productCard : (bad.product bad).card = bad.card * bad.card :=
    Finset.card_product _ _
  rw [productCard, Fintype.card_prod]
  calc
    (bad.card * bad.card) * 2 ^ bits ≤
        (bad.card * bad.card) * (order * order) :=
      Nat.mul_le_mul_left _ squaredOrder
    _ = (bad.card * order) * (bad.card * order) := by ring
    _ ≤ Fintype.card Ω * Fintype.card Ω := Nat.mul_le_mul oneTrial oneTrial

theorem concrete_squared_order :
    2 ^ 128 ≤ ConcreteBiasedECDSA62.q.toNat * ConcreteBiasedECDSA62.q.toNat := by
  norm_num [ConcreteBiasedECDSA62.q]

theorem concrete_product_bad_count_bound {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (bad : Finset Ω)
    (oneTrial : bad.card * ConcreteBiasedECDSA62.q.toNat ≤ Fintype.card Ω) :
    (bad.product bad).card * 2 ^ 128 ≤ Fintype.card (Ω × Ω) :=
  product_bad_count_bound bad ConcreteBiasedECDSA62.q.toNat 128
    oneTrial concrete_squared_order

theorem concrete_product_bad_probability {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    [Nonempty Ω] (bad : Finset Ω)
    (oneTrial : bad.card * ConcreteBiasedECDSA62.q.toNat ≤ Fintype.card Ω) :
    ((bad.product bad).card : Rat) / (Fintype.card (Ω × Ω) : Rat) ≤
      (1 : Rat) / 2 ^ 128 := by
  have positiveCard : 0 < Fintype.card Ω := Fintype.card_pos
  have positiveProduct : 0 < Fintype.card (Ω × Ω) := by
    simpa only [Fintype.card_prod] using Nat.mul_pos positiveCard positiveCard
  have positiveDenominator : (0 : Rat) < (Fintype.card (Ω × Ω) : Rat) := by
    exact_mod_cast positiveProduct
  have positivePower : (0 : Rat) < 2 ^ 128 := by positivity
  have countBound : ((bad.product bad).card : Rat) * (2 : Rat) ^ 128 ≤
      (Fintype.card (Ω × Ω) : Rat) := by
    exact_mod_cast concrete_product_bad_count_bound bad oneTrial
  apply (div_le_div_iff₀ positiveDenominator positivePower).mpr
  simpa only [one_mul] using countBound

end Cryptopals.LatticeTwoTrialBound62
