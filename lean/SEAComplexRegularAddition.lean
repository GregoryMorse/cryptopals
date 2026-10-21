import SEAComplexAuxiliaryPoint

import Mathlib.Tactic

set_option autoImplicit false

/-! Three generic secant additions and cancellation remove every tangent
and vertical exception when the two inputs and their sum are regular. -/
namespace Cryptopals.SEAComplexRegularAddition

open SEAComplexPeriodPair
open SEAComplexAnalyticPointCompatibility
open SEAComplexCriticalPoints
open SEAComplexSecantGlobalAddition
open SEAComplexGenericTorusAddition
open SEAComplexAuxiliaryPoint

theorem normalized_torus_add_of_regular_triple
    (α : UpperHalfPlane) (a b : ℂ)
    (ha : a ∉ (basePeriodPair α).lattice)
    (hb : b ∉ (basePeriodPair α).lattice)
    (hab : a + b ∉ (basePeriodPair α).lattice) :
    normalizedTorusPoint α
        (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup (a + b)) =
      normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup a) +
        normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup b) := by
  let L := basePeriodPair α
  let F : ℂ → WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve α) :=
    fun z => normalizedTorusPoint α (QuotientAddGroup.mk' L.lattice.toAddSubgroup z)
  obtain ⟨t, htBad, hbtBad, hbtMinus, habMinus, habPlus,
    habOther⟩ := exists_generic_auxiliary α a b
  have htReg : t ∉ L.lattice := fun h => htBad (Or.inl h)
  have htCrit : L.derivWeierstrassP t ≠ 0 := fun h => htBad (Or.inr h)
  have hbtReg : b + t ∉ L.lattice := fun h => hbtBad (Or.inl h)
  have hbtCrit : L.derivWeierstrassP (b + t) ≠ 0 :=
    fun h => hbtBad (Or.inr h)
  have hB : b ∈ secantDomain α t := by
    have hplus : b + t ∉ L.lattice := hbtReg
    exact ⟨hb, hbtMinus, hplus⟩
  have hAB : a + b ∈ secantDomain α t := by
    exact ⟨hab, habMinus, habPlus⟩
  have hA : a ∈ secantDomain α (b + t) := by
    have hminus : a - (b + t) ∉ L.lattice := by
      have heq : a - (b + t) = (a - b) - t := by ring
      rw [heq]
      exact habOther
    have hplus : a + (b + t) ∉ L.lattice := by
      have heq : a + (b + t) = (a + b) + t := by ring
      rw [heq]
      exact habPlus
    exact ⟨ha, hminus, hplus⟩
  have addB : F (t + b) = F t + F b :=
    normalized_torus_add_on_secant_domain α t b htReg htCrit hB
  have addAB : F (t + (a + b)) = F t + F (a + b) :=
    normalized_torus_add_on_secant_domain α t (a + b) htReg htCrit hAB
  have addA : F ((b + t) + a) = F (b + t) + F a :=
    normalized_torus_add_on_secant_domain α (b + t) a hbtReg hbtCrit hA
  have hcancel : F (a + b) + F t = (F a + F b) + F t := by
    calc
      F (a + b) + F t = F t + F (a + b) := add_comm _ _
      _ = F (t + (a + b)) := addAB.symm
      _ = F ((b + t) + a) := by congr 1; ring
      _ = F (b + t) + F a := addA
      _ = F (t + b) + F a := by rw [add_comm b t]
      _ = (F t + F b) + F a := by rw [addB]
      _ = (F a + F b) + F t := by abel
  exact add_right_cancel hcancel

end Cryptopals.SEAComplexRegularAddition
