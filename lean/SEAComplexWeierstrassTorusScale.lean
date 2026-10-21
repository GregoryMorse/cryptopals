import SEAComplexWeierstrassScaling
import Mathlib.Tactic

set_option autoImplicit false

/-! The analytic lattice homothety induces an additive equivalence on the
actual quotient tori. This is the group-level period change underlying the
coordinate scaling of Weierstrass P and its derivative. -/
namespace Cryptopals.SEAComplexWeierstrassTorusScale

open SEAComplexWeierstrassScaling
open SEAComplexEtaQuotientCoordinates
open SEAComplexAllQuotientPeriods
open SEAComplexPeriodPair

def scaleAddHom (factor : ℂ) : ℂ →+ ℂ where
  toFun z := factor * z
  map_zero' := by simp
  map_add' z w := by ring

noncomputable def torusScaleMap (source target : PeriodPair)
    (factor : ℂ)
    (correspondence : ∀ w : ℂ,
      w ∈ source.lattice ↔ factor * w ∈ target.lattice) :
    (ℂ ⧸ source.lattice.toAddSubgroup) →+
      (ℂ ⧸ target.lattice.toAddSubgroup) :=
  QuotientAddGroup.map source.lattice.toAddSubgroup
    target.lattice.toAddSubgroup (scaleAddHom factor) (by
      intro w hw
      exact (correspondence w).mp hw)

theorem torusScaleMap_mk (source target : PeriodPair)
    (factor : ℂ)
    (correspondence : ∀ w : ℂ,
      w ∈ source.lattice ↔ factor * w ∈ target.lattice)
    (z : ℂ) :
    torusScaleMap source target factor correspondence
        (QuotientAddGroup.mk' source.lattice.toAddSubgroup z) =
      QuotientAddGroup.mk' target.lattice.toAddSubgroup (factor * z) := by
  simp [torusScaleMap, scaleAddHom]

theorem inverse_correspondence (source target : PeriodPair)
    (factor : ℂ) (nonzero : factor ≠ 0)
    (correspondence : ∀ w : ℂ,
      w ∈ source.lattice ↔ factor * w ∈ target.lattice)
    (w : ℂ) :
    w ∈ target.lattice ↔ factor⁻¹ * w ∈ source.lattice := by
  constructor
  · intro hw
    apply (correspondence _).mpr
    simpa [mul_assoc, nonzero] using hw
  · intro hw
    have result := (correspondence _).mp hw
    simpa [mul_assoc, nonzero] using result

noncomputable def torusScaleAddEquiv (source target : PeriodPair)
    (factor : ℂ) (nonzero : factor ≠ 0)
    (correspondence : ∀ w : ℂ,
      w ∈ source.lattice ↔ factor * w ∈ target.lattice) :
    (ℂ ⧸ source.lattice.toAddSubgroup) ≃+
      (ℂ ⧸ target.lattice.toAddSubgroup) where
  toFun := torusScaleMap source target factor correspondence
  invFun := torusScaleMap target source factor⁻¹
    (inverse_correspondence source target factor nonzero correspondence)
  left_inv := by
    intro q
    induction q using Quotient.inductionOn with
    | h z =>
        change torusScaleMap target source factor⁻¹
          (inverse_correspondence source target factor nonzero correspondence)
            (torusScaleMap source target factor correspondence
              (QuotientAddGroup.mk' source.lattice.toAddSubgroup z)) =
          QuotientAddGroup.mk' source.lattice.toAddSubgroup z
        rw [torusScaleMap_mk, torusScaleMap_mk]
        simp [nonzero]
  right_inv := by
    intro q
    induction q using Quotient.inductionOn with
    | h z =>
        change torusScaleMap source target factor correspondence
          (torusScaleMap target source factor⁻¹
            (inverse_correspondence source target factor nonzero correspondence)
              (QuotientAddGroup.mk' target.lattice.toAddSubgroup z)) =
          QuotientAddGroup.mk' target.lattice.toAddSubgroup z
        rw [torusScaleMap_mk, torusScaleMap_mk]
        simp [nonzero]
  map_add' := (torusScaleMap source target factor correspondence).map_add

noncomputable def indexedTorusScaleAddEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) :
    (ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) ≃+
      (ℂ ⧸ (basePeriodPair (quotientAnalyticParameter τ ell index)).lattice.toAddSubgroup) :=
  torusScaleAddEquiv _ _ _ (quotientScale_ne_zero τ ell index)
    (indexed_lattice_homothety τ ell index)

theorem indexedTorusScaleAddEquiv_mk (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) (z : ℂ) :
    indexedTorusScaleAddEquiv τ ell index
        (QuotientAddGroup.mk' (quotientPeriodPair τ ell index).lattice.toAddSubgroup z) =
      QuotientAddGroup.mk'
        (basePeriodPair (quotientAnalyticParameter τ ell index)).lattice.toAddSubgroup
        (quotientScale τ ell index * z) := by
  exact torusScaleMap_mk _ _ _ (indexed_lattice_homothety τ ell index) z

end Cryptopals.SEAComplexWeierstrassTorusScale
