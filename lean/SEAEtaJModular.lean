import SEAEtaJAnalytic
import Mathlib.NumberTheory.ModularForms.Discriminant

/-! Global modular behavior of the analytic E4-cubed/discriminant quotient. -/

namespace Cryptopals.SEAEtaJModular

open Cryptopals.SEAEtaJAnalytic ModularForm
open UpperHalfPlane hiding I
open scoped MatrixGroups Manifold

noncomputable def e4Cubed : ModularForm 𝒮ℒ 12 :=
  ((ModularForm.E (by norm_num : 3 ≤ 4)).pow 3).mcast (by norm_num)

theorem e4_cubed_apply (z : ℍ) :
    e4Cubed z = (ModularForm.E (by norm_num : 3 ≤ 4) z)^3 := by
  change ((ModularForm.E (by norm_num : 3 ≤ 4)).pow 3) z = _
  simpa using congrFun
    (ModularForm.coe_pow (ModularForm.E (by norm_num : 3 ≤ 4)) 3) z

theorem analytic_j_as_modular_quotient (z : ℍ) :
    analyticJQuotient z = e4Cubed z / CuspForm.discriminant z := by
  simp [analyticJQuotient, e4_cubed_apply,
    ModularForm.discriminant, CuspForm.coe_discriminant]

theorem e4_cubed_slash (A : SL(2, ℤ)) :
    (⇑e4Cubed ∣[(12 : ℤ)] A) = ⇑e4Cubed := by
  have member : (A : GL (Fin 2) ℝ) ∈ 𝒮ℒ := ⟨A, rfl⟩
  simpa only [SL_slash] using
    (SlashInvariantForm.slash_action_eqn e4Cubed
      (A : GL (Fin 2) ℝ) member)

theorem discriminant_slash (A : SL(2, ℤ)) :
    (⇑CuspForm.discriminant ∣[(12 : ℤ)] A) =
      ⇑CuspForm.discriminant := by
  have member : (A : GL (Fin 2) ℝ) ∈ 𝒮ℒ := ⟨A, rfl⟩
  simpa only [SL_slash] using
    (SlashInvariantForm.slash_action_eqn CuspForm.discriminant
      (A : GL (Fin 2) ℝ) member)

/-- The E4-cubed/discriminant quotient is globally invariant under the
full integral modular group, rather than merely agreeing with its q-series
near the cusp. -/
theorem analytic_j_slash_zero (A : SL(2, ℤ)) :
    (analyticJQuotient ∣[(0 : ℤ)] A) = analyticJQuotient := by
  have representation : analyticJQuotient =
      (⇑e4Cubed / ⇑CuspForm.discriminant) := by
    funext z
    exact analytic_j_as_modular_quotient z
  rw [representation]
  simpa only [sub_self, e4_cubed_slash A, discriminant_slash A] using
    (ModularForm.div_slash_SL2 12 12 A
      (⇑e4Cubed) (⇑CuspForm.discriminant))

/-- The source-identified `j` quotient has no pole in the upper half-plane:
Mathlib's discriminant is everywhere nonzero there. Its only possible pole
on the compactified level-one modular curve is at the cusp. -/
theorem analytic_j_holomorphic : MDiff analyticJQuotient := by
  have representation : analyticJQuotient =
      (⇑e4Cubed / ⇑CuspForm.discriminant) := by
    funext z
    exact analytic_j_as_modular_quotient z
  rw [representation]
  exact e4Cubed.holo'.div CuspForm.discriminant.holo'
    ModularForm.discriminant_ne_zero

end Cryptopals.SEAEtaJModular

