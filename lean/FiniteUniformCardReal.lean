import Mathlib.Probability.UniformOn
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Data.Fintype.Card

set_option autoImplicit false
set_option Elab.async false

/-! Convert a finite uniform event between its exact counting fraction and
    the real measure used by the challenge-level failure bound. -/
namespace Cryptopals.FiniteUniformCardReal

open MeasureTheory ProbabilityTheory

theorem uniform_real_eq_card_ratio
    {A : Type*} [Fintype A] [Nonempty A]
    [MeasurableSpace A] [MeasurableSingletonClass A]
    (bad : A → Prop) [DecidablePred bad] :
    (uniformOn (Set.univ : Set A)).real {source | bad source} =
      (Fintype.card {source : A // bad source} : ℝ) /
        Fintype.card A := by
  classical
  have countEq :
      Measure.count {source : A | bad source} =
        (Fintype.card {source : A // bad source} : ENNReal) := by
    rw [Measure.count_apply_finite _ (Set.toFinite _)]
    simp [Fintype.card_subtype]
  rw [Measure.real, uniformOn_univ, countEq]
  simp

end Cryptopals.FiniteUniformCardReal
