import Mathlib.Probability.UniformOn

set_option autoImplicit false
set_option Elab.async false

/-! A bijective finite-source coordinate change preserves the full uniform
counting law. This is the measure transport needed after splitting prior,
current and tail coordinates. -/
namespace Cryptopals.FiniteSourceEquivUniform

open MeasureTheory ProbabilityTheory

theorem uniform_equiv
    {Source Coordinates : Type*}
    [Fintype Source] [Fintype Coordinates]
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace Coordinates]
    [MeasurableSingletonClass Coordinates]
    (split : Source ≃ Coordinates) :
    (uniformOn (Set.univ : Set Source)).map split =
      uniformOn (Set.univ : Set Coordinates) := by
  classical
  apply Measure.ext_of_singleton
  intro value
  rw [Measure.map_apply (measurable_of_countable split)
    (measurableSet_singleton value)]
  have preimage : split ⁻¹' ({value} : Set Coordinates) =
      ({split.symm value} : Set Source) := by
    ext source
    simp only [Set.mem_preimage, Set.mem_singleton_iff]
    constructor
    · intro equal
      calc
        source = split.symm (split source) :=
          (split.symm_apply_apply source).symm
        _ = split.symm value := congrArg split.symm equal
    · intro equal
      calc
        split source = split (split.symm value) := congrArg split equal
        _ = value := split.apply_symm_apply value
  rw [uniformOn_univ, uniformOn_univ, preimage]
  simp only [Measure.count_singleton]
  rw [Fintype.card_congr split]

end Cryptopals.FiniteSourceEquivUniform
