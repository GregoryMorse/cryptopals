import FiniteDisjointCellMixture

set_option autoImplicit false
set_option Elab.async false

/-! A function constant on the fibers of a source index factors through
that index. Unrepresented indices receive an arbitrary default value. -/
namespace Cryptopals.FiniteFiberObservationFactor

noncomputable def factor
    {Index Source : Type*} {Observation : Type*} [Inhabited Observation]
    (index : Source → Index) (observed : Source → Observation) :
    Index → Observation := by
  classical
  exact fun value =>
    if h : ∃ source, index source = value then
      observed (Classical.choose h)
    else default

theorem factor_at
    {Index Source : Type*} {Observation : Type*} [Inhabited Observation]
    (index : Source → Index) (observed : Source → Observation)
    (fiber : ∀ first second,
      index first = index second → observed first = observed second)
    (source : Source) :
    factor index observed (index source) = observed source := by
  classical
  unfold factor
  have existsSource : ∃ candidate, index candidate = index source :=
    ⟨source, rfl⟩
  simp only [dite_eq_left existsSource]
  exact fiber (Classical.choose existsSource) source
    (Classical.choose_spec existsSource)

end Cryptopals.FiniteFiberObservationFactor
