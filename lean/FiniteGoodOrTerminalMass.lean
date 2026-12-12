import Fault66DirectWeightedStageEvent
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option Elab.async false

/-! A selected good outcome may either reach a successful child or find
that the parent run has already terminated. Both outcomes remove mass
from continuing children. This avoids requiring a hypothetical next
choice to have been visited after an earlier success. -/
namespace Cryptopals.FiniteGoodOrTerminalMass

open MeasureTheory

theorem continuing_mass_of_good_or_terminal
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    {n : Nat}
    (parent good : Set Ω) (child : Fin n → Set Ω)
    (keep : Fin n → Bool)
    (childDisjoint : Pairwise (fun first second : Fin n =>
      Disjoint (child first) (child second)))
    (childMeasurable : ∀ choice, MeasurableSet (child choice))
    (childParent : ∀ choice, child choice ⊆ parent)
    (goodMass : P.real parent / 4097 ≤ P.real good)
    (goodCover : good ⊆
      (parent \ ⋃ choice, child choice) ∪
        (⋃ choice : Fin n,
          if keep choice then ∅ else child choice)) :
    (∑ choice : Fin n,
      if keep choice then P.real (child choice) else 0) ≤
        ((4096 : ℝ) / 4097) * P.real parent := by
  classical
  let allChildren : Set Ω := ⋃ choice : Fin n, child choice
  let successfulChildren : Set Ω := ⋃ choice : Fin n,
    if keep choice then ∅ else child choice
  have allMeasurable : MeasurableSet allChildren := by
    exact MeasurableSet.iUnion childMeasurable
  have allSubset : allChildren ⊆ parent := by
    intro sample inUnion
    obtain ⟨choice, inChild⟩ := Set.mem_iUnion.mp inUnion
    exact childParent choice inChild
  have allMass : P.real allChildren =
      ∑ choice : Fin n, P.real (child choice) :=
    measureReal_iUnion_fintype childDisjoint childMeasurable
  have terminalMass :
      P.real (parent \ allChildren) + P.real allChildren =
        P.real parent := by
    have split := measureReal_sdiff_add_inter
      (μ := P) (s := parent) (t := allChildren) allMeasurable
    simpa only [Set.inter_eq_right.mpr allSubset] using split
  have successfulMass : P.real successfulChildren ≤
      ∑ choice : Fin n,
        if keep choice then 0 else P.real (child choice) := by
    calc
      P.real successfulChildren ≤
          ∑ choice : Fin n,
            P.real (if keep choice then ∅ else child choice) :=
        measureReal_iUnion_fintype_le _
      _ = _ := by
        apply Finset.sum_congr rfl
        intro choice _
        cases keep choice <;> simp
  have coverMass : P.real good ≤
      P.real (parent \ allChildren) +
        P.real successfulChildren := by
    exact (measureReal_mono goodCover).trans
      (measureReal_union_le _ _)
  have splitChildren :
      (∑ choice : Fin n,
        if keep choice then P.real (child choice) else 0) +
      (∑ choice : Fin n,
        if keep choice then 0 else P.real (child choice)) =
      ∑ choice : Fin n, P.real (child choice) := by
    rw [← Finset.sum_add_distrib]
    apply Finset.sum_congr rfl
    intro choice _
    cases keep choice <;> simp
  have identity : P.real parent - P.real parent / 4097 =
      ((4096 : ℝ) / 4097) * P.real parent := by ring
  linarith

end Cryptopals.FiniteGoodOrTerminalMass
