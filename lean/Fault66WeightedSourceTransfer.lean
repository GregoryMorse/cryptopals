import Fault66WeightedStateMixture
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! Transfer finite per-state counts to an arbitrary probability space.
The source-law premise identifies the distribution of each counted event;
the aggregate success inequality is proved, not assumed. -/
namespace Cryptopals.Fault66WeightedSourceTransfer

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66WeightedStateMixture

theorem counted_good_union_mass
    {Ω State : Type*} [MeasurableSpace Ω] [Fintype State]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (reached goodEvent : State → Set Ω)
    (reachedDisjoint : Pairwise (fun first second =>
      Disjoint (reached first) (reached second)))
    (reachedMeasurable : ∀ state, MeasurableSet (reached state))
    (goodMeasurable : ∀ state, MeasurableSet (goodEvent state))
    (goodSubset : ∀ state, goodEvent state ⊆ reached state)
    (total goodCount : State → Nat)
    (totalPositive : ∀ state, 0 < total state)
    (countBound : ∀ state, total state ≤ 4097 * goodCount state)
    (sourceLaw : ∀ state,
      P.real (goodEvent state) =
        P.real (reached state) *
          ((goodCount state : ℝ) / total state)) :
    P.real (⋃ state, reached state) / 4097 ≤
      P.real (⋃ state, goodEvent state) := by
  classical
  have goodDisjoint : Pairwise (fun first second =>
      Disjoint (goodEvent first) (goodEvent second)) := by
    intro first second different
    apply Set.disjoint_left.mpr
    intro run inFirst inSecond
    exact (Set.disjoint_left.mp (reachedDisjoint different))
      (goodSubset first inFirst) (goodSubset second inSecond)
  calc
    P.real (⋃ state, reached state) / 4097 =
        (∑ state, P.real (reached state)) / 4097 := by
      rw [measureReal_iUnion_fintype reachedDisjoint reachedMeasurable]
    _ ≤ ∑ state, P.real (reached state) *
          ((goodCount state : ℝ) / total state) :=
      weighted_fraction_lower (fun state => P.real (reached state))
        total goodCount (fun _ => measureReal_nonneg)
        totalPositive countBound
    _ = ∑ state, P.real (goodEvent state) := by
      apply Finset.sum_congr rfl
      intro state _
      exact (sourceLaw state).symm
    _ = P.real (⋃ state, goodEvent state) :=
      (measureReal_iUnion_fintype goodDisjoint goodMeasurable).symm

end Cryptopals.Fault66WeightedSourceTransfer
