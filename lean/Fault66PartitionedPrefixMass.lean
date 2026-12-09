import Fault66WeightedSourceTransfer
import Fault66MeasuredPrefixBridge

set_option autoImplicit false
set_option Elab.async false

/-! A reached prefix may be split into finite prior states of unequal mass.
Per-state finite-source laws, counted-good inclusion and the checked child
partition then give the continuation inequality used by the stage budget. -/
namespace Cryptopals.Fault66PartitionedPrefixMass

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66WeightedSourceTransfer

theorem partitioned_prefix_success_mass
    {Ω State : Type*} [MeasurableSpace Ω] [Fintype State]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (trace : Ω → List Nat) (history : List Nat)
    {n : Nat} (successful : Fin n → Bool)
    (reached countedGood : State → Set Ω)
    (reachedDisjoint : Pairwise (fun first second =>
      Disjoint (reached first) (reached second)))
    (reachedMeasurable : ∀ state, MeasurableSet (reached state))
    (goodMeasurable : ∀ state, MeasurableSet (countedGood state))
    (goodSubset : ∀ state, countedGood state ⊆ reached state)
    (reachedPartition : prefixEvent trace history =
      ⋃ state, reached state)
    (goodToChild : (⋃ state, countedGood state) ⊆
      goodPrefix trace history successful)
    (total goodCount : State → Nat)
    (totalPositive : ∀ state, 0 < total state)
    (countBound : ∀ state, total state ≤ 4097 * goodCount state)
    (sourceLaw : ∀ state,
      P.real (countedGood state) =
        P.real (reached state) *
          ((goodCount state : ℝ) / total state))
    (measurableChildren : ∀ choice : Fin n,
      MeasurableSet (prefixEvent trace (history ++ [choice.val]))) :
    P.real (prefixEvent trace history) / 4097 ≤
      ∑ choice : Fin n,
        if successful choice then 0 else
          P.real (prefixEvent trace (history ++ [choice.val])) := by
  have aggregate := counted_good_union_mass P reached countedGood
    reachedDisjoint reachedMeasurable goodMeasurable goodSubset
    total goodCount totalPositive countBound sourceLaw
  calc
    P.real (prefixEvent trace history) / 4097 =
        P.real (⋃ state, reached state) / 4097 := by
      rw [reachedPartition]
    _ ≤ P.real (⋃ state, countedGood state) := aggregate
    _ ≤ P.real (goodPrefix trace history successful) :=
      measureReal_mono goodToChild
    _ = ∑ choice : Fin n,
          if successful choice then 0 else
            P.real (prefixEvent trace (history ++ [choice.val])) :=
      good_prefix_mass P trace history successful measurableChildren

end Cryptopals.Fault66PartitionedPrefixMass
