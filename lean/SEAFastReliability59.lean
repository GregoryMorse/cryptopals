import SEAFastCount59
import Mathlib.MeasureTheory.Measure.MeasureSpaceDef

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! The failure event includes both a wrong order and no order. It is empty
for the finite source model over a prime field and a smooth curve. This
result permits any distribution of valid point lists and matching budgets;
there is no random-point or independence premise. Hardware resource failure
and primality validation of an arbitrary external input are outside this
mathematical curve-counting statement. -/
namespace Cryptopals.SEAFastReliability59

open SEAFastCount59 SEAControllerRefinement59 SEAControllerObservations59
open SEAControllerFallback SchoofPreparedHost SchoofPrimeResidue SchoofAuxiliaryPrefix SchoofGeneralSource
open SEACyclicKernelFrobenius59
open MeasureTheory

theorem failure_event_empty {Choice : Type*} (backend : Choice → Backend) (p : Nat) [Fact (Nat.Prime p)]
    [DecidableEq (Ω p)] (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (terms : Choice → Nat) (integerRelation : Choice → Bool)
    (points : Choice → List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) (budget : Choice → Nat) :
    {choice | recoverOrder (backend choice) p (terms choice) a b large (integerRelation choice) (points choice) (budget choice)≠
      some (Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int)}=∅ := by
  ext choice
  simp only [Set.mem_ofPred_eq,recover_order_correct,ne_eq,not_true_eq_false,Set.mem_empty_iff_false]

theorem failure_probability_zero {Choice : Type*} [MeasurableSpace Choice] (μ : MeasureTheory.Measure Choice)
    (backend : Choice → Backend) (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (terms : Choice → Nat) (integerRelation : Choice → Bool)
    (points : Choice → List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) (budget : Choice → Nat) :
    μ {choice | recoverOrder (backend choice) p (terms choice) a b large (integerRelation choice) (points choice) (budget choice)≠
      some (Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int)}=0 := by
  rw [failure_event_empty]
  exact measure_empty

theorem engineering_failure_bound {Choice : Type*} [MeasurableSpace Choice] (μ : MeasureTheory.Measure Choice)
    (backend : Choice → Backend) (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (terms : Choice → Nat) (integerRelation : Choice → Bool)
    (points : Choice → List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) (budget : Choice → Nat) :
    μ {choice | recoverOrder (backend choice) p (terms choice) a b large (integerRelation choice) (points choice) (budget choice)≠
      some (Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int)}≤(1:ENNReal)/2^128 := by
  rw [failure_probability_zero]
  exact zero_le

theorem automatic_controller_schedule_bound (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool) :
    ∃ steps observations, auxiliaryPrefix p=some steps ∧
      SEAControllerObservations59.collect backend p terms a b large integerRelation false steps=some observations ∧
      observations.length≤Nat.size (2*(2*p.sqrt+2)) ∧
      (pending observations).length≤observations.length ∧
      (observations.inits++refinementStates (exactValue backend p a b large steps) observations).length≤
        2*Nat.size (2*(2*p.sqrt+2))+1 := by
  obtain ⟨steps,selected,coprime,_,length⟩ := prefix_correct p
  obtain ⟨observations,collected,_,ells,_⟩ := collect_completes backend p terms a b large integerRelation false steps 1 coprime
  have sameLength := congrArg List.length ells
  simp only [List.length_map] at sameLength
  have pendingBound : (pending observations).length≤observations.length :=
    (List.mergeSort_perm _ _).length_eq.trans_le (List.length_filter_le _ _)
  have refinementBound := schedule_length (exactValue backend p a b large steps) observations
  refine ⟨steps,observations,selected,collected,by omega,pendingBound,?_⟩
  simp only [List.length_append,List.length_inits]
  omega

end Cryptopals.SEAFastReliability59
