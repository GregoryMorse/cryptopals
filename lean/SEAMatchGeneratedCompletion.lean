import SEAMatchGeneratedScanWork
import SEAMatchScanAbort

set_option autoImplicit false
set_option Elab.async false

/-! Counter and completion contracts for the generated attempt. The
public sufficient limit is computed from original CRT input lists, not
from an observed successful table, collision or returned candidate. -/
namespace Cryptopals.SEAMatchGeneratedCompletion

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion
open SEAMatchingPreparationWork SEAMatchGeneratedScanWork

theorem counter_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base) :
    (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).counter ≤ limit := by
  unfold SEAMatchGeneratedScanWork.compute
  dsimp only
  split
  · exact Nat.zero_le _
  · rename_i state returned
    have fits := returned_limits csharp p a b point trace base observations limit ready state returned
    exact (SEAMatchScanWork.counter_bounds csharp _ limit _ state.crt.rights state.crt.lefts.length [] (by omega)).2

theorem returned_properties (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base) (output : List Int)
    (returned : (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).result = .ok (some output)) :
    output.length ≤ (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).counter ∧
      output.Nodup ∧ ∀ value ∈ output, value.natAbs.size ≤ bound.size := by
  cases prepared : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value with
  | none =>
      simp only [SEAMatchGeneratedScanWork.compute, prepared] at returned
      cases returned
  | some state =>
      simp only [SEAMatchGeneratedScanWork.compute, prepared] at returned ⊢
      have fits := returned_limits csharp p a b point trace base observations limit ready state prepared
      exact SEAMatchScanWork.complete_invariants csharp _ limit _ state.crt.rights state.crt.lefts.length []
        (SEAMatchCongruence.ready_positives observations base ready) (by omega) (by simp) (by simp)
        (by simp [SEAMatchBucketScanWork.Widths]) output returned

theorem preparation_completes (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (enough : (SEACrtPreparationProgram.groups observations).leftCount+2*(SEACrtPreparationProgram.groups observations).rightCount ≤ limit) :
    ∃ state, (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state := by
  unfold SEAMatchingPreparationWork.compute
  simp only [SEACrtPreparationProgram.prepared_result csharp trace base observations limit ready,
    not_lt.mpr enough, ite_false]
  exact ⟨_, rfl⟩

def requiredCounter (trace : Int) (base : Nat) (observations : List Observation) : Nat :=
  let state := SEACrtPreparationProgram.sourceState trace base (SEACrtPreparationProgram.groups observations)
  state.lefts.length+state.rights.length*(state.lefts.length+1)

theorem sufficient_budget (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations)
    (enough : requiredCounter trace base observations ≤ limit) :
    ∃ output, (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).result = .ok (some output) := by
  have linear : (SEACrtPreparationProgram.sourceState trace base (SEACrtPreparationProgram.groups observations)).lefts.length +
      (SEACrtPreparationProgram.sourceState trace base (SEACrtPreparationProgram.groups observations)).rights.length ≤ limit := by
    dsimp only [requiredCounter] at enough
    nlinarith
  have precheck := SEACrtPreparationProgram.precheck_exact trace base observations
  have room : (SEACrtPreparationProgram.groups observations).leftCount+2*(SEACrtPreparationProgram.groups observations).rightCount ≤ limit := by omega
  obtain ⟨state, prepared⟩ := preparation_completes csharp p a b point trace base observations limit ready room
  have source := returned_source csharp p a b point trace base observations limit ready state prepared
  let lookup : SEAMatchScanWork.Lookup := fun right => SEAMatchRightLookupWork.compute csharp p a b state.context.g2 right state.table
  have counts := returned_counts csharp p a b point trace base observations limit state prepared
  have lengths : ∀ right ∈ state.crt.rights, (lookup right).value.length ≤ state.crt.lefts.length := by
    intro right _
    have found := SEAMatchRightLookupWork.result_length csharp p a b state.context.g2 right state.table
    rw [counts.1] at found
    exact found
  have visits := SEAMatchScanCompletion.visits_bound lookup state.crt.rights state.crt.lefts.length lengths
  have permitted : state.crt.lefts.length+SEAMatchScanCompletion.visits lookup state.crt.rights ≤ limit := by
    dsimp only [requiredCounter] at enough
    rw [← source] at enough
    omega
  obtain ⟨output, returned, _⟩ := SEAMatchScanCompletion.sufficient_budget csharp (parameters trace base bound observations state.crt) limit lookup
    state.crt.rights state.crt.lefts.length [] permitted
    (fun right rightMember left leftMember => generated_safe csharp p a b point trace base bound observations limit basePositive ready canonical
      state prepared right rightMember left leftMember)
  simp only [SEAMatchGeneratedScanWork.compute, prepared]
  exact ⟨output, returned⟩

theorem aborted_after_preparation (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (prepared : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state)
    (aborted : (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).result = .ok none) :
    (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).counter = limit := by
  simp only [SEAMatchGeneratedScanWork.compute, prepared] at aborted ⊢
  exact SEAMatchScanAbort.aborted_counter csharp _ limit _ _ _ [] aborted

end Cryptopals.SEAMatchGeneratedCompletion
