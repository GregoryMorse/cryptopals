import SEAMatchGeneratedScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Erasure of the complete paid scan to the full signed mathematical
match list. No partial set is exposed on a budget-limited return. -/
namespace Cryptopals.SEAMatchFullMeaning

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion
open SEAMatchingPreparationWork SEAControllerMatchScan SEAControllerBudgetedScan

theorem emit_as_bounded (csharp : Bool) (input : SEAMatchCandidateWork.Parameters) (right left : Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell)
    (checks : SEAMatchRestrictionWork.Checks (SEAMatchCandidateWork.value input left right) input.observations) :
    SEAMatchBucketScanWork.emit csharp input right left = boundedEmit input.trace input.base input.leftMod input.rightMod input.bound right left := by
  unfold SEAMatchBucketScanWork.emit
  rw [SEAMatchCandidateWork.computed_result csharp input left right positive]
  simp only [checks, ite_true]
  unfold boundedEmit
  dsimp only [SEAMatchCandidateWork.value]
  by_cases inside : -(input.bound : Int) ≤ input.trace+(input.base : Int)*((input.rightMod : Int)*left+(input.leftMod : Int)*right) ∧
      input.trace+(input.base : Int)*((input.rightMod : Int)*left+(input.leftMod : Int)*right) ≤ input.bound
  · simp only [inside, and_self, ite_true]
  · simp only [inside, ite_false]

theorem flatMap_eq {A B : Type*} (values : List A) (left right : A → List B)
    (same : ∀ value ∈ values, left value = right value) : values.flatMap left = values.flatMap right := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      rw [List.flatMap_cons, List.flatMap_cons, same value List.mem_cons_self,
        ih (fun value member => same value (List.mem_cons_of_mem _ member))]

theorem generated_full_eq (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state) :
    SEAMatchScanWork.full csharp (SEAMatchGeneratedScanWork.parameters trace base bound observations state.crt)
      (fun right => SEAMatchRightLookupWork.compute csharp p a b state.context.g2 right state.table) state.crt.rights =
      fullMatches state.context.q state.context.g1 state.context.g2 trace base state.crt.leftMod state.crt.rightMod bound state.crt.lefts state.crt.rights := by
  unfold SEAMatchScanWork.full fullMatches
  apply flatMap_eq
  intro right rightMember
  rw [SEAMatchRightLookupWork.generated_value csharp p a b point trace base observations limit state returned]
  have emitted : (state.crt.lefts.filter (fun left => decide (right • state.context.g2 = state.context.q-left • state.context.g1))).filterMap
      (SEAMatchBucketScanWork.emit csharp (SEAMatchGeneratedScanWork.parameters trace base bound observations state.crt) right) =
      (state.crt.lefts.filter (fun left => decide (right • state.context.g2 = state.context.q-left • state.context.g1))).filterMap
        (boundedEmit trace base state.crt.leftMod state.crt.rightMod bound right) := by
    apply List.filterMap_congr
    intro left member
    have source := SEAMatchGeneratedScanWork.returned_source csharp p a b point trace base observations limit ready state returned
    have leftMember := (List.mem_filter.mp member).1
    have rightSource := rightMember
    rw [source] at leftMember rightSource
    have checks := SEAMatchCongruence.generated_checks trace base observations basePositive ready canonical left right leftMember rightSource
    apply emit_as_bounded csharp _ right left (SEAMatchCongruence.ready_positives observations base ready)
    simpa only [SEAMatchGeneratedScanWork.parameters, source, SEACrtPreparationProgram.sourceState, SEAMatchCandidateWork.value] using checks
  rw [emitted]
  have bucketSame : state.crt.lefts.filter (fun left => decide (right • state.context.g2 = state.context.q-left • state.context.g1)) =
      collisionBucket state.context.q state.context.g1 state.context.g2 state.crt.lefts right := by
    unfold collisionBucket
    simp only [eq_comm]
  rw [bucketSame]
  exact bucket_matches_full state.context.q state.context.g1 state.context.g2 trace base state.crt.leftMod state.crt.rightMod bound right state.crt.lefts

theorem returned_complete_set (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations) (output : List Int)
    (returned : (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).result = .ok (some output)) :
    ∃ state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point,
      (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state ∧
      ∀ query, query ∈ output ↔ query ∈ fullMatches state.context.q state.context.g1 state.context.g2 trace base
        state.crt.leftMod state.crt.rightMod bound state.crt.lefts state.crt.rights := by
  cases prepared : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value with
  | none =>
      simp only [SEAMatchGeneratedScanWork.compute, prepared] at returned
      cases returned
  | some state =>
      simp only [SEAMatchGeneratedScanWork.compute, prepared] at returned
      refine ⟨state, rfl, ?_⟩
      intro query
      have exactSet := SEAMatchScanWork.complete_membership csharp
        (SEAMatchGeneratedScanWork.parameters trace base bound observations state.crt) limit
        (fun right => SEAMatchRightLookupWork.compute csharp p a b state.context.g2 right state.table)
        state.crt.rights state.crt.lefts.length [] output returned query
      simp only [List.not_mem_nil, false_or] at exactSet
      rw [generated_full_eq csharp p a b point trace base bound observations limit basePositive ready canonical state prepared] at exactSet
      exact exactSet

end Cryptopals.SEAMatchFullMeaning
