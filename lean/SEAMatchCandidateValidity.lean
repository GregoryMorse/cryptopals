import SEAMatchCompleteCandidates

set_option autoImplicit false
set_option Elab.async false

/-! Exact complete candidate sets: range, literal retained restrictions,
base congruence and the point-annihilator equation, in both directions. -/
namespace Cryptopals.SEAMatchCandidateValidity

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion
open SEAControllerMatchScan SEAMatchCompleteCandidates

theorem checks_imply_retains (value : Int) (observations : List Observation)
    (checks : SEAMatchRestrictionWork.Checks value observations) : ∀ item ∈ observations, Retains value item := by
  intro item member
  have present := (SEAMatchRestrictionWork.checks_all value observations).mp checks item member
  refine ⟨?_, List.mem_map.mpr ⟨value % item.ell, present, by simp only [Int.emod_emod]⟩⟩
  intro empty
  rw [empty] at present
  cases present

theorem collision_annihilates {G : Type*} [AddCommGroup G] (point : G)
    (field actual trace base leftMod rightMod left right : Int)
    (represented : actual = trace+base*(rightMod*left+leftMod*right))
    (collision : (field+1-trace) • point-left • ((base*rightMod) • point) = right • ((base*leftMod) • point)) :
    (field+1-actual) • point = 0 := by
  have scalarEq : field+1-actual = (field+1-trace)-left*(base*rightMod)-right*(base*leftMod) := by
    rw [represented]
    ring
  rw [scalarEq, sub_zsmul, sub_zsmul]
  simpa only [mul_zsmul, sub_eq_add_neg] using (sub_eq_zero.mpr collision)

theorem returned_member_valid (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations) (output : List Int)
    (returned : (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).result = .ok (some output))
    (query : Int) (member : query ∈ output) :
    -(bound : Int) ≤ query ∧ query ≤ bound ∧ SEAMatchRestrictionWork.Checks query observations ∧
      query % (base : Int) = trace % (base : Int) ∧ ((p : Int)+1-query) • point = 0 := by
  obtain ⟨state, prepared, exactSet⟩ := SEAMatchFullMeaning.returned_complete_set csharp p a b point trace base bound observations limit
    basePositive ready canonical output returned
  have fullMember := (exactSet query).mp member
  obtain ⟨right, rightMember, rowMember⟩ := List.mem_flatMap.mp fullMember
  obtain ⟨left, leftMember, matched⟩ := List.mem_filterMap.mp rowMember
  unfold matchedCandidate at matched
  dsimp only at matched
  split at matched
  · rename_i accepted
    have represented := Option.some.inj matched
    have source := SEAMatchGeneratedScanWork.returned_source csharp p a b point trace base observations limit ready state prepared
    have rightSource := rightMember
    have leftSource := leftMember
    rw [source] at rightSource leftSource
    have checks := SEAMatchCongruence.generated_checks trace base observations basePositive ready canonical left right leftSource rightSource
    have rawChecks : SEAMatchRestrictionWork.Checks
        (trace+(base : Int)*((state.crt.rightMod : Int)*left+(state.crt.leftMod : Int)*right)) observations := by
      simpa only [source, SEACrtPreparationProgram.sourceState] using checks
    rw [represented] at rawChecks
    refine ⟨by simpa only [represented] using accepted.2.1, by simpa only [represented] using accepted.2.2, rawChecks, ?_, ?_⟩
    · rw [← represented]
      simp only [Int.add_emod, Int.mul_emod, Int.emod_self, zero_mul, Int.zero_emod, add_zero, Int.emod_emod]
    · obtain ⟨q, g1, g2⟩ := SEAMatchingPreparationWork.returned_context csharp p a b point trace base observations limit state prepared
      have collision := accepted.1
      rw [q, g1, g2] at collision
      apply collision_annihilates point (p : Int) query trace base state.crt.leftMod state.crt.rightMod left right represented.symm
      simpa only [SEAMatchingSetupWork.qScalar, SEAMatchingSetupWork.groupScalar, Nat.cast_mul] using collision
  · cases matched

theorem returned_exact_candidates (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations) (traceNonnegative : 0 ≤ trace) (traceUnder : trace < base)
    (wide : 2*bound < base*SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups observations).left*
      SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups observations).right)
    (output : List Int)
    (returned : (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).result = .ok (some output))
    (query : Int) :
    query ∈ output ↔ -(bound : Int) ≤ query ∧ query ≤ bound ∧ SEAMatchRestrictionWork.Checks query observations ∧
      query % (base : Int) = trace % (base : Int) ∧ ((p : Int)+1-query) • point = 0 := by
  constructor
  · exact returned_member_valid csharp p a b point trace base bound observations limit basePositive ready canonical output returned query
  · rintro ⟨lower, upper, checks, baseCorrect, order⟩
    exact returned_contains_every_compatible csharp p a b point trace query base bound observations limit basePositive ready canonical
      (checks_imply_retains query observations checks) traceNonnegative traceUnder baseCorrect wide lower upper order output returned

end Cryptopals.SEAMatchCandidateValidity
