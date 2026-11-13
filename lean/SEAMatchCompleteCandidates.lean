import SEAMatchFullMeaning
import SEAControllerCompleteMatching59

set_option autoImplicit false
set_option Elab.async false

/-! Completeness is universal over every compatible bounded integer,
not only a distinguished curve trace. Both source sign classes and all
colliding list members are reused from the existing collision theorem. -/
namespace Cryptopals.SEAMatchCompleteCandidates

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion
open SEAControllerPrimePartition59 SEAControllerCompositeInverse59 SEAControllerCombinationList
open SEAControllerCombinationCollision SEAControllerMatchScan SEAControllerCompleteMatching59

def sourceFull {G : Type*} [AddCommGroup G] [DecidableEq G] (point : G) (field trace : Int)
    (base bound : Nat) (observations : List Observation) : List Int :=
  let grouped := SEACrtPreparationProgram.groups observations
  let state := SEACrtPreparationProgram.sourceState trace base grouped
  fullMatches ((field+1-trace) • point) (((base*state.rightMod : Nat) : Int) • point)
    (((base*state.leftMod : Nat) : Int) • point) trace base state.leftMod state.rightMod bound state.lefts state.rights

theorem source_contains_every_compatible {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field actual trace : Int) (base bound : Nat) (observations : List Observation)
    (basePositive : 0 < base) (ready : PrimeReady observations base)
    (retained : ∀ item ∈ observations, Retains actual item)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < base)
    (baseCorrect : actual % (base : Int) = trace % (base : Int))
    (wide : 2*bound < base*product (SEACrtPreparationProgram.groups observations).left*
      product (SEACrtPreparationProgram.groups observations).right)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound) (order : (field+1-actual) • point = 0) :
    actual ∈ sourceFull point field trace base bound observations := by
  let L := (SEACrtPreparationProgram.groups observations).left
  let R := (SEACrtPreparationProgram.groups observations).right
  obtain ⟨leftReady, rightReady, leftCoprime, rightCoprime⟩ := SEACrtPreparationProgram.group_domains observations base ready
  have partition := (SEACrtPreparationProgram.groups_valid observations).2
  have leftRetained : ∀ item ∈ L, Retains actual item := by
    intro item member
    exact retained item (partition.mem_iff.mp (List.mem_append.mpr (Or.inl member)))
  have rightRetained : ∀ item ∈ R, Retains actual item := by
    intro item member
    exact retained item (partition.mem_iff.mp (List.mem_append.mpr (Or.inr member)))
  have leftValid := valid_group_from_ready actual L 1 (by omega) leftReady leftRetained
  have rightValid := valid_group_from_ready actual R 1 (by omega) rightReady rightRetained
  have leftMod := ready_combinations_modulus inverse L leftReady
  have rightMod := ready_combinations_modulus inverse R rightReady
  have lp : 0 < (combinations inverse L 1 [0]).1 := by
    rw [leftMod]
    exact_mod_cast ready_product_positive L 1 leftReady
  have rp : 0 < (combinations inverse R 1 [0]).1 := by
    rw [rightMod]
    exact_mod_cast ready_product_positive R 1 rightReady
  have bp : (0 : Int) < base := by exact_mod_cast basePositive
  have baseLeft : (base : Int).natAbs.Coprime (combinations inverse L 1 [0]).1.natAbs := by
    rw [leftMod, Int.natAbs_natCast, Int.natAbs_natCast]
    exact (Nat.coprime_mul_iff_left.mp leftCoprime).1
  have baseRight : ((base : Int)*(combinations inverse L 1 [0]).1).natAbs.Coprime (combinations inverse R 1 [0]).1.natAbs := by
    rw [leftMod, rightMod, ← Nat.cast_mul, Int.natAbs_natCast, Int.natAbs_natCast]
    exact rightCoprime
  have inverseLeft : ((base : Int)*(combinations inverse R 1 [0]).1).natAbs.Coprime (combinations inverse L 1 [0]).1.natAbs := by
    rw [leftMod, rightMod, ← Nat.cast_mul, Int.natAbs_natCast, Int.natAbs_natCast]
    exact leftCoprime
  have leftLaw := inverse_correct ((base : Int)*(combinations inverse R 1 [0]).1) (combinations inverse L 1 [0]).1
    (mul_pos bp rp) lp inverseLeft
  have rightLaw := inverse_correct ((base : Int)*(combinations inverse L 1 [0]).1) (combinations inverse R 1 [0]).1
    (mul_pos bp lp) rp baseRight
  have fullWidth : 2*(bound : Int) < (base : Int)*(combinations inverse L 1 [0]).1*(combinations inverse R 1 [0]).1 := by
    rw [leftMod, rightMod]
    exact_mod_cast wide
  have witness := source_combination_lists_have_true_collision point field actual trace base bound L R inverse
    (inverse ((base : Int)*(combinations inverse R 1 [0]).1) (combinations inverse L 1 [0]).1)
    (inverse ((base : Int)*(combinations inverse L 1 [0]).1) (combinations inverse R 1 [0]).1)
    leftValid rightValid bp lp rp traceNonnegative traceUnder baseLeft baseRight leftLaw rightLaw baseCorrect fullWidth lower upper order
  have included := full_scan_contains_true_from_lists point field actual trace base
    (combinations inverse L 1 [0]).1 (combinations inverse R 1 [0]).1 bound
    (combinations inverse L 1 [0]).2 (combinations inverse R 1 [0]).2
    (inverse ((base : Int)*(combinations inverse R 1 [0]).1) (combinations inverse L 1 [0]).1)
    (inverse ((base : Int)*(combinations inverse L 1 [0]).1) (combinations inverse R 1 [0]).1) witness lower upper
  dsimp only [sourceFull, SEACrtPreparationProgram.sourceState, SEACrtPreparationProgram.values]
  simpa only [leftMod, rightMod, Nat.cast_mul, L, R] using included

theorem returned_contains_every_compatible (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace actual : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations)
    (retained : ∀ item ∈ observations, Retains actual item)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < base)
    (baseCorrect : actual % (base : Int) = trace % (base : Int))
    (wide : 2*bound < base*product (SEACrtPreparationProgram.groups observations).left*
      product (SEACrtPreparationProgram.groups observations).right)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound) (order : ((p : Int)+1-actual) • point = 0)
    (output : List Int)
    (returned : (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).result = .ok (some output)) :
    actual ∈ output := by
  obtain ⟨state, prepared, exactSet⟩ := SEAMatchFullMeaning.returned_complete_set csharp p a b point trace base bound observations limit
    basePositive ready canonical output returned
  apply (exactSet actual).mpr
  have source := SEAMatchGeneratedScanWork.returned_source csharp p a b point trace base observations limit ready state prepared
  obtain ⟨q, g1, g2⟩ := SEAMatchingPreparationWork.returned_context csharp p a b point trace base observations limit state prepared
  rw [q, g1, g2, source]
  change actual ∈ sourceFull point (p : Int) trace base bound observations
  exact source_contains_every_compatible point p actual trace base bound observations basePositive ready retained traceNonnegative traceUnder
    baseCorrect wide lower upper order

end Cryptopals.SEAMatchCompleteCandidates
