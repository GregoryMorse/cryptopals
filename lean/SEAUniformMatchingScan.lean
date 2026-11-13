import SEAUniformMatchingPreparation
import SEAUniformFinishPrices
import SEAMatchGeneratedScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform complete/aborted matching price, including actual full-point
lookups and every colliding bucket member. Preparation is priced with
its real precheck, not its unconditionally expanded candidate counts. -/
namespace Cryptopals.SEAUniformMatchingScan

open SEAUniformRows SEAControllerFallback SEAControllerExactCompletion
open AffinePointArithmetic SEAGroupArithmeticWork

def candidatePrice (count maximum room bound : Nat) : Nat :=
  let bits := 6*room+bound.size+1
  SEAMatchCandidateWork.arithmeticBudget bits+SEAMatchCandidateWork.rangeBudget (3*bits+2)+
    SEAUniformFinishPrices.restrictionPrice count maximum bound.size+6

def bucketPrice (count maximum room bound limit : Nat) : Nat :=
  limit*(candidatePrice count maximum room bound+SEAIntegerSetWork.insertBudget bound.size limit+
    SEACrtOrderingWork.administration limit+6)+1

def suffixPrice (p count maximum room bound limit : Nat) : Nat :=
  limit*(SEAMatchRightLookupWork.budget p room limit+bucketPrice count maximum room bound limit+
    SEACrtOrderingWork.administration limit+5)+1

def price (p count maximum bound limit : Nat) : Nat :=
  let room := SEAUniformCrtPreparation.width count maximum
  SEAUniformMatchingPreparation.price p count maximum room room limit+suffixPrice p count maximum room bound limit+5

theorem candidate_budget (input : SEAMatchCandidateWork.Parameters) (leftBits rightBits count maximum room : Nat)
    (bounded : Bounded count maximum input.observations)
    (traceWidth : input.trace.natAbs.size ≤ room) (baseWidth : input.base.size ≤ room)
    (leftModWidth : input.leftMod.size ≤ room) (rightModWidth : input.rightMod.size ≤ room)
    (leftWidth : leftBits ≤ room) (rightWidth : rightBits ≤ room) :
    SEAMatchCandidateWork.budget input leftBits rightBits ≤ candidatePrice count maximum room input.bound := by
  have width : SEAMatchCandidateWork.operandBits input leftBits rightBits ≤ 6*room+input.bound.size+1 := by
    unfold SEAMatchCandidateWork.operandBits
    omega
  have checked := SEAUniformFinishPrices.restriction_budget input.bound.size count maximum input.bound.size
    input.observations bounded (Nat.le_refl _)
  dsimp only [SEAMatchCandidateWork.budget, candidatePrice]
  unfold SEAMatchCandidateWork.arithmeticBudget SEAMatchCandidateWork.rangeBudget
  gcongr

theorem suffix_budget (p : Nat) (input : SEAMatchCandidateWork.Parameters)
    (leftBits rightBits limit lookupBudget rights count maximum room : Nat)
    (bounded : Bounded count maximum input.observations)
    (traceWidth : input.trace.natAbs.size ≤ room) (baseWidth : input.base.size ≤ room)
    (leftModWidth : input.leftMod.size ≤ room) (rightModWidth : input.rightMod.size ≤ room)
    (leftWidth : leftBits ≤ room) (rightWidth : rightBits ≤ room)
    (lookupWidth : lookupBudget ≤ SEAMatchRightLookupWork.budget p room limit) (length : rights ≤ limit) :
    SEAMatchScanWork.budget input leftBits rightBits limit lookupBudget rights ≤ suffixPrice p count maximum room input.bound limit := by
  have candidate := candidate_budget input leftBits rightBits count maximum room bounded traceWidth baseWidth
    leftModWidth rightModWidth leftWidth rightWidth
  unfold SEAMatchScanWork.budget SEAMatchBucketScanWork.budget suffixPrice bucketPrice
  gcongr

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound limit count maximum : Nat)
    (observations : List Observation) (bounded : Bounded count maximum observations)
    (traceWidth : trace.natAbs.size ≤ SEAUniformCrtPreparation.width count maximum)
    (baseWidth : base.size ≤ SEAUniformCrtPreparation.width count maximum)
    (ready : PrimeReady observations base) (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (SEAMatchGeneratedScanWork.compute csharp p a b point trace base bound observations limit).work ≤ price p count maximum bound limit := by
  have prepared := SEAUniformMatchingPreparation.complete_cost csharp p a b aCanonical bCanonical point trace base limit count maximum
    (SEAUniformCrtPreparation.width count maximum) (SEAUniformCrtPreparation.width count maximum) observations bounded traceWidth baseWidth ready nonempty
  have groups := groups_bounded count maximum observations bounded
  have leftGroup := product_size count maximum _ groups.1
  have rightGroup := product_size count maximum _ groups.2
  unfold SEAMatchGeneratedScanWork.compute
  dsimp only
  split
  · dsimp only [price]
    omega
  · rename_i state returned
    have crt := SEAMatchingPreparationWork.returned_crt csharp p a b point trace base observations limit state returned
    obtain ⟨leftMod, rightMod, _, rightWidths⟩ := SEACrtMatchingWidths.returned_widths csharp trace base observations limit ready state.crt crt
    have limits := SEAMatchingPreparationWork.returned_limits csharp p a b point trace base observations limit ready state returned
    have left : state.crt.leftMod.size ≤ SEAUniformCrtPreparation.width count maximum := by rw [leftMod]; exact leftGroup
    have right : state.crt.rightMod.size ≤ SEAUniformCrtPreparation.width count maximum := by rw [rightMod]; exact rightGroup
    let input := SEAMatchGeneratedScanWork.parameters trace base bound observations state.crt
    let lookup : SEAMatchScanWork.Lookup := fun right => SEAMatchRightLookupWork.compute csharp p a b state.context.g2 right state.table
    have scanned := SEAMatchScanWork.complete_cost csharp input limit lookup state.crt.rights state.crt.lefts.length []
      state.crt.leftMod.size state.crt.rightMod.size (SEAMatchRightLookupWork.budget p state.crt.rightMod.size limit)
      (SEAMatchCongruence.ready_positives observations base ready) (by omega) (by simp) (by simp) (by simp [SEAMatchBucketScanWork.Widths])
      (fun right _ left member => SEAMatchRightLookupWork.generated_widths csharp p a b point trace base observations limit ready state returned right left member)
      rightWidths
      (fun right _ => SEAMatchRightLookupWork.generated_length csharp p a b point trace base observations limit ready state returned right)
      (fun right member => SEAMatchRightLookupWork.generated_cost csharp p a b aCanonical bCanonical point trace base observations limit ready state returned right member)
    have suffix := suffix_budget p input state.crt.leftMod.size state.crt.rightMod.size limit
      (SEAMatchRightLookupWork.budget p state.crt.rightMod.size limit) state.crt.rights.length count maximum
      (SEAUniformCrtPreparation.width count maximum) bounded traceWidth baseWidth left right left right
      (SEAUniformGroupPrices.right_budget_mono p state.crt.rightMod.size (SEAUniformCrtPreparation.width count maximum) limit right) (by omega)
    have priced := scanned.trans suffix
    dsimp only [input, lookup, SEAMatchGeneratedScanWork.parameters] at priced
    dsimp only [price, SEAMatchGeneratedScanWork.parameters]
    omega

end Cryptopals.SEAUniformMatchingScan
