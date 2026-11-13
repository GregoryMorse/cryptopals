import SEAMatchScanCompletion
import SEAMatchCongruence

set_option autoImplicit false
set_option Elab.async false

/-! The complete paid two-list attempt, starting with actual CRT/table
preparation. Public price bounds contain only input observations, field,
trace/base/bound and declared limit, never a successful table or fee. -/
namespace Cryptopals.SEAMatchGeneratedScanWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion
open SEAControllerPrimePartition59 SEAMatchingPreparationWork SEAMatchScanWork

def parameters (trace : Int) (base bound : Nat) (observations : List Observation)
    (crt : SEACrtPreparationProgram.State) : SEAMatchCandidateWork.Parameters :=
  ⟨trace, base, crt.leftMod, crt.rightMod, bound, observations⟩

def originalParameters (trace : Int) (base bound : Nat) (observations : List Observation) : SEAMatchCandidateWork.Parameters :=
  ⟨trace, base, product (SEACrtPreparationProgram.groups observations).left,
    product (SEACrtPreparationProgram.groups observations).right, bound, observations⟩

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) : SEAMatchBucketScanWork.Report :=
  let prepared := SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit
  match prepared.value with
  | none => ⟨.ok none, 0, prepared.work+1⟩
  | some state =>
      let input := parameters trace base bound observations state.crt
      let lookup := fun right => SEAMatchRightLookupWork.compute csharp p a b state.context.g2 right state.table
      let scanned := SEAMatchScanWork.compute csharp input limit lookup state.crt.rights state.crt.lefts.length []
      ⟨scanned.result, scanned.counter, prepared.work+scanned.work+5⟩

def budget (p : Nat) (trace : Int) (base bound : Nat) (observations : List Observation) (limit : Nat) : Nat :=
  let input := originalParameters trace base bound observations
  SEAMatchingPreparationWork.budget p trace base observations limit +
    SEAMatchScanWork.budget input input.leftMod.size input.rightMod.size limit
      (SEAMatchRightLookupWork.budget p input.rightMod.size limit) limit + 5

theorem returned_parameters (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state) :
    parameters trace base bound observations state.crt = originalParameters trace base bound observations := by
  have crt := returned_crt csharp p a b point trace base observations limit state returned
  have widths := SEACrtMatchingWidths.returned_widths csharp trace base observations limit ready state.crt crt
  simp only [parameters, originalParameters, widths.1, widths.2.1]

theorem returned_source (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state) :
    state.crt = SEACrtPreparationProgram.sourceState trace base (SEACrtPreparationProgram.groups observations) := by
  have crt := returned_crt csharp p a b point trace base observations limit state returned
  rw [SEACrtPreparationProgram.prepared_result csharp trace base observations limit ready] at crt
  split at crt
  · cases crt
  · exact (Option.some.inj crt).symm

theorem generated_safe (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).value = some state)
    (right : Int) (rightMember : right ∈ state.crt.rights)
    (left : Int) (leftMember : left ∈ (SEAMatchRightLookupWork.compute csharp p a b state.context.g2 right state.table).value) :
    (SEAMatchCandidateWork.compute csharp (parameters trace base bound observations state.crt) left right).result ≠ .error () := by
  rw [SEAMatchRightLookupWork.generated_value csharp p a b point trace base observations limit state returned] at leftMember
  have leftSource := (List.mem_filter.mp leftMember).1
  have source := returned_source csharp p a b point trace base observations limit ready state returned
  rw [source] at leftSource rightMember
  have checks := SEAMatchCongruence.generated_checks trace base observations basePositive ready canonical left right leftSource rightMember
  apply SEAMatchCandidateWork.no_error csharp _ left right (SEAMatchCongruence.ready_positives observations base ready)
  simpa only [parameters, source, SEACrtPreparationProgram.sourceState, SEAMatchCandidateWork.value] using checks

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (compute csharp p a b point trace base bound observations limit).work ≤ budget p trace base bound observations limit := by
  have preparation := SEAMatchingPreparationWork.complete_cost csharp p a b aCanonical bCanonical point trace base observations limit ready nonempty
  unfold compute
  dsimp only
  split
  · dsimp only [budget]; omega
  · rename_i state returned
    have crt := returned_crt csharp p a b point trace base observations limit state returned
    obtain ⟨leftMod, rightMod, _, rightWidths⟩ := SEACrtMatchingWidths.returned_widths csharp trace base observations limit ready state.crt crt
    have limits := returned_limits csharp p a b point trace base observations limit ready state returned
    let input := parameters trace base bound observations state.crt
    let lookup : Lookup := fun right => SEAMatchRightLookupWork.compute csharp p a b state.context.g2 right state.table
    have scanned := SEAMatchScanWork.complete_cost csharp input limit lookup state.crt.rights state.crt.lefts.length []
      state.crt.leftMod.size state.crt.rightMod.size (SEAMatchRightLookupWork.budget p state.crt.rightMod.size limit)
      (SEAMatchCongruence.ready_positives observations base ready) (by omega) (by simp) (by simp) (by simp [SEAMatchBucketScanWork.Widths])
      (fun right _ left member => SEAMatchRightLookupWork.generated_widths csharp p a b point trace base observations limit ready state returned right left member)
      rightWidths
      (fun right _ => SEAMatchRightLookupWork.generated_length csharp p a b point trace base observations limit ready state returned right)
      (fun right member => SEAMatchRightLookupWork.generated_cost csharp p a b aCanonical bCanonical point trace base observations limit ready state returned right member)
    have counted : SEAMatchScanWork.budget input state.crt.leftMod.size state.crt.rightMod.size limit
        (SEAMatchRightLookupWork.budget p state.crt.rightMod.size limit) state.crt.rights.length ≤
        SEAMatchScanWork.budget input state.crt.leftMod.size state.crt.rightMod.size limit
          (SEAMatchRightLookupWork.budget p state.crt.rightMod.size limit) limit := by
      unfold SEAMatchScanWork.budget
      exact Nat.add_le_add_right (Nat.mul_le_mul_right _ (by omega : state.crt.rights.length ≤ limit)) 1
    have price := scanned.trans counted
    dsimp only [input] at price
    rw [returned_parameters csharp p a b point trace base bound observations limit ready state returned, leftMod, rightMod] at price
    rw [returned_parameters csharp p a b point trace base bound observations limit ready state returned]
    dsimp only [budget, originalParameters]
    dsimp only [lookup] at price
    dsimp only [originalParameters] at price
    omega

theorem no_error (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations) :
    (compute csharp p a b point trace base bound observations limit).result ≠ .error () := by
  unfold compute
  dsimp only
  split
  · simp
  · rename_i state returned
    exact SEAMatchScanCompletion.no_error csharp _ limit _ _ _ []
      (fun right rightMember left leftMember => generated_safe csharp p a b point trace base bound observations limit basePositive ready canonical
        state returned right rightMember left leftMember)

end Cryptopals.SEAMatchGeneratedScanWork
