import SEABezoutOrderedChecks

set_option autoImplicit false
set_option Elab.async false

/-! Remove computed derivative/cubic lengths from both external-call
budgets. A common original-input limit is established before Euclid;
neither an intermediate bound nor a successful trace is a premise. -/
namespace Cryptopals.SEABezoutUniformWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SchoofPolynomialEuclidExecution SchoofPolynomialEuclidWork SEAKernelGcdRawFinish

def limit (length valueBound : Nat) : Nat := max valueBound (length+1)

def inverseBudget (p coefficientBits length valueBound : Nat) : Nat :=
  valueBound*SEABezoutRawEuclidWork.roundBudget p.size (p.size+coefficientBits+1) (limit length valueBound)+1+
    SEABezoutRawFinishWork.budget p coefficientBits (limit length valueBound)+3

theorem inverse_complete_cost (skip : Bool) (p coefficientBits valueBound : Nat) [Fact (Nat.Prime p)]
    (low value : List Int) (canonical : normalizeFieldArray p value=value) (positive : 0<low.length)
    (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) (valueSize : value.length ≤ valueBound) :
    SEABezoutRawInverseExecution.cost skip p low value canonical positive ≤
      inverseBudget p coefficientBits (kernel low).length valueBound := by
  let width := limit (kernel low).length valueBound
  have initial : Potential width (kernel low) value [] [1] := by
    constructor <;> simp only [List.length_nil,List.length_singleton,Nat.zero_add]
    all_goals unfold width limit; omega
  have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
  have original := SEABezoutRawEuclidWork.complete_cost skip p p.size (p.size+coefficientBits+1) width within
    (by omega) (kernel low) value [] [1] canonical initial (fun cell member => (bounded cell member).trans (by omega))
    rfl (one_canonical p)
  have count := Nat.mul_le_mul_right (SEABezoutRawEuclidWork.roundBudget p.size (p.size+coefficientBits+1) width) valueSize
  unfold SEABezoutRawInverseExecution.cost
  dsimp only
  split
  · rename_i singleton
    let core := run skip p (kernel low) value [] [1] canonical
    let data := SEABezoutRawTerminal.prepare skip p low value canonical positive singleton
    have finalCanonical := SEABezoutRawEuclidWork.final_coefficient_canonical skip p (kernel low) value [] [1]
      canonical rfl (one_canonical p)
    have potential := final_potential skip p width (kernel low) value [] [1] canonical initial
    obtain ⟨coefficientSize,discardedSize⟩ := potential
    simp only [List.length_nil,Nat.add_zero] at coefficientSize
    have finalCost := SEABezoutRawFinishWork.complete_cost skip p coefficientBits width low value core.finalC
      data.lead data.inverse bounded canonical finalCanonical
      (by change (kernel low).length ≤ width; unfold width limit; omega)
      (by unfold width limit; omega) coefficientSize data.leadValid data.inverseValid
    change (SEABezoutRawInverseExecution.finishing skip p low value canonical positive singleton).cost ≤ _ at finalCost
    change core.cost+(SEABezoutRawInverseExecution.finishing skip p low value canonical positive singleton).cost+3 ≤
      valueBound*SEABezoutRawEuclidWork.roundBudget p.size (p.size+coefficientBits+1) width+1+
        SEABezoutRawFinishWork.budget p coefficientBits width+3
    change core.cost ≤ value.length*SEABezoutRawEuclidWork.roundBudget p.size (p.size+coefficientBits+1) width+1 at original
    omega
  · change (run skip p (kernel low) value [] [1] canonical).cost+1 ≤
      valueBound*SEABezoutRawEuclidWork.roundBudget p.size (p.size+coefficientBits+1) width+1+
        SEABezoutRawFinishWork.budget p coefficientBits width+3
    omega

def attemptBudget (p coefficientBits length valueBound : Nat) : Nat :=
  inverseBudget p coefficientBits length valueBound+
    SEABezoutExternalWork.budget p coefficientBits (limit length valueBound)+2

theorem attempt_complete_cost (skip : Bool) (p coefficientBits valueBound : Nat) [Fact (Nat.Prime p)]
    (low value : List Int) (canonical : normalizeFieldArray p value=value) (positive : 0<low.length)
    (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) (valueSize : value.length ≤ valueBound) :
    (SEABezoutAttemptWork.compute skip p low value canonical positive).cost ≤
      attemptBudget p coefficientBits (kernel low).length valueBound := by
  have inverseCost := inverse_complete_cost skip p coefficientBits valueBound low value canonical positive bounded valueSize
  unfold SEABezoutAttemptWork.compute
  cases found : SEABezoutRawInverseExecution.result skip p low value canonical positive with
  | none => dsimp only; unfold attemptBudget; omega
  | some inverse =>
      have shape := SEABezoutRawInverseExecution.returned_shape skip p low value canonical positive inverse found
      have externalCost := SEABezoutExternalWork.complete_cost skip p coefficientBits (limit (kernel low).length valueBound)
        low value inverse (by unfold limit; omega) (by unfold limit; omega)
        (by unfold limit kernel; simp only [List.length_append,List.length_singleton]; omega) bounded canonical shape.1
      dsimp only
      unfold attemptBudget
      omega

def budget (p coefficientBits length : Nat) : Nat :=
  2*attemptBudget p coefficientBits length (max (length-1) 4)+2

theorem prepared_complete_cost (csharp : Bool) (p coefficientBits : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (positive : 0<low.length) (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    (SEABezoutOrderedChecks.prepared csharp p a b low positive).cost ≤ budget p coefficientBits (kernel low).length := by
  let inputs := SEAKernelValidationInputs.compute csharp p a b (kernel low)
  have canonical := SEAKernelValidationInputs.prepared_canonical csharp p (Fact.out : Nat.Prime p).one_lt a b (kernel low)
  have derivativeLength := SEAKernelValidationInputs.derivative_width csharp p a b (kernel low)
  have cubicLength := SEAKernelValidationInputs.cubic_width csharp p a b (kernel low)
  have first := attempt_complete_cost (!csharp) p coefficientBits (max ((kernel low).length-1) 4) low inputs.derivative canonical.1
    positive bounded (by change inputs.derivative.length ≤ _ at derivativeLength; omega)
  have second := attempt_complete_cost (!csharp) p coefficientBits (max ((kernel low).length-1) 4) low inputs.cubic canonical.2
    positive bounded (by change inputs.cubic.length=4 at cubicLength; omega)
  dsimp only [inputs] at first second
  unfold SEABezoutOrderedChecks.prepared SEABezoutOrderedChecks.compute
  dsimp only
  split <;> dsimp only <;> unfold budget <;> omega

end Cryptopals.SEABezoutUniformWork
