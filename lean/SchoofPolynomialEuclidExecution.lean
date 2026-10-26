import SchoofPolynomialArithmeticWork

set_option autoImplicit false

/-! A generated, terminating source-shaped extended polynomial Euclid
execution. It computes every quotient/coefficient update and work charge;
no externally supplied trace, successful inverse or iteration schedule is
an input. The projected plain-gcd charge omits coefficient operations. -/
namespace Cryptopals.SchoofPolynomialEuclidExecution

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialArrayBounds SchoofPolynomialArithmeticWork

structure State where
  oldR : List Int
  right : List Int
  oldC : List Int
  coefficient : List Int

structure Report where
  finalR : List Int
  finalC : List Int
  discarded : List Int
  rows : Nat
  gcdCost : Nat
  cost : Nat
  states : List State

noncomputable def run (skip : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (oldR right oldC coefficient : List Int) (canonical : normalizeFieldArray p right = right) : Report :=
  if empty : right = [] then ⟨oldR,oldC,coefficient,0,1,1,[⟨oldR,right,oldC,coefficient⟩]⟩
  else
    let initial := right.dropLast
    let lead := right.getLast empty
    have decomposition : initial ++ [lead] = right := List.dropLast_append_getLast empty
    have nonzero : (lead : ZMod p) ≠ 0 := by
      have nonzero := normalizeFieldArray_lead_nonzero p right (by rw [canonical]; exact empty)
      simpa only [canonical] using nonzero
    let witness := manualInverseInt_correct p lead nonzero
    let inverse := witness.choose
    have found : manualInverseInt p lead = some inverse := witness.choose_spec.1
    have law : (lead : ZMod p)*(inverse : ZMod p)=1 := witness.choose_spec.2
    let division := sourceDivisionResult p initial oldR lead inverse law
    let product := multiplyIntegerLoops p division.1 coefficient
    let nextCoefficient := sourceIntegerDifference p oldC product
    have shorter : division.2.length < right.length := by
      have short := (sourceDivisionResult_certificate p initial oldR lead inverse law).2
      rw [decomposition] at short
      exact short
    have nextCanonical : normalizeFieldArray p division.2 = division.2 :=
      sourceDivisionResult_remainder_canonical p initial oldR lead inverse law
    let later := run skip p right division.2 coefficient nextCoefficient nextCanonical
    let divisionCost := SchoofDivisionWrapperWork.cost p initial oldR lead inverse law
    let coefficientCost := differenceCost skip p oldC division.1 coefficient
    ⟨later.finalR,later.finalC,later.discarded,later.rows+1,later.gcdCost+divisionCost+2,
      later.cost+divisionCost+coefficientCost+8,⟨oldR,right,oldC,coefficient⟩::later.states⟩
termination_by right.length
decreasing_by exact shorter

variable (skip : Bool) (p : Nat) [Fact (Nat.Prime p)]

theorem trace_generated (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) :
    let report := run skip p oldR right oldC coefficient canonical
    SchoofInverseBridge.SourceInverseTrace p oldR right oldC coefficient report.finalR report.finalC := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 oldR oldC coefficient canonical =>
      exact SchoofInverseBridge.SourceInverseTrace.done oldR oldC coefficient
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      rw [← decomposition]
      exact SchoofInverseBridge.SourceInverseTrace.step oldR initial oldC coefficient lead inverse law found
        later.finalR later.finalC (by simpa only [decomposition] using ih)

theorem gcd_correct (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) :
    EuclideanDomain.gcd (fromCoefficients (castCoefficients p right)) (fromCoefficients (castCoefficients p oldR)) =
      fromCoefficients (castCoefficients p (run skip p oldR right oldC coefficient canonical).finalR) :=
  (trace_generated skip p oldR right oldC coefficient canonical).gcd_correct p

theorem rows_bound (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) :
    (run skip p oldR right oldC coefficient canonical).rows ≤ right.length := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => exact Nat.zero_le _
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      dsimp only [later] at *
      omega

theorem states_count (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) :
    let report := run skip p oldR right oldC coefficient canonical
    report.states.length = report.rows+1 := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => rfl
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      dsimp only [later] at *
      simpa only [List.length_cons] using congrArg (·+1) ih

theorem final_canonical (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) (oldCanonical : normalizeFieldArray p oldR = oldR) :
    normalizeFieldArray p (run skip p oldR right oldC coefficient canonical).finalR =
      (run skip p oldR right oldC coefficient canonical).finalR :=
  (trace_generated skip p oldR right oldC coefficient canonical).final_canonical p oldCanonical canonical

theorem states_potential (limit : Nat) (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) (valid : Potential limit oldR right oldC coefficient) :
    ∀ state ∈ (run skip p oldR right oldC coefficient canonical).states,
      Potential limit state.oldR state.right state.oldC state.coefficient := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => intro state member; simpa only [List.mem_singleton.mp member] using valid
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      have next := next_potential p limit oldR initial oldC coefficient lead inverse law (by simpa only [decomposition] using valid)
      dsimp only at next
      rw [decomposition] at next
      intro state member
      rcases List.mem_cons.mp member with first | rest
      · subst state; exact valid
      · exact ih next state rest

theorem final_potential (limit : Nat) (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) (valid : Potential limit oldR right oldC coefficient) :
    let report := run skip p oldR right oldC coefficient canonical
    Potential limit report.finalR [] report.finalC report.discarded := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => exact valid
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      have next := next_potential p limit oldR initial oldC coefficient lead inverse law (by simpa only [decomposition] using valid)
      dsimp only at next
      rw [decomposition] at next
      exact ih next

theorem states_canonical (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right) (oldCanonical : normalizeFieldArray p oldR = oldR)
    (oldCoefficientCanonical : normalizeFieldArray p oldC = oldC)
    (coefficientCanonical : normalizeFieldArray p coefficient = coefficient) :
    ∀ state ∈ (run skip p oldR right oldC coefficient canonical).states,
      normalizeFieldArray p state.oldR = state.oldR ∧ normalizeFieldArray p state.right = state.right ∧
      normalizeFieldArray p state.oldC = state.oldC ∧ normalizeFieldArray p state.coefficient = state.coefficient := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 oldR oldC coefficient canonical =>
      intro state member
      simpa only [List.mem_singleton.mp member] using ⟨oldCanonical,canonical,oldCoefficientCanonical,coefficientCanonical⟩
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      have next := ih canonical coefficientCanonical (source_difference_canonical p oldC product)
      intro state member
      rcases List.mem_cons.mp member with first | rest
      · subst state; exact ⟨oldCanonical,canonical,oldCoefficientCanonical,coefficientCanonical⟩
      · exact next state rest

end Cryptopals.SchoofPolynomialEuclidExecution
