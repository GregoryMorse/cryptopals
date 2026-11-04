import SchoofRetryResultWork
import SchoofSubtractionRowWork

set_option autoImplicit false
set_option Elab.async false

/-! The two eager child results are inserted before set/distinct
selection. None is an inserted value as well. Collection/control fees
include both answers even when they fail or disagree. -/
namespace Cryptopals.SEAElkiesEagerAgreementWork

def distinctPair (left right : Option Nat) : List (Option Nat) :=
  if left=right then [left] else [left,right]

def selectDistinct : List (Option Nat) → Option Nat
  | [value] => value
  | _ => none

theorem agreement (left right : Option Nat) :
    selectDistinct (distinctPair left right)=SchoofRetryResultWork.merge left right := by
  cases left with
  | none => cases right <;> simp [distinctPair,selectDistinct,SchoofRetryResultWork.merge]
  | some left =>
      cases right with
      | none => simp [distinctPair,selectDistinct,SchoofRetryResultWork.merge]
      | some right =>
          by_cases same : left=right
          · subst right; simp [distinctPair,selectDistinct,SchoofRetryResultWork.merge]
          · simp [distinctPair,selectDistinct,SchoofRetryResultWork.merge,same]

theorem selected_iff (left right : Option Nat) (value : Nat) :
    selectDistinct (distinctPair left right)=some value ↔ left=some value ∧ right=some value := by
  rw [agreement,SchoofRetryResultWork.merge_iff]

theorem both_collected (left right : Option Nat) : left ∈ distinctPair left right ∧ right ∈ distinctPair left right := by
  by_cases same : left=right <;> simp [distinctPair,same]

theorem distinct_count (left right : Option Nat) :
    (distinctPair left right).length=1 ↔ left=right := by
  by_cases same : left=right <;> simp [distinctPair,same]

def insertionFee (answer : Option Nat) : Nat := (answer.getD 0).size+8
def firstFee (left : Option Nat) : Nat := insertionFee left+4

def comparisonFee : Option Nat → Option Nat → Nat
  | some left,some right => SchoofSchoolbookWork.charge left right+left.size+right.size+8
  | _,_ => 8

def lastFee (left right : Option Nat) : Nat := insertionFee right+comparisonFee left right+12
def budget (bits : Nat) : Nat := (2*bits+1)^2+6*bits+64

def Bounded (ell : Nat) (answer : Option Nat) : Prop := ∀ value, answer=some value → value < ell

theorem answer_bits (ell bits : Nat) (bound : ell.size≤bits) (answer : Option Nat) (good : Bounded ell answer) :
    (answer.getD 0).size≤bits := by
  cases answer with
  | none => simp
  | some value => exact (Nat.size_le_size (Nat.le_of_lt (good value rfl))).trans bound

theorem comparison_fee (ell bits : Nat) (bound : ell.size≤bits) (left right : Option Nat)
    (hl : Bounded ell left) (hr : Bounded ell right) : comparisonFee left right≤(2*bits+1)^2+2*bits+8 := by
  cases left with
  | none => change 8≤(2*bits+1)^2+2*bits+8; omega
  | some left =>
      cases right with
      | none => change 8≤(2*bits+1)^2+2*bits+8; omega
      | some right =>
          have lb : left.size≤bits := (Nat.size_le_size (Nat.le_of_lt (hl left rfl))).trans bound
          have rb : right.size≤bits := (Nat.size_le_size (Nat.le_of_lt (hr right rfl))).trans bound
          have work := SchoofSubtractionRowWork.charge_of_sizes (left:Int) (right:Int) bits bits lb rb
          have same : bits+bits+1=2*bits+1 := by omega
          rw [same] at work
          change SchoofSchoolbookWork.charge left right+left.size+right.size+8≤(2*bits+1)^2+2*bits+8
          omega

theorem both_fees_bound (ell bits : Nat) (bound : ell.size≤bits) (left right : Option Nat)
    (hl : Bounded ell left) (hr : Bounded ell right) : firstFee left+lastFee left right≤budget bits := by
  have a := answer_bits ell bits bound left hl
  have b := answer_bits ell bits bound right hr
  have c := comparison_fee ell bits bound left right hl hr
  unfold firstFee lastFee insertionFee budget
  omega

theorem finish_fee (bits : Nat) : 6≤budget bits := by unfold budget; omega

end Cryptopals.SEAElkiesEagerAgreementWork
