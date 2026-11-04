import SEAElkiesScanBudget
import SEAElkiesScanVisits

set_option autoImplicit false

/-! Final source count/head selection is performed after the entire
half scan. Zero and multiple matches return none. Complete execution
bounds cover rejected rows, failed additions and every cache prefix. -/
namespace Cryptopals.SEAElkiesScanSelection

open SchoofPointRuntime SchoofReachedWork SchoofPointBranchRules SchoofPointScheduleBounds
open SEAElkiesScanControl

abbrev Point := SEAElkiesScanProgram.Point
abbrev Value := SEAElkiesScanProgram.Value

def select : List Nat → Option Nat
  | [value] => some value
  | _ => none

theorem selected_iff (history : List Nat) (value : Nat) : select history=some value ↔ history=[value] := by
  cases history with
  | nil => simp [select]
  | cons head rest => cases rest <;> simp [select]

theorem rejected_iff (history : List Nat) : select history=none ↔ history.length≠1 := by
  cases history with
  | nil => simp [select]
  | cons head rest => cases rest <;> simp [select]

def selectionFee (history : List Nat) : Nat := SchoofSchoolbookWork.charge history.length 1+history.length+8

def selectionBudget (ell : Nat) : Nat := (ell.size+2)^2+ell+8

theorem selection_fee_bound (ell : Nat) (history : List Nat) (length : history.length ≤ ell) :
    selectionFee history ≤ selectionBudget ell := by
  have size := Nat.size_le_size length
  have cost := SchoofSubtractionRowWork.charge_of_sizes (history.length:Int) 1 ell.size 1 size (by decide)
  have same : ell.size+1+1=ell.size+2 := by omega
  rw [same] at cost
  unfold selectionFee selectionBudget
  omega

def scalarGood (bits : Nat) (value : Option Nat) : Prop := ∀ entry, value=some entry → entry.size ≤ bits

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def execute (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed : Point) : Run Runtime Value (Option Nat) :=
  bind (SEAElkiesScanBudget.execute ctx ell low leading input frobenius seed)
    (fun answer => match answer with
      | none => returnRun none 4
      | some history => returnRun (select history) (selectionFee history))

noncomputable def reference (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed : Point) : Except Value (Option Nat) :=
  (SEAElkiesScanBudget.reference ctx ell low leading input frobenius seed).bind
    (fun answer => .ok (answer.bind select))

def budget (ctx : Context p height width) (ell : Nat) (low : List Int) (leading : Int) : Nat :=
  SEAElkiesScanBudget.completeBudget ctx ell low leading+selectionBudget ell+1

theorem complete_checked (ctx : Context p height width) (ell : Nat) (positive : 3 ≤ ell)
    (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed) :
    Checked ctx (queries ((ell-1)/2)) (budget ctx ell low leading)
      (execute ctx ell low leading input frobenius seed) (reference ctx ell low leading input frobenius seed)
      (scalarGood ell.size) := by
  have finish : ∀ answer, SEAElkiesSignedRowWork.OptionGood ell.size (2*((ell-1)/2)) answer →
      Checked ctx 0 (selectionBudget ell)
        (match answer with
         | none => returnRun none 4
         | some history => returnRun (select history) (selectionFee history))
        (.ok (answer.bind select)) (scalarGood ell.size) := by
    intro answer good
    cases answer with
    | none =>
        exact checked_weaken ctx 0 4 0 (selectionBudget ell) _ _ _
          (return_checked ctx none 4 (scalarGood ell.size) (by simp [scalarGood])) le_rfl (by unfold selectionBudget; omega)
    | some history =>
        have resultGood : scalarGood ell.size (select history) := by
          intro value selected
          have same := (selected_iff history value).mp selected
          exact good.2 value (by simp [same])
        have fee := selection_fee_bound ell history (by have := good.1; omega)
        exact checked_weaken ctx 0 (selectionFee history) 0 (selectionBudget ell) _ _ _
          (return_checked ctx (select history) (selectionFee history) (scalarGood ell.size) resultGood) le_rfl fee
  have joined := checked_bind ctx (queries ((ell-1)/2)) (SEAElkiesScanBudget.completeBudget ctx ell low leading)
    0 (selectionBudget ell) _ _ _ _ (SEAElkiesSignedRowWork.OptionGood ell.size (2*((ell-1)/2)))
    (scalarGood ell.size)
    (SEAElkiesScanBudget.complete_checked ctx ell positive low leading input inputBound frobenius seed hf hs) finish
  simpa only [execute,reference,budget,Nat.add_zero] using joined

theorem reference_selected_iff (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed : Point) (value : Nat) :
    reference ctx ell low leading input frobenius seed=.ok (some value) ↔
      SEAElkiesScanBudget.reference ctx ell low leading input frobenius seed=.ok (some [value]) := by
  cases scanned : SEAElkiesScanBudget.reference ctx ell low leading input frobenius seed with
  | error split => simp [reference,scanned,Except.bind]
  | ok answer =>
      cases answer with
      | none => simp [reference,scanned,Except.bind]
      | some history => simp [reference,scanned,Except.bind,selected_iff]

theorem actual_selected_counts (ctx : Context p height width) (ell : Nat) (positive : 3 ≤ ell)
    (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (state : Runtime) (valid : Valid ctx state) (value : Nat)
    (returned : (execute ctx ell low leading input frobenius seed state).result=.ok (some value)) :
    SEAElkiesScanVisits.Completed ctx ell low leading input frobenius seed (indices ell) seed [] [value]
      ((ell-1)/2) ((ell-1)/2-1) := by
  have erased := (complete_checked ctx ell positive low leading input inputBound frobenius seed hf hs state valid).1
  have scan := (reference_selected_iff ctx ell low leading input frobenius seed value).mp (erased.symm.trans returned)
  have trace := SEAElkiesScanVisits.returned_completed ctx ell low leading input frobenius seed seed (indices ell) [] [value] scan
  simpa only [indices_length] using trace

theorem actual_selected_range (ctx : Context p height width) (ell : Nat) (positive : 3 ≤ ell)
    (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (state : Runtime) (valid : Valid ctx state) (value : Nat)
    (returned : (execute ctx ell low leading input frobenius seed state).result=.ok (some value)) :
    0 < value ∧ value < ell := by
  have erased := (complete_checked ctx ell positive low leading input inputBound frobenius seed hf hs state valid).1
  have scan := (reference_selected_iff ctx ell low leading input frobenius seed value).mp (erased.symm.trans returned)
  have range := SEAElkiesScanVisits.returned_range ctx ell low leading input frobenius seed seed (indices ell)
    (fun scalar member => indices_legal ell scalar member) [] [value] (by simp) scan
  exact range value (by simp)

end Cryptopals.SEAElkiesScanSelection
