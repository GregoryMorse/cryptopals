import SEAElkiesScanSelection
import SchoofIntegerValidity

set_option autoImplicit false
set_option Elab.async false

/-! Reached-coordinate invariants for the actual signed scan. A closed
arithmetic predicate propagates through both comparisons, ordinate-only
negation and every exceptional addition. Its error payload is an output
of that induction, not a supplied split-domain certificate. -/
namespace Cryptopals.SEAElkiesScanSafety

open SchoofIntegerValidity SchoofPointRuntime SchoofPointExceptionValues SchoofPointSchedules
open SEAElkiesScanProgram

abbrev Value := SEAElkiesScanProgram.Value
abbrev Point := SEAElkiesScanProgram.Point

def ExceptGood {E A : Type*} (valid : E → Prop) (post : A → Prop) : Except E A → Prop
  | .error value => valid value
  | .ok value => post value

theorem outcome_good {R A : Type} (ops : SchoofIntegerProjective.Arithmetic R)
    (valid : R → Prop) (post : A → Prop) (action : SchoofIntegerExceptions.Outcome ops A)
    (safe : Safe valid post action) : ExceptGood valid post (toExcept action) := by
  cases action <;> exact safe

theorem bind_good {E A B : Type*} (valid : E → Prop) (middle : A → Prop) (post : B → Prop)
    (first : Except E A) (next : A → Except E B) (head : ExceptGood valid middle first)
    (tail : ∀ value, middle value → ExceptGood valid post (next value)) :
    ExceptGood valid post (first.bind next) := by
  cases first with
  | error value => exact head
  | ok value => exact tail value head

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem same_safe (ctx : Context p height width) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (left right : Point)
    (hl : PointValid P left) (hr : PointValid P right) :
    ExceptGood P (fun _ => True) (SchoofPointEqualityWork.sameReference ctx left right) :=
  outcome_good (manualArithmetic ctx) P (fun _ => True) _
    (samePoint_safe (manualArithmetic ctx) P closed left right hl hr)

theorem opposite_valid (ctx : Context p height width) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (current : Point) (good : PointValid P current) :
    PointValid P (SEAElkiesSignedOppositeWork.reference p current) := by
  refine ⟨good.x,?_,good.z⟩
  change P ((manualArithmetic ctx).neg current.y)
  exact closed.neg current.y good.y

theorem add_safe (ctx : Context p height width) (input : List Int) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (coefficient : P (SchoofPointDoubleWork.coefficient ctx input))
    (left right : Point) (hl : PointValid P left) (hr : PointValid P right) :
    ExceptGood P (PointValid P) (SchoofPointAdditionWork.addReference ctx input left right) :=
  outcome_good (manualArithmetic ctx) P (PointValid P) _
    (addHost_safe (manualArithmetic ctx) P closed (SchoofPointDoubleWork.coefficient ctx input) coefficient left right hl hr)

theorem comparisons_safe (ctx : Context p height width) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (ell scalar : Nat) (frobenius current : Point)
    (hf : PointValid P frobenius) (hc : PointValid P current) (history : List Nat) :
    ExceptGood P (fun _ => True) (SEAElkiesSignedComparisonsWork.reference ctx ell scalar frobenius current history) := by
  unfold SEAElkiesSignedComparisonsWork.reference SEAElkiesSignedNegativeWork.reference
    SEAElkiesSignedNegativeWork.compareReference
  apply bind_good P (fun _ => True) (fun _ => True) _ _ (same_safe ctx P closed frobenius current hf hc)
  intro flag _
  exact bind_good P (fun _ => True) (fun _ => True) _ _
    (same_safe ctx P closed frobenius _ hf (opposite_valid ctx P closed current hc)) (fun _ _ => trivial)

theorem row_safe (ctx : Context p height width) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (ell scalar : Nat) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : PointValid P frobenius) (hc : PointValid P current) (history : List Nat) :
    ExceptGood P (fun _ => True) (SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history) := by
  unfold SEAElkiesSignedRowWork.reference
  split
  · unfold SEAElkiesSignedRowWork.continuedReference
    exact bind_good P (fun _ => True) (fun _ => True) _ _
      (comparisons_safe ctx P closed ell scalar frobenius current hf hc history) (fun _ _ => trivial)
  · trivial

theorem scan_safe (ctx : Context p height width) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (input : List Int)
    (coefficient : P (SchoofPointDoubleWork.coefficient ctx input)) (ell : Nat) (low : List Int) (leading : Int)
    (frobenius seed : Point) (hf : PointValid P frobenius) (hs : PointValid P seed)
    (rows : List Nat) (current : Point) (hc : PointValid P current) (history : List Nat) :
    ExceptGood P (fun _ => True) (reference ctx ell low leading input frobenius seed rows current history) := by
  induction rows generalizing current history with
  | nil => trivial
  | cons scalar rest ih =>
      rw [reference]
      apply bind_good P (fun _ => True) (fun _ => True) _ _
        (row_safe ctx P closed ell scalar low leading frobenius current hf hc history)
      intro answer _
      cases answer with
      | none => trivial
      | some saved =>
          change ExceptGood P (fun _ => True)
            (if rest.isEmpty then reference ctx ell low leading input frobenius seed rest current saved
             else (SchoofPointAdditionWork.addReference ctx input current seed).bind
               (fun next => reference ctx ell low leading input frobenius seed rest next saved))
          split
          · exact ih current hc saved
          · exact bind_good P (PointValid P) (fun _ => True) _ _
              (add_safe ctx input P closed coefficient current seed hc hs)
              (fun next good => ih next good saved)

theorem selection_safe (ctx : Context p height width) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (input : List Int)
    (coefficient : P (SchoofPointDoubleWork.coefficient ctx input)) (ell : Nat) (low : List Int) (leading : Int)
    (frobenius seed : Point) (hf : PointValid P frobenius) (hs : PointValid P seed) :
    ExceptGood P (fun _ => True) (SEAElkiesScanSelection.reference ctx ell low leading input frobenius seed) := by
  unfold SEAElkiesScanSelection.reference SEAElkiesScanBudget.reference
  exact bind_good P (fun _ => True) (fun _ => True) _ _
    (scan_safe ctx P closed input coefficient ell low leading frobenius seed hf hs _ seed hs []) (fun _ _ => trivial)

theorem failed_payload (ctx : Context p height width) (P : Value → Prop)
    (closed : Closed (manualArithmetic ctx) P) (input : List Int)
    (coefficient : P (SchoofPointDoubleWork.coefficient ctx input)) (ell : Nat) (low : List Int) (leading : Int)
    (frobenius seed : Point) (hf : PointValid P frobenius) (hs : PointValid P seed) (value : Value)
    (failed : SEAElkiesScanSelection.reference ctx ell low leading input frobenius seed=.error value) : P value := by
  have safe := selection_safe ctx P closed input coefficient ell low leading frobenius seed hf hs
  rw [failed] at safe
  exact safe

end Cryptopals.SEAElkiesScanSafety
