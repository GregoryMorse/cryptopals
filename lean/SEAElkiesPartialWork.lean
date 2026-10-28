import SEAElkiesPartialControl
import SEAElkiesPartialSemantics

set_option autoImplicit false

/-! Whole raw-integer and generic scalar-field partials, from original
matrix, coordinate and derivative inputs. All source guards are composed
with immediately accumulated terms; no successful trace is a premise. -/
namespace Cryptopals.SEAElkiesPartialWork

open SchoofCrtStepWork SEAElkiesPartialStream SEAElkiesPartialLayout

def configuration (reduced csharp : Bool) (p : Nat) (x y : Int) (dx dy : Nat) : Config :=
  ⟨reduced,csharp,p,x,y,dx,dy⟩

def initialCost (reduced csharp : Bool) (p : Nat) : Nat :=
  if reduced then SEAFieldScalarWork.normalizeCost csharp p 0+1 else 1

def initialBudget (reduced : Bool) (p : Nat) : Nat :=
  if reduced then SEAFieldScalarWork.normalizeBudget p 0+1 else 1

def finish (reduced csharp : Bool) (p : Nat) (value : Int) : SEAFieldScalarWork.Report :=
  if reduced then ⟨value,0⟩ else
    ⟨SEAFieldScalarWork.normalize csharp p value,SEAFieldScalarWork.normalizeCost csharp p value⟩

def finishBudget (reduced : Bool) (p bits : Nat) : Nat :=
  if reduced then 0 else SEAFieldScalarWork.normalizeBudget p bits

def compute (reduced csharp : Bool) (p : Nat) (x y : Int) (dx dy : Nat) (input : List (List Int)) : SEAFieldScalarWork.Report :=
  let config := configuration reduced csharp p x y dx dy
  let body := run config (cells 0 input) 0
  let done := finish reduced csharp p body.value
  ⟨done.value,body.work+done.work+initialCost reduced csharp p+SEAElkiesPartialControl.compute csharp dx dy input⟩

def height (p coefficientBits rows columns dx dy : Nat) : Nat :=
  SEAElkiesPartialStep.sumBits
    (SEAElkiesMonomialScale.height coefficientBits rows columns dx dy+2*p.size) (rows*columns)

def budget (reduced : Bool) (p coefficientBits xBits yBits rows columns dx dy : Nat) : Nat :=
  let bits := height p coefficientBits rows columns dx dy
  SEAElkiesPartialControl.budget rows columns dx dy coefficientBits+
    initialBudget reduced p+
    rows*columns*(SEAElkiesMonomialWork.budget reduced p coefficientBits xBits yBits rows columns dx dy+
      SEAElkiesPartialStep.addBudget reduced p bits)+finishBudget reduced p bits

theorem initial_cost (reduced csharp : Bool) (p : Nat) (positive : 0 < p) :
    initialCost reduced csharp p ≤ initialBudget reduced p := by
  cases reduced
  · exact le_refl _
  · have normal := SEAFieldScalarWork.normalize_complete_cost csharp p 0 positive 0 (by decide)
    change SEAFieldScalarWork.normalizeCost csharp p 0+1 ≤ SEAFieldScalarWork.normalizeBudget p 0+1
    omega

theorem finish_cost (reduced csharp : Bool) (p bits : Nat) (positive : 0 < p)
    (value : Int) (bounded : value.natAbs.size ≤ bits) :
    (finish reduced csharp p value).work ≤ finishBudget reduced p bits := by
  cases reduced
  · exact SEAFieldScalarWork.normalize_complete_cost csharp p bits positive value bounded
  · exact le_refl _

theorem complete_cost (reduced csharp : Bool) (p coefficientBits xBits yBits columns dx dy : Nat)
    (positive : 0 < p) (x y : Int) (input : List (List Int))
    (bounded : InputBounded input columns coefficientBits)
    (xb : x.natAbs.size ≤ xBits) (yb : y.natAbs.size ≤ yBits) :
    (compute reduced csharp p x y dx dy input).work ≤
      budget reduced p coefficientBits xBits yBits input.length columns dx dy := by
  let config := configuration reduced csharp p x y dx dy
  let bounds : Bounds := ⟨input.length,columns,coefficientBits,xBits,yBits⟩
  have layout := original_bounds input columns coefficientBits xBits yBits bounded
  have capacity : (cells 0 input).length ≤ input.length*columns := by
    rw [cells_length]
    exact cell_count_bound input columns coefficientBits bounded
  have body := original_input_cost config bounds (cells 0 input) (input.length*columns) positive ⟨xb,yb⟩ layout capacity
  have bodyBits : (run config (cells 0 input) 0).value.natAbs.size ≤ height p coefficientBits input.length columns dx dy := body.1
  have final := finish_cost reduced csharp p _ positive _ bodyBits
  have initial := initial_cost reduced csharp p positive
  have control := SEAElkiesPartialControl.complete_cost csharp dx dy columns coefficientBits input bounded
  have count := SEAElkiesPartialLayout.active_count_bound config input columns coefficientBits bounded
  have counted := Nat.mul_le_mul_right
    (SEAElkiesMonomialWork.budget reduced p coefficientBits xBits yBits input.length columns dx dy+
      SEAElkiesPartialStep.addBudget reduced p (height p coefficientBits input.length columns dx dy)) count
  have arithmetic := body.2
  change (run config (cells 0 input) 0).work ≤ activeCount config (cells 0 input)*
    (SEAElkiesMonomialWork.budget reduced p coefficientBits xBits yBits input.length columns dx dy+
      SEAElkiesPartialStep.addBudget reduced p (height p coefficientBits input.length columns dx dy)) at arithmetic
  change (run config (cells 0 input) 0).work+
    (finish reduced csharp p (run config (cells 0 input) 0).value).work+initialCost reduced csharp p+
    SEAElkiesPartialControl.compute csharp dx dy input ≤ _
  unfold budget
  dsimp only
  omega

theorem result_canonical (reduced csharp : Bool) (p : Nat) (positive : 0 < p)
    (x y : Int) (dx dy : Nat) (input : List (List Int)) :
    0 ≤ (compute reduced csharp p x y dx dy input).value ∧
      (compute reduced csharp p x y dx dy input).value < p := by
  cases reduced
  · exact SEAFieldScalarWork.normalize_canonical csharp p positive _
  · exact SEAElkiesPartialStream.field_canonical (configuration true csharp p x y dx dy) (cells 0 input)
      positive rfl 0 ⟨by decide,by exact_mod_cast positive⟩

theorem result_bits (reduced csharp : Bool) (p : Nat) (positive : 0 < p)
    (x y : Int) (dx dy : Nat) (input : List (List Int)) :
    (compute reduced csharp p x y dx dy input).value.natAbs.size ≤ p.size :=
  canonical_bits _ p p.size (result_canonical reduced csharp p positive x y dx dy input) (Nat.le_refl _)

theorem result_derivative (reduced csharp : Bool) (p : Nat) (positive : 0 < p)
    (x y : Int) (dx dy : Nat) (input : List (List Int)) :
    ((compute reduced csharp p x y dx dy input).value : ZMod p)=
      SEAEtaSparsePartials59.evalAt
        (SEAElkiesPartialSemantics.mixed dx dy
          (SEAElkiesPartialSemantics.polynomial (Int.castRingHom (ZMod p)) (cells 0 input)))
        (x : ZMod p) (y : ZMod p) := by
  have body := SEAElkiesPartialSemantics.complete_stream_derivative
    (configuration reduced csharp p x y dx dy) (cells 0 input) positive
  cases reduced
  · change (SEAFieldScalarWork.normalize csharp p (run (configuration false csharp p x y dx dy) (cells 0 input) 0).value : ZMod p)=_
    rw [SEAFieldScalarWork.normalize_field csharp p positive]
    exact body
  · exact body

theorem canonical_int_eq (p : Nat) (left right : Int)
    (hl : 0 ≤ left ∧ left < (p : Int)) (hr : 0 ≤ right ∧ right < (p : Int))
    (same : (left : ZMod p)=(right : ZMod p)) : left=right := by
  have congruent := (ZMod.intCast_eq_intCast_iff' left right p).mp same
  rwa [Int.emod_eq_of_lt hl.1 hl.2,Int.emod_eq_of_lt hr.1 hr.2] at congruent

theorem complete_route_agreement (leftReduced leftCsharp rightReduced rightCsharp : Bool)
    (p : Nat) (positive : 0 < p) (x y : Int) (dx dy : Nat) (input : List (List Int)) :
    (compute leftReduced leftCsharp p x y dx dy input).value=
      (compute rightReduced rightCsharp p x y dx dy input).value := by
  apply canonical_int_eq p _ _
    (result_canonical leftReduced leftCsharp p positive x y dx dy input)
    (result_canonical rightReduced rightCsharp p positive x y dx dy input)
  exact (result_derivative leftReduced leftCsharp p positive x y dx dy input).trans
    (result_derivative rightReduced rightCsharp p positive x y dx dy input).symm

theorem normalize_zero (csharp : Bool) (p : Nat) (positive : 0 < p) :
    SEAFieldScalarWork.normalize csharp p 0=0 := by
  rw [SEAFieldScalarWork.normalize_exact csharp p positive]
  exact Int.zero_emod _

theorem skipped_result (reduced csharp : Bool) (p : Nat) (positive : 0 < p) (x y : Int) (dx dy : Nat)
    (input : List (List Int))
    (omitted : ∀ cell∈cells 0 input,¬Selected (configuration reduced csharp p x y dx dy) cell) :
    (compute reduced csharp p x y dx dy input).value=0 := by
  have body := unselected_exact (configuration reduced csharp p x y dx dy) (cells 0 input) 0 omitted
  change (finish reduced csharp p (run (configuration reduced csharp p x y dx dy) (cells 0 input) 0).value).value=0
  rw [body]
  cases reduced
  · exact normalize_zero csharp p positive
  · rfl

theorem excessive_x_result (reduced csharp : Bool) (p : Nat) (positive : 0 < p) (x y : Int) (dx dy : Nat)
    (input : List (List Int)) (excessive : input.length ≤ dx) :
    (compute reduced csharp p x y dx dy input).value=0 :=
  skipped_result reduced csharp p positive x y dx dy input
    (excessive_x_order (configuration reduced csharp p x y dx dy) input excessive)

theorem excessive_y_result (reduced csharp : Bool) (p : Nat) (positive : 0 < p) (x y : Int) (dx dy columns bits : Nat)
    (input : List (List Int)) (bounded : InputBounded input columns bits) (excessive : columns ≤ dy) :
    (compute reduced csharp p x y dx dy input).value=0 :=
  skipped_result reduced csharp p positive x y dx dy input
    (excessive_y_order (configuration reduced csharp p x y dx dy) input columns bits bounded excessive)

end Cryptopals.SEAElkiesPartialWork
