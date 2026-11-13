import SEAAdditionalPointWork

set_option autoImplicit false
set_option Elab.async false

/-! Stable manual filtering by one additional point. Every incoming
candidate is tested; the returned visit count is the original list length,
including candidates that fail and all work on an empty result. -/
namespace Cryptopals.SEACandidateFilterWork

open AffinePointArithmetic SEAGroupArithmeticWork

theorem coordinates_none_iff (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) :
    AffineSignedValidation.pointCoordinates p point=none ↔ point=0 := by
  cases point with
  | zero => constructor <;> intro _ <;> rfl
  | some _ _ _ => constructor <;> intro impossible <;> cases impossible

theorem source_row_acceptance (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (candidate : Int) :
    AffineSignedValidation.sourceScalar p a b (AffineSignedValidation.pointCoordinates p point)
      (SEAAdditionalPointWork.scalar p candidate) = .ok none ↔
      (SEAAdditionalPointWork.compute csharp p a b point candidate).value=true := by
  rw [SEAGroupArithmeticWork.scale_source csharp p a b point (SEAAdditionalPointWork.scalar p candidate)]
  simp only [Except.ok.injEq, coordinates_none_iff, SEAAdditionalPointWork.computed_value,
    SEAGroupArithmeticWork.scale, SEAAdditionalPointWork.scalar, decide_eq_true_eq]

structure Report where
  values : List Int
  tested : Nat
  work : Nat

def run (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) : List Int → Report
  | [] => ⟨[], 0, 1⟩
  | candidate :: rest =>
      let first := SEAAdditionalPointWork.compute csharp p a b point candidate
      let later := run csharp p a b capacity point rest
      let fee := first.work+later.work+SEACrtOrderingWork.administration capacity
      if first.value then ⟨candidate :: later.values, later.tested+1, fee+3⟩
      else ⟨later.values, later.tested+1, fee+2⟩

theorem returned_values (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) :
    (run csharp p a b capacity point values).values = values.filter (fun candidate => decide (((p : Int)+1-candidate) • point=0)) := by
  induction values with
  | nil => rfl
  | cons candidate rest ih =>
      simp only [run, SEAAdditionalPointWork.computed_value, List.filter_cons, ih]
      split <;> rfl

theorem tested_count (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) :
    (run csharp p a b capacity point values).tested=values.length := by
  induction values with
  | nil => rfl
  | cons candidate rest ih =>
      rw [run]
      split <;> simp only [List.length_cons, ih]

theorem returned_membership (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (query : Int) :
    query ∈ (run csharp p a b capacity point values).values ↔ query ∈ values ∧ ((p : Int)+1-query) • point=0 := by
  rw [returned_values]
  simp only [List.mem_filter, decide_eq_true_eq]

theorem returned_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) :
    (run csharp p a b capacity point values).values.length ≤ values.length := by
  rw [returned_values]
  exact List.length_filter_le _ _

theorem returned_nodup (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (unique : values.Nodup) :
    (run csharp p a b capacity point values).values.Nodup := by
  rw [returned_values]
  exact unique.filter _

theorem returned_widths (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (bits : Nat)
    (widths : ∀ value ∈ values, value.natAbs.size ≤ bits) :
    ∀ value ∈ (run csharp p a b capacity point values).values, value.natAbs.size ≤ bits := by
  intro value member
  exact widths value ((returned_membership csharp p a b capacity point values value).mp member).1

theorem retains_actual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (actual : Int)
    (member : actual ∈ values) (order : ((p : Int)+1-actual) • point=0) :
    actual ∈ (run csharp p a b capacity point values).values :=
  (returned_membership csharp p a b capacity point values actual).mpr ⟨member, order⟩

def budget (p bits capacity count : Nat) : Nat :=
  count*(SEAAdditionalPointWork.budget p bits+SEACrtOrderingWork.administration capacity+3)+1

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (bits : Nat)
    (widths : ∀ value ∈ values, value.natAbs.size ≤ bits) :
    (run csharp p a b capacity point values).work ≤ budget p bits capacity values.length := by
  induction values with
  | nil => simp [run, budget]
  | cons value rest ih =>
      have first := SEAAdditionalPointWork.complete_cost csharp p a b aCanonical bCanonical point value bits (widths value List.mem_cons_self)
      have later := ih (fun candidate member => widths candidate (List.mem_cons_of_mem value member))
      rw [run]
      split <;> dsimp only <;> simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢ <;> omega

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) :
    (run false p a b capacity point values).values=(run true p a b capacity point values).values ∧
      (run false p a b capacity point values).tested=(run true p a b capacity point values).tested := by
  simp only [returned_values, tested_count, and_self]

end Cryptopals.SEACandidateFilterWork
