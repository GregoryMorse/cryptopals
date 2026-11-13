import SEAAdditionalPointMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Paid additional-point filtering followed by the caller's unique
selection. The public counter envelope comes from the original point
count and matching capacity, not an observed filtered-list size. -/
namespace Cryptopals.SEAFilteredSelectionWork

open AffinePointArithmetic SEAGroupArithmeticWork

structure Report where
  result : Option Int
  counter : Nat
  work : Nat

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) : Report :=
  let filtered := SEAAdditionalPointScanWork.run csharp p a b capacity points values counter
  let selected := SEASingleCandidateWork.compute filtered.values
  ⟨selected.result, filtered.counter, filtered.work+selected.work+3⟩

def maximum (capacity pointCount : Nat) : Nat := (pointCount+1)*capacity

def budget (p bits capacity pointCount : Nat) : Nat :=
  SEAAdditionalPointScanWork.budget p bits capacity (maximum capacity pointCount) pointCount+
    SEASingleCandidateWork.budget bits capacity+3

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter bits : Nat)
    (fits : values.length ≤ capacity) (counterFits : counter ≤ capacity)
    (widths : ∀ value ∈ values, value.natAbs.size ≤ bits) :
    (compute csharp p a b capacity points values counter).work ≤ budget p bits capacity points.length := by
  have room : counter+points.length*capacity ≤ maximum capacity points.length := by unfold maximum; nlinarith
  have filtered := SEAAdditionalPointScanWork.complete_cost csharp p a b capacity (maximum capacity points.length)
    aCanonical bCanonical points values counter bits fits room widths
  have selected := SEASingleCandidateWork.complete_cost (SEAAdditionalPointScanWork.run csharp p a b capacity points values counter).values bits capacity
    ((SEAAdditionalPointScanWork.returned_length csharp p a b capacity points values counter).trans fits)
    (SEAAdditionalPointScanWork.returned_widths csharp p a b capacity points values counter bits widths)
  dsimp only [compute, budget]
  omega

theorem counter_bounds (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat)
    (fits : values.length ≤ capacity) (counterFits : counter ≤ capacity) :
    counter ≤ (compute csharp p a b capacity points values counter).counter ∧
      (compute csharp p a b capacity points values counter).counter ≤ maximum capacity points.length := by
  have bounded := SEAAdditionalPointScanWork.counter_bounds csharp p a b capacity points values counter fits
  dsimp only [compute, maximum]
  constructor
  · exact bounded.1
  · have room : counter+points.length*capacity ≤ (points.length+1)*capacity := by nlinarith
    exact bounded.2.trans room

theorem computed_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) (unique : values.Nodup) :
    (compute csharp p a b capacity points values counter).result=
      SEAControllerResolve59.unique (SEAControllerResolve59.filterPoints p points values.toFinset) :=
  SEAAdditionalPointMeaning.selection_agreement csharp p a b capacity points values counter unique

theorem selected_actual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) (actual selected : Int)
    (member : actual ∈ values) (orders : ∀ point ∈ points, ((p : Int)+1-actual) • point=0)
    (returned : (compute csharp p a b capacity points values counter).result=some selected) : selected=actual :=
  SEAAdditionalPointMeaning.selected_actual csharp p a b capacity points values counter actual selected member orders returned

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) :
    ((compute false p a b capacity points values counter).result, (compute false p a b capacity points values counter).counter)=
      ((compute true p a b capacity points values counter).result, (compute true p a b capacity points values counter).counter) := by
  have same := SEAAdditionalPointScanWork.host_agreement p a b capacity points values counter
  have valuesSame := congrArg Prod.fst same
  have countersSame := congrArg Prod.snd same
  dsimp only at valuesSame countersSame
  simp only [compute, valuesSame, countersSame]

end Cryptopals.SEAFilteredSelectionWork
