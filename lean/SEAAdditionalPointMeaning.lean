import SEAAdditionalPointScanWork
import SEASingleCandidateWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual stable list/counter program refines the already proved
finite-set filtering and unique-return mathematics, including early stop. -/
namespace Cryptopals.SEAAdditionalPointMeaning

open AffinePointArithmetic SEAGroupArithmeticWork

theorem filter_as_finset (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) :
    (SEACandidateFilterWork.run csharp p a b capacity point values).values.toFinset =
      values.toFinset.filter (fun value => ((p : Int)+1-value) • point=0) := by
  ext value
  simp only [List.mem_toFinset, Finset.mem_filter, SEACandidateFilterWork.returned_membership]

theorem scan_as_finset (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) (unique : values.Nodup) :
    (SEAAdditionalPointScanWork.run csharp p a b capacity points values counter).values.toFinset =
      SEAControllerResolve59.filterPoints p points values.toFinset := by
  induction points generalizing values counter with
  | nil => rfl
  | cons point rest ih =>
      have card := List.toFinset_card_of_nodup unique
      by_cases small : values.length ≤ 1
      · simp only [SEAAdditionalPointScanWork.run, small, ite_true, SEAControllerResolve59.filterPoints, card]
      · simp only [SEAAdditionalPointScanWork.run, small, ite_false, SEAControllerResolve59.filterPoints, card]
        have later := ih _ (counter+values.length) (SEACandidateFilterWork.returned_nodup csharp p a b capacity point values unique)
        rw [filter_as_finset] at later
        exact later

theorem selection_agreement (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) (unique : values.Nodup) :
    (SEASingleCandidateWork.compute (SEAAdditionalPointScanWork.run csharp p a b capacity points values counter).values).result =
      SEAControllerResolve59.unique (SEAControllerResolve59.filterPoints p points values.toFinset) := by
  rw [SEASingleCandidateWork.finset_agreement _ (SEAAdditionalPointScanWork.returned_nodup csharp p a b capacity points values counter unique),
    scan_as_finset csharp p a b capacity points values counter unique]

theorem selected_actual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b :ZMod p)).Point) (values : List Int) (counter : Nat) (actual selected : Int)
    (member : actual ∈ values) (orders : ∀ point ∈ points, ((p : Int)+1-actual) • point=0)
    (returned : (SEASingleCandidateWork.compute (SEAAdditionalPointScanWork.run csharp p a b capacity points values counter).values).result=some selected) :
    selected=actual :=
  SEASingleCandidateWork.retained_selection _ actual selected
    (SEAAdditionalPointScanWork.retains_actual csharp p a b capacity points values counter actual member orders) returned

end Cryptopals.SEAAdditionalPointMeaning
