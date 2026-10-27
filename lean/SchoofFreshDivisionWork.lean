import SchoofDivisionWeightedAgreement
import SchoofFixedCanonicalArrays

set_option autoImplicit false

/-! The actual classical counter creates a fresh division-polynomial
factory at every odd auxiliary prime in both hosts. This interface keeps
the original signed coefficients, the complete public guard, and the
constructor fee. It never substitutes the retained-factory session bound.
The division-free manual alternative computes the identical array. -/
namespace Cryptopals.SchoofFreshDivisionWork

open SchoofIntBridge SchoofTorsionRing SchoofFixedCanonicalArrays
open SchoofDivisionWeightedPublicTagged SchoofDivisionWeightedAgreement

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) :=
  if csharp then csharpConstructed p a b (ell : Int)
  else python p a b (ell : Int)

def budget (csharp : Bool) (height inputHeight ell : Nat) : Nat :=
  if csharp then csharpBudget height (SchoofDivisionWeightedMemo.keyBits ell) ell 0 ell+
    inputBudget height inputHeight
  else pythonBudget height inputHeight ell

theorem complete_cost (csharp : Bool) (p height inputHeight : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (a b : Int) (ell : Nat)
    (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    SchoofWeightedMemoBounds.total (compute csharp p a b ell) ≤ budget csharp height inputHeight ell := by
  cases csharp
  · exact python_bound p height inputHeight within a b ell ha hb
  · simpa only [compute,budget,↓reduceIte,Int.toNat_natCast] using
      csharp_constructed_bound p height inputHeight large within a b ell ha hb

theorem hosts_equal (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) :
    (compute true p a b ell).result=(compute false p a b ell).result :=
  csharp_tagged_value p a b ell

theorem manual_alternative (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (a b : Int) (ell : Nat) :
    (compute csharp p a b ell).result=
      (SchoofDivisionWeightedPublicFree.python p a b ell).result := by
  cases csharp
  · exact (python_routes_equal p large a b ell).symm
  · exact (hosts_equal p a b ell).trans (python_routes_equal p large a b ell).symm

noncomputable def coefficients (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (ell : Nat) : List Int :=
  (SchoofDivisionMemo.spec p (a%(p:Int)) (b%(p:Int)) (SchoofDivisionEvenFinishWork.half p large)
    (SchoofDivisionEvenFinishWork.half_law p large) ell).coefficient

theorem computed_coefficients (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (a b : Int) (ell : Nat) (positive : 0 < ell) (odd : ell%2=1) :
    (compute csharp p a b ell).result=some (coefficients p large a b ell) := by
  have valid : ¬ SchoofDivisionPublicGuard.rejects p (ell : Int) := by
    rw [guard_natural_iff]
    simp only [Int.toNat_natCast]
    omega
  have accepted := python_accepted_bound p p.size (max a.natAbs.size b.natAbs.size) large
    (Nat.size_le.mp (Nat.le_refl _)) a b (Nat.le_max_left _ _) (Nat.le_max_right _ _)
    ell positive odd
  have py : (compute false p a b ell).result=some (coefficients p large a b ell) := by
    unfold compute python
    rw [SchoofDivisionWeightedProjection.accepted_exact p (ell : Int) [] _ valid]
    exact accepted.1
  cases csharp
  · exact py
  · exact (hosts_equal p a b ell).trans py

theorem coefficient_meaning (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (ell : Nat) (positive : 0 < ell) (odd : ell%2=1) :
    denote p (coefficients p large a b ell)=
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) := by
  apply returned_classical_meaning p a b (ell : Int)
  · rw [guard_natural_iff]
    simp only [Int.toNat_natCast]
    omega
  · exact computed_coefficients false p large a b ell positive odd

theorem coefficient_canonical (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (ell : Nat) :
    normalizeFieldArray p (coefficients p large a b ell)=coefficients p large a b ell :=
  SchoofDivisionCanonical.psiFuel_canonical p large _ _ _ (ell+1) ell _
    (SchoofDivisionMemo.spec_returned p _ _ _ _ ell (ell+1) (by omega))

theorem coefficient_bounded (p height : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b : Int) (ell : Nat) :
    SchoofSignedProductWork.Bounded height (ell^2+1) (coefficients p large a b ell) :=
  SchoofDivisionMemoBounds.tagged_spec_bounded p height large within _ _ _ _ ell

theorem coefficient_degree (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (ell : Nat) (positive : 0 < ell) (odd : ell%2=1)
    (primeToField : (ell : ZMod p)≠0) :
    (denote p (coefficients p large a b ell)).natDegree=(ell^2-1)/2 := by
  rw [coefficient_meaning p large a b ell positive odd]
  apply SchoofOddDegree.odd_classical_degree p a b ell _ primeToField
  exact Nat.odd_iff.mpr odd

theorem coefficient_length (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (ell : Nat) (ellLarge : 2 < ell) (odd : ell%2=1)
    (primeToField : (ell : ZMod p)≠0) :
    (coefficients p large a b ell).length=(ell^2-1)/2+1 := by
  have degree := coefficient_degree p large a b ell (by omega) odd primeToField
  have square : 9 ≤ ell^2 := by nlinarith
  have canonical := coefficient_canonical p large a b ell
  have nonempty : normalizeFieldArray p (coefficients p large a b ell)≠[] := by
    intro empty
    have zero := (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).mp empty
    change denote p (coefficients p large a b ell)=0 at zero
    rw [zero,Polynomial.natDegree_zero] at degree
    omega
  have exactDegree := normalizeFieldArray_natDegree p (coefficients p large a b ell) nonempty
  rw [canonical] at exactDegree
  change (denote p (coefficients p large a b ell)).natDegree=_ at exactDegree
  have long := List.length_pos_of_ne_nil (by rwa [canonical] at nonempty)
  omega

theorem fresh_session_cost (csharp : Bool) (p height inputHeight : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (a b : Int)
    (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) (indices : List Nat) :
    (indices.map (fun ell => SchoofWeightedMemoBounds.total (compute csharp p a b ell))).sum ≤
      (indices.map (budget csharp height inputHeight)).sum := by
  apply List.sum_le_sum
  intro ell _
  exact complete_cost csharp p height inputHeight large within a b ell ha hb

end Cryptopals.SchoofFreshDivisionWork
