import SchoofTraceSplitSelection

/-! The hosts re-reduce the cubic when constructing a child component.
The retry theorem uses one fixed curve. Transport between these views
must preserve the exact children, not substitute a different split. -/
namespace Cryptopals.SchoofSplitCurveTransport

universe u

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofIntegerSplitInvariant
open Cryptopals.SchoofSourceSplitSelection

variable {F : Type u} [Field F]

theorem curve_equal_at_parent_root {K : Type*} [Field K] (hom : F →+* K)
    (parent : RuntimeComponent F) (current fixed : Polynomial F)
    (difference : parent.modulus ∣ current - fixed) (x : K)
    (root : parent.modulus.eval₂ hom x = 0) : current.eval₂ hom x = fixed.eval₂ hom x := by
  obtain ⟨quotient, certificate⟩ := difference
  have evaluated := congrArg (fun poly : Polynomial F => poly.eval₂ hom x) certificate
  apply sub_eq_zero.mp
  simpa only [eval₂_sub, eval₂_mul, root, zero_mul] using evaluated

/-- Change only the curve view. The actual factor/sign children and both
rank drops are retained exactly, with geometric coverage proved anew. -/
def transport (current fixed : Polynomial F) (parent : RuntimeComponent F)
    (children : RuntimeSplit current parent)
    (difference : parent.modulus ∣ current - fixed) : RuntimeSplit fixed parent where
  left := children.left
  right := children.right
  leftDivides := children.leftDivides
  rightDivides := children.rightDivides
  leftSmaller := children.leftSmaller
  rightSmaller := children.rightSmaller
  coversOver := by
    intro K _ hom x y compatible
    have sameCurve := curve_equal_at_parent_root hom parent current fixed difference x compatible.1
    have localPoint : parent.compatibleOver hom current x y :=
      ⟨compatible.1, compatible.2.1.trans sameCurve.symm, compatible.2.2⟩
    rcases children.coversOver hom x y localPoint with leftPoint | rightPoint
    · exact Or.inl ⟨leftPoint.1, leftPoint.2.1.trans sameCurve, leftPoint.2.2⟩
    · exact Or.inr ⟨rightPoint.1, rightPoint.2.1.trans sameCurve, rightPoint.2.2⟩

theorem transport_preserved (original current fixed : Polynomial F)
    (parent : RuntimeComponent F) (children : RuntimeSplit current parent)
    (difference : parent.modulus ∣ current - fixed)
    (preserved : Preserved original current children)
    (contained : children.left.modulus ∣ parent.modulus ∧
      children.right.modulus ∣ parent.modulus) :
    Preserved original fixed (transport current fixed parent children difference) := by
  exact ⟨valid_curve_congr original current fixed children.left preserved.1
      (contained.1.trans difference),
    valid_curve_congr original current fixed children.right preserved.2.1
      (contained.2.trans difference), preserved.2.2⟩

theorem local_parent_valid (original current fixed : Polynomial F)
    (parent : RuntimeComponent F) (valid : Valid original fixed parent)
    (difference : parent.modulus ∣ current - fixed) : Valid original current parent := by
  obtain ⟨quotient, equation⟩ := difference
  apply valid_curve_congr original fixed current parent valid
  exact ⟨-quotient, by linear_combination -equation⟩

/-- Source-selected children divide the current parent, not just the
original torsion polynomial. Reuse preservation with the parent itself
as the original polynomial to expose this stronger local fact. -/
theorem selection_children_contained (p : Nat) [Fact (Nat.Prime p)]
    (original : Polynomial (ZMod p)) (initial u v f norm : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : Cryptopals.SchoofIntBridge.normalizeFieldArray p
      (initial ++ [1]) = initial ++ [1])
    (parentValid : Valid original (poly p f) ⟨poly p (initial ++ [1]), yRoot⟩)
    (selection : Selection p initial u v f norm yRoot) :
    let children := selection.children p initial u v f norm yRoot parentCanonical parentValid.monic
    children.left.modulus ∣ poly p (initial ++ [1]) ∧
      children.right.modulus ∣ poly p (initial ++ [1]) := by
  let localParent : Valid (poly p (initial ++ [1])) (poly p f)
      ⟨poly p (initial ++ [1]), yRoot⟩ :=
    ⟨parentValid.monic, parentValid.positive, dvd_rfl, parentValid.sign⟩
  have preserved := selection.preserved p (poly p (initial ++ [1])) initial u v f norm yRoot
    parentCanonical localParent
  exact ⟨preserved.1.divides, preserved.2.1.divides⟩

theorem selection_global_preserved (p : Nat) [Fact (Nat.Prime p)]
    (original fixed : Polynomial (ZMod p)) (initial u v f norm : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : Cryptopals.SchoofIntBridge.normalizeFieldArray p
      (initial ++ [1]) = initial ++ [1])
    (parentValid : Valid original (poly p f) ⟨poly p (initial ++ [1]), yRoot⟩)
    (difference : poly p (initial ++ [1]) ∣ poly p f - fixed)
    (selection : Selection p initial u v f norm yRoot) :
    let children := selection.children p initial u v f norm yRoot parentCanonical parentValid.monic
    Preserved original fixed (transport (poly p f) fixed
      ⟨poly p (initial ++ [1]), yRoot⟩ children difference) := by
  exact transport_preserved original (poly p f) fixed
    ⟨poly p (initial ++ [1]), yRoot⟩
    (selection.children p initial u v f norm yRoot parentCanonical parentValid.monic) difference
    (selection.preserved p original initial u v f norm yRoot parentCanonical parentValid)
    (selection_children_contained p original initial u v f norm yRoot parentCanonical
      parentValid selection)

theorem selection_global_preserved_from_fixed (p : Nat) [Fact (Nat.Prime p)]
    (original fixed : Polynomial (ZMod p)) (initial u v f norm : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : Cryptopals.SchoofIntBridge.normalizeFieldArray p
      (initial ++ [1]) = initial ++ [1])
    (parentValid : Valid original fixed ⟨poly p (initial ++ [1]), yRoot⟩)
    (difference : poly p (initial ++ [1]) ∣ poly p f - fixed)
    (selection : Selection p initial u v f norm yRoot) :
    let children := selection.children p initial u v f norm yRoot parentCanonical parentValid.monic
    Preserved original fixed (transport (poly p f) fixed
      ⟨poly p (initial ++ [1]), yRoot⟩ children difference) := by
  exact selection_global_preserved p original fixed initial u v f norm yRoot parentCanonical
    (local_parent_valid original (poly p f) fixed _ parentValid difference) difference selection

theorem python_reduced_curve_difference (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) :
    poly p (initial ++ [1]) ∣
      poly p (Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce p initial 1 1 f) - poly p f := by
  dsimp only [poly]
  rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_correct p initial f 1 1 (by simp)]
  simpa only [Cryptopals.SchoofIntBridge.normalized_polynomial_is_scaled, Int.cast_one,
    map_one, _root_.mul_one] using Polynomial.dvd_modByMonic_sub (poly p f) (poly p (initial ++ [1]))

theorem csharp_reduced_curve_difference (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) :
    poly p (initial ++ [1]) ∣
      poly p (Cryptopals.SchoofIntegerCertificate.csharpTorsionReduce p initial 1 1 f) - poly p f := by
  dsimp only [poly]
  rw [Cryptopals.SchoofIntegerCertificate.csharpTorsionReduce_correct p initial f 1 1 (by simp)]
  simpa only [Cryptopals.SchoofIntBridge.normalized_polynomial_is_scaled, Int.cast_one,
    map_one, _root_.mul_one] using Polynomial.dvd_modByMonic_sub (poly p f) (poly p (initial ++ [1]))

end Cryptopals.SchoofSplitCurveTransport
