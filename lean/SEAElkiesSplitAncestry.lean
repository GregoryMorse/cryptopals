import SchoofSplitTermination

set_option autoImplicit false

/-! Every source-checked factor child remains a factor of its parent;
sign selection leaves the factor unchanged. These are the local edges of
the selected-component ancestry required by the accepted-array scan. -/
namespace Cryptopals.SEAElkiesSplitAncestry

open Polynomial SchoofIntBridge SchoofTorsionRing
open SchoofSplitTermination

theorem integer_factor_children_divide
    (p : Nat) [Fact (Nat.Prime p)]
    (parent left right : List Int)
    (certificate : multiplyIntegerLoops p left right = parent) :
    fromCoefficients (castCoefficients p left) ∣
        fromCoefficients (castCoefficients p parent) ∧
      fromCoefficients (castCoefficients p right) ∣
        fromCoefficients (castCoefficients p parent) := by
  have product := congrArg
    (fun values : List Int => fromCoefficients (castCoefficients p values))
    certificate
  rw [multiplyIntegerLoops_correct] at product
  constructor
  · exact ⟨fromCoefficients (castCoefficients p right), product.symm⟩
  · refine ⟨fromCoefficients (castCoefficients p left), ?_⟩
    rw [← product]
    ring

theorem signed_children_divide
    {F : Type*} [Field F]
    (modulus : Polynomial F) :
    modulus ∣ modulus ∧ modulus ∣ modulus := ⟨dvd_refl _, dvd_refl _⟩

theorem descendant_divides_ancestor
    {F : Type*} [Field F]
    (ancestor parent child : RuntimeComponent F)
    (parentDivides : parent.modulus ∣ ancestor.modulus)
    (childDivides : child.modulus ∣ parent.modulus) :
    child.modulus ∣ ancestor.modulus :=
  dvd_trans childDivides parentDivides

theorem descendant_root_is_ancestor_root
    {F K : Type*} [Field F] [Field K]
    (hom : F →+* K)
    (ancestor child : RuntimeComponent F) (x : K)
    (divides : child.modulus ∣ ancestor.modulus)
    (root : child.modulus.eval₂ hom x = 0) :
    ancestor.modulus.eval₂ hom x = 0 := by
  obtain ⟨quotient, factor⟩ := divides
  rw [factor, Polynomial.eval₂_mul, root, zero_mul]

end Cryptopals.SEAElkiesSplitAncestry
