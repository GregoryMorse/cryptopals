import SEAElkiesKernelBaseChange

set_option autoImplicit false

/-! The host's two adaptive split operations cover roots and both curve
signs after extension from the coefficient field. -/
namespace Cryptopals.SEAElkiesSplitBaseChange

open Polynomial

theorem factor_children_cover_at_hom
    {F E : Type*} [Field F] [Field E]
    (hom : F →+* E) (modulus left right : F[X]) (x : E)
    (certificate : modulus = left * right)
    (root : modulus.eval₂ hom x = 0) :
    left.eval₂ hom x = 0 ∨ right.eval₂ hom x = 0 := by
  rw [certificate, Polynomial.eval₂_mul] at root
  exact mul_eq_zero.mp root

theorem signed_children_cover_at_hom
    {F E : Type*} [Field F] [Field E] [DecidableEq F]
    (hom : F →+* E) (modulus u v f inverse quotient : F[X]) (x y : E)
    (root : modulus.eval₂ hom x = 0)
    (curve : y ^ 2 = f.eval₂ hom x)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    y = (((-u) * inverse) %ₘ modulus).eval₂ hom x ∨
      y = -(((-u) * inverse) %ₘ modulus).eval₂ hom x := by
  have inverseLaw : v.eval₂ hom x * inverse.eval₂ hom x = 1 := by
    have evaluated := congrArg (fun p : F[X] => p.eval₂ hom x) certificate
    simpa [Polynomial.eval₂_mul, Polynomial.eval₂_add, root]
      using evaluated
  have vNonzero : v.eval₂ hom x ≠ 0 := by
    intro zero
    rw [zero] at inverseLaw
    simp at inverseLaw
  have normAtRoot :
      u.eval₂ hom x ^ 2 - v.eval₂ hom x ^ 2 * f.eval₂ hom x = 0 := by
    have evaluated := congrArg (fun p : F[X] => p.eval₂ hom x) normZero
    rw [SchoofComponentSplit.eval₂_remainder_at_root hom modulus
      (u ^ 2 - v ^ 2 * f) x root] at evaluated
    simpa [Polynomial.eval₂_sub, Polynomial.eval₂_mul,
      Polynomial.eval₂_pow] using evaluated
  have selected : (((-u) * inverse) %ₘ modulus).eval₂ hom x =
      -u.eval₂ hom x / v.eval₂ hom x := by
    rw [SchoofComponentSplit.eval₂_remainder_at_root hom modulus
      ((-u) * inverse) x root]
    simp only [Polynomial.eval₂_mul, Polynomial.eval₂_neg]
    apply (eq_div_iff vNonzero).2
    calc
      -u.eval₂ hom x * inverse.eval₂ hom x * v.eval₂ hom x =
          -u.eval₂ hom x * (v.eval₂ hom x * inverse.eval₂ hom x) := by ring
      _ = -u.eval₂ hom x := by rw [inverseLaw]; ring
  have cover := SchoofComponentSplit.signed_root_covered
    (u.eval₂ hom x) (v.eval₂ hom x) y (f.eval₂ hom x)
    curve normAtRoot vNonzero
  rw [selected]
  simpa [neg_div] using cover

end Cryptopals.SEAElkiesSplitBaseChange
