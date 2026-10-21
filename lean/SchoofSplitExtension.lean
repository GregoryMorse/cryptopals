import SchoofComponentSplit

/-! Split certificates must cover geometric torsion points, not just the
points rational over the coefficient field. These evaluation lemmas retain
the original coefficient arrays and work under every field embedding. -/
namespace Cryptopals.SchoofSplitExtension

open Polynomial

variable {F K : Type*} [Field F] [Field K]

theorem factor_roots_cover (hom : F →+* K)
    (modulus left right : Polynomial F) (x : K)
    (certificate : modulus = left * right)
    (root : modulus.eval₂ hom x = 0) :
    left.eval₂ hom x = 0 ∨ right.eval₂ hom x = 0 := by
  rw [certificate, eval₂_mul] at root
  exact mul_eq_zero.mp root

theorem inverse_at_root (hom : F →+* K)
    (modulus value inverse quotient : Polynomial F) (x : K)
    (root : modulus.eval₂ hom x = 0)
    (certificate : value * inverse = modulus * quotient + 1) :
    value.eval₂ hom x * inverse.eval₂ hom x = 1 := by
  have evaluated := congrArg (fun poly : Polynomial F => poly.eval₂ hom x) certificate
  simpa only [eval₂_mul, eval₂_add, eval₂_one, root, zero_mul, zero_add] using evaluated

theorem selected_root_evaluation (hom : F →+* K)
    (modulus u v inverse quotient : Polynomial F) (x : K)
    (root : modulus.eval₂ hom x = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    (((-u) * inverse) %ₘ modulus).eval₂ hom x =
      -u.eval₂ hom x / v.eval₂ hom x := by
  have inverseLaw := inverse_at_root hom modulus v inverse quotient x root certificate
  have vNonzero : v.eval₂ hom x ≠ 0 := by
    intro zero
    simp only [zero, zero_mul, zero_ne_one] at inverseLaw
  rw [eval₂_modByMonic_eq_self_of_root root, eval₂_mul, eval₂_neg]
  apply (eq_div_iff vNonzero).mpr
  calc
    -u.eval₂ hom x * inverse.eval₂ hom x * v.eval₂ hom x =
        -u.eval₂ hom x * (v.eval₂ hom x * inverse.eval₂ hom x) := by ring
    _ = -u.eval₂ hom x := by rw [inverseLaw, mul_one]

theorem signed_roots_cover (hom : F →+* K)
    (modulus u v f inverse quotient : Polynomial F) (x y : K)
    (root : modulus.eval₂ hom x = 0) (curve : y ^ 2 = f.eval₂ hom x)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    y = (((-u) * inverse) %ₘ modulus).eval₂ hom x ∨
      y = -(((-u) * inverse) %ₘ modulus).eval₂ hom x := by
  have inverseLaw := inverse_at_root hom modulus v inverse quotient x root certificate
  have vNonzero : v.eval₂ hom x ≠ 0 := by
    intro zero
    simp only [zero, zero_mul, zero_ne_one] at inverseLaw
  have normAtRoot :
      u.eval₂ hom x ^ 2 - v.eval₂ hom x ^ 2 * f.eval₂ hom x = 0 := by
    have evaluated := congrArg (fun poly : Polynomial F => poly.eval₂ hom x) normZero
    rw [eval₂_modByMonic_eq_self_of_root root] at evaluated
    simpa only [eval₂_sub, eval₂_pow, eval₂_mul, eval₂_zero] using evaluated
  have cover := SchoofComponentSplit.signed_root_covered
    (u.eval₂ hom x) (v.eval₂ hom x) y (f.eval₂ hom x) curve normAtRoot vNonzero
  rw [selected_root_evaluation hom modulus u v inverse quotient x root certificate]
  simpa only [neg_div, neg_neg] using cover

theorem selected_root_curve (hom : F →+* K)
    (modulus u v f inverse quotient : Polynomial F) (x : K)
    (root : modulus.eval₂ hom x = 0)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    ((((-u) * inverse) %ₘ modulus).eval₂ hom x) ^ 2 = f.eval₂ hom x := by
  have inverseLaw := inverse_at_root hom modulus v inverse quotient x root certificate
  have vNonzero : v.eval₂ hom x ≠ 0 := by
    intro zero
    simp only [zero, zero_mul, zero_ne_one] at inverseLaw
  have normAtRoot :
      u.eval₂ hom x ^ 2 - v.eval₂ hom x ^ 2 * f.eval₂ hom x = 0 := by
    have evaluated := congrArg (fun poly : Polynomial F => poly.eval₂ hom x) normZero
    rw [eval₂_modByMonic_eq_self_of_root root] at evaluated
    simpa only [eval₂_sub, eval₂_pow, eval₂_mul, eval₂_zero] using evaluated
  rw [selected_root_evaluation hom modulus u v inverse quotient x root certificate,
    neg_div, neg_sq, div_pow, sub_eq_zero.mp normAtRoot]
  field_simp

theorem signed_roots_distinct (hom : F →+* K)
    (modulus u v f inverseV quotientV inverseF quotientF : Polynomial F)
    (x : K) (twoNonzero : (2 : K) ≠ 0) (root : modulus.eval₂ hom x = 0)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (vCertificate : v * inverseV = modulus * quotientV + 1)
    (fCertificate : f * inverseF = modulus * quotientF + 1) :
    (((-u) * inverseV) %ₘ modulus).eval₂ hom x ≠
      -(((-u) * inverseV) %ₘ modulus).eval₂ hom x := by
  exact SchoofComponentSplit.opposite_roots_distinct_of_inverse
    _ (f.eval₂ hom x) (inverseF.eval₂ hom x) twoNonzero
    (selected_root_curve hom modulus u v f inverseV quotientV x root normZero vCertificate)
    (inverse_at_root hom modulus f inverseF quotientF x root fCertificate)

end Cryptopals.SchoofSplitExtension
