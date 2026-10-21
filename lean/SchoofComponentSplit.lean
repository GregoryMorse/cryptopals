import SchoofSpecialization
import SchoofTorsionRing
import Mathlib.Algebra.Squarefree.Basic
import Mathlib.FieldTheory.Separable
import Mathlib.RingTheory.Coprime.Lemmas

/-! Algebraic coverage of the two adaptive splits in the Schoof hosts. -/
namespace Cryptopals.SchoofComponentSplit

variable {K : Type*} [Field K]

/-- Every root of a product belongs to at least one polynomial factor. -/
theorem product_root_covered (left right : Polynomial K) (x : K)
    (root : (left * right).eval x = 0) :
    left.eval x = 0 ∨ right.eval x = 0 := by
  rw [Polynomial.eval_mul] at root
  exact mul_eq_zero.mp root

/-- The host's quadratic norm is the product of the two signed evaluations. -/
theorem norm_evaluation (u v y f : K) (curve : y ^ 2 = f) :
    (u + v * y) * (u - v * y) = u ^ 2 - v ^ 2 * f := by
  rw [← curve]
  ring

/-- A zero norm at a torsion root is covered by one of the two y signs. -/
theorem zero_norm_sign_covered (u v y f : K) (curve : y ^ 2 = f)
    (zeroNorm : u ^ 2 - v ^ 2 * f = 0) :
    u + v * y = 0 ∨ u - v * y = 0 := by
  have productZero : (u + v * y) * (u - v * y) = 0 := by
    rw [norm_evaluation u v y f curve, zeroNorm]
  exact mul_eq_zero.mp productZero

/-- The linear root used by the host annihilates the selected branch. -/
theorem selected_root_zero (u v : K) (vNonzero : v ≠ 0) :
    u + v * (-u / v) = 0 := by
  field_simp
  ring

/-- When the y coefficient is invertible, the host's two linear roots cover
    every curve point on a zero-norm factor. -/
theorem signed_root_covered (u v y f : K) (curve : y ^ 2 = f)
    (zeroNorm : u ^ 2 - v ^ 2 * f = 0) (vNonzero : v ≠ 0) :
    y = -u / v ∨ y = u / v := by
  rcases zero_norm_sign_covered u v y f curve zeroNorm with negative | positive
  · left
    apply (eq_div_iff vNonzero).2
    linear_combination negative
  · right
    apply (eq_div_iff vNonzero).2
    linear_combination -positive

/-- The polynomial Bézout inverse used by the host's sign split remains an
    inverse after evaluation at every root of the current component. -/
theorem inverse_evaluated_at_root (modulus v inverse quotient : Polynomial K)
    (x : K) (root : modulus.eval x = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    v.eval x * inverse.eval x = 1 := by
  have evaluated := congrArg (Polynomial.eval x) certificate
  simpa [Polynomial.eval_mul, Polynomial.eval_add, root] using evaluated

/-- Evaluate the exact reduced polynomial root `-u/v` constructed by the
    Python and C# sign-splitting branches. -/
theorem selected_polynomial_root_evaluation
    (modulus u v inverse quotient : Polynomial K) (x : K)
    (root : modulus.eval x = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    (((-u) * inverse) %ₘ modulus).eval x = -u.eval x / v.eval x := by
  have inverseLaw := inverse_evaluated_at_root modulus v inverse quotient
    x root certificate
  have vNonzero : v.eval x ≠ 0 := by
    intro zero
    rw [zero] at inverseLaw
    simp at inverseLaw
  have reduced : (((-u) * inverse) %ₘ modulus).eval x =
      ((-u) * inverse).eval x :=
    SchoofTorsionRing.reduce_evaluate modulus _ x root
  rw [reduced]
  simp only [Polynomial.eval_mul, Polynomial.eval_neg]
  apply (eq_div_iff vNonzero).2
  calc
    -u.eval x * inverse.eval x * v.eval x =
        -u.eval x * (v.eval x * inverse.eval x) := by ring
    _ = -u.eval x := by rw [inverseLaw]; ring

/-- A zero reduced norm and the checked y-coefficient inverse guarantee
    that the emitted reduced polynomial root lies on the curve. -/
theorem selected_polynomial_root_curve
    (modulus u v f inverse quotient : Polynomial K) (x : K)
    (root : modulus.eval x = 0)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    (((( -u) * inverse) %ₘ modulus).eval x) ^ 2 = f.eval x := by
  have inverseLaw := inverse_evaluated_at_root modulus v inverse quotient
    x root certificate
  have vNonzero : v.eval x ≠ 0 := by
    intro zero
    rw [zero] at inverseLaw
    simp at inverseLaw
  have normAtRoot : u.eval x ^ 2 - v.eval x ^ 2 * f.eval x = 0 := by
    have evaluated := congrArg (Polynomial.eval x) normZero
    have reduced : ((u ^ 2 - v ^ 2 * f) %ₘ modulus).eval x =
        (u ^ 2 - v ^ 2 * f).eval x :=
      SchoofTorsionRing.reduce_evaluate modulus _ x root
    rw [reduced] at evaluated
    simpa [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow] using evaluated
  rw [selected_polynomial_root_evaluation modulus u v inverse quotient
    x root certificate]
  rw [neg_div, neg_sq, div_pow]
  have square : u.eval x ^ 2 = v.eval x ^ 2 * f.eval x :=
    sub_eq_zero.mp normAtRoot
  rw [square]
  field_simp

/-- The two actual polynomial children produced by a sign split cover every
    curve point above a root of the parent modulus. -/
theorem signed_polynomial_roots_cover
    (modulus u v f inverse quotient : Polynomial K) (x y : K)
    (root : modulus.eval x = 0) (curve : y ^ 2 = f.eval x)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    y = (((-u) * inverse) %ₘ modulus).eval x ∨
      y = -(((-u) * inverse) %ₘ modulus).eval x := by
  have inverseLaw := inverse_evaluated_at_root modulus v inverse quotient
    x root certificate
  have vNonzero : v.eval x ≠ 0 := by
    intro zero
    rw [zero] at inverseLaw
    simp at inverseLaw
  have normAtRoot : u.eval x ^ 2 - v.eval x ^ 2 * f.eval x = 0 := by
    have evaluated := congrArg (Polynomial.eval x) normZero
    have reduced : ((u ^ 2 - v ^ 2 * f) %ₘ modulus).eval x =
        (u ^ 2 - v ^ 2 * f).eval x :=
      SchoofTorsionRing.reduce_evaluate modulus _ x root
    rw [reduced] at evaluated
    simpa [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow] using evaluated
  have cover := signed_root_covered (u.eval x) (v.eval x) y (f.eval x)
    curve normAtRoot vNonzero
  rw [selected_polynomial_root_evaluation modulus u v inverse quotient
    x root certificate]
  simpa [neg_div] using cover

/-- The exact factor reconstruction checked by both hosts covers each root
    of the parent factor by one of its two recursive polynomial children. -/
theorem certified_factor_children_cover
    (modulus left right : Polynomial K) (x : K)
    (certificate : modulus = left * right)
    (root : modulus.eval x = 0) :
    left.eval x = 0 ∨ right.eval x = 0 := by
  exact product_root_covered left right x (certificate ▸ root)

/-- If the curve cubic is a unit on an odd-torsion component, the two
    possible `y` signs cannot collapse to the same branch. This applies
    even when the component ring itself has zero divisors. -/
theorem opposite_roots_distinct {R : Type*} [CommRing R] [Nontrivial R]
    (root f : R) (twoUnit : IsUnit (2 : R)) (fUnit : IsUnit f)
    (curve : root ^ 2 = f) : root ≠ -root := by
  intro same
  have twiceZero : (2 : R) * root = 0 := by
    calc
      (2 : R) * root = root + root := by ring
      _ = root + -root := congrArg (root + ·) same
      _ = 0 := add_neg_cancel root
  have productZero : (2 : R) * f = 0 := by
    calc
      (2 : R) * f = ((2 : R) * root) * root := by rw [← curve]; ring
      _ = 0 := by rw [twiceZero]; simp
  exact (twoUnit.mul fUnit).ne_zero productZero

/-- The exact inverse equation checked by the hosts suffices to rule out a
    repeated sign branch; primality of the component ring is unnecessary. -/
theorem opposite_roots_distinct_of_inverse {R : Type*}
    [CommRing R] [Nontrivial R] (root f inverse : R)
    (twoNonzero : (2 : R) ≠ 0) (curve : root ^ 2 = f)
    (certificate : f * inverse = 1) : root ≠ -root := by
  intro same
  have twiceZero : (2 : R) * root = 0 := by
    calc
      (2 : R) * root = root + root := by ring
      _ = root + -root := congrArg (root + ·) same
      _ = 0 := add_neg_cancel root
  have productZero : (2 : R) * f = 0 := by
    calc
      (2 : R) * f = ((2 : R) * root) * root := by rw [← curve]; ring
      _ = 0 := by rw [twiceZero]; simp
  apply twoNonzero
  calc
    (2 : R) = (2 : R) * (f * inverse) := by rw [certificate]; ring
    _ = ((2 : R) * f) * inverse := by ring
    _ = 0 := by rw [productZero]; simp

/-- The host's checked inverse of the curve cubic excludes a repeated
    positive/negative sign child at every parent modulus root. -/
theorem signed_polynomial_roots_distinct
    (modulus u v f inverseV quotientV inverseF quotientF : Polynomial K)
    (x : K) (twoNonzero : (2 : K) ≠ 0)
    (root : modulus.eval x = 0)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (vCertificate : v * inverseV = modulus * quotientV + 1)
    (fCertificate : f * inverseF = modulus * quotientF + 1) :
    (((-u) * inverseV) %ₘ modulus).eval x ≠
      -(((-u) * inverseV) %ₘ modulus).eval x := by
  have curve := selected_polynomial_root_curve modulus u v f
    inverseV quotientV x root normZero vCertificate
  have fInverse := inverse_evaluated_at_root modulus f inverseF
    quotientF x root fCertificate
  exact opposite_roots_distinct_of_inverse
    ((((-u) * inverseV) %ₘ modulus).eval x)
    (f.eval x) (inverseF.eval x) twoNonzero curve fInverse

/-- The selected linear child makes the value that triggered the sign split
    vanish at every parent root. -/
theorem selected_polynomial_child_zero
    (modulus u v inverse quotient : Polynomial K) (x : K)
    (root : modulus.eval x = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    u.eval x + v.eval x * (((-u) * inverse) %ₘ modulus).eval x = 0 := by
  have inverseLaw := inverse_evaluated_at_root modulus v inverse quotient
    x root certificate
  have vNonzero : v.eval x ≠ 0 := by
    intro zero
    rw [zero] at inverseLaw
    simp at inverseLaw
  rw [selected_polynomial_root_evaluation modulus u v inverse quotient
    x root certificate]
  exact selected_root_zero _ _ vNonzero

/-- Under the host's checked odd-torsion cubic inverse, the opposite sign
    child does not also annihilate the splitting value. -/
theorem opposite_polynomial_child_nonzero
    (modulus u v f inverseV quotientV inverseF quotientF : Polynomial K)
    (x : K) (twoNonzero : (2 : K) ≠ 0)
    (root : modulus.eval x = 0)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (vCertificate : v * inverseV = modulus * quotientV + 1)
    (fCertificate : f * inverseF = modulus * quotientF + 1) :
    u.eval x + v.eval x *
      -(((-u) * inverseV) %ₘ modulus).eval x ≠ 0 := by
  let selected := (((-u) * inverseV) %ₘ modulus).eval x
  have selectedZero : u.eval x + v.eval x * selected = 0 :=
    selected_polynomial_child_zero modulus u v inverseV quotientV
      x root vCertificate
  have curve : selected ^ 2 = f.eval x :=
    selected_polynomial_root_curve modulus u v f inverseV quotientV
      x root normZero vCertificate
  have fInverse := inverse_evaluated_at_root modulus f inverseF
    quotientF x root fCertificate
  have fNonzero : f.eval x ≠ 0 := by
    intro zero
    rw [zero] at fInverse
    simp at fInverse
  have selectedNonzero : selected ≠ 0 := by
    intro zero
    rw [zero] at curve
    simp at curve
    exact fNonzero curve.symm
  have vInverse := inverse_evaluated_at_root modulus v inverseV
    quotientV x root vCertificate
  have vNonzero : v.eval x ≠ 0 := by
    intro zero
    rw [zero] at vInverse
    simp at vInverse
  intro oppositeZero
  have twiceProductZero : (2 : K) * v.eval x * selected = 0 := by
    linear_combination selectedZero - oppositeZero
  exact (mul_ne_zero (mul_ne_zero twoNonzero vNonzero)
    selectedNonzero) twiceProductZero

/-- The short-curve cubic's formal derivative is its tangent slope. -/
theorem cubic_derivative_formula (a b : K) :
    (Cryptopals.SchoofTorsionRing.cubic a b).derivative =
      Polynomial.C 3 * Polynomial.X ^ 2 + Polynomial.C a := by
  simp only [Cryptopals.SchoofTorsionRing.cubic,
    Polynomial.derivative_add, Polynomial.derivative_X_pow,
    Polynomial.derivative_C_mul_X, Polynomial.derivative_C,
    add_zero, Nat.reduceSub]
  ring_nf

/-- A polynomial Bézout certificate with the exact discriminant factor
    checked by the hosts. -/
theorem cubic_derivative_discriminant (a b : K) :
    (Polynomial.C (27 * b) - Polynomial.C (18 * a) * Polynomial.X) *
        Cryptopals.SchoofTorsionRing.cubic a b +
      (Polynomial.C (6 * a) * Polynomial.X ^ 2 -
          Polynomial.C (9 * b) * Polynomial.X + Polynomial.C (4 * a ^ 2)) *
        (Cryptopals.SchoofTorsionRing.cubic a b).derivative =
      Polynomial.C (4 * a ^ 3 + 27 * b ^ 2) := by
  rw [cubic_derivative_formula]
  simp only [Cryptopals.SchoofTorsionRing.cubic, map_mul, map_add, map_pow]
  simp only [map_ofNat]
  ring_nf

/-- A nonsingular short-curve cubic and its derivative generate the unit
    ideal. The explicit coefficients are the discriminant certificate above. -/
theorem cubic_derivative_isCoprime (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    IsCoprime (Cryptopals.SchoofTorsionRing.cubic a b)
      (Cryptopals.SchoofTorsionRing.cubic a b).derivative := by
  let delta : K := 4 * a ^ 3 + 27 * b ^ 2
  let first : Polynomial K :=
    Polynomial.C (27 * b) - Polynomial.C (18 * a) * Polynomial.X
  let second : Polynomial K :=
    Polynomial.C (6 * a) * Polynomial.X ^ 2 -
      Polynomial.C (9 * b) * Polynomial.X + Polynomial.C (4 * a ^ 2)
  refine ⟨Polynomial.C delta⁻¹ * first,
    Polynomial.C delta⁻¹ * second, ?_⟩
  calc
    _ = Polynomial.C delta⁻¹ *
        (first * Cryptopals.SchoofTorsionRing.cubic a b +
          second * (Cryptopals.SchoofTorsionRing.cubic a b).derivative) := by ring
    _ = Polynomial.C delta⁻¹ * Polynomial.C delta := by
      rw [show first * Cryptopals.SchoofTorsionRing.cubic a b +
        second * (Cryptopals.SchoofTorsionRing.cubic a b).derivative =
          Polynomial.C delta from cubic_derivative_discriminant a b]
    _ = 1 := by
      rw [← map_mul, inv_mul_cancel₀ (show delta ≠ 0 from nonsingular)]
      simp

/-- The curve's two-torsion cubic is squarefree for every host-admitted
    nonsingular curve, independently of any runtime gcd routine. -/
theorem cubic_squarefree (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    Squarefree (Cryptopals.SchoofTorsionRing.cubic a b) := by
  exact ((Polynomial.separable_def _).2
    (cubic_derivative_isCoprime a b nonsingular)).squarefree

/-- At every cubic root, the host's ψ₃ equals minus the square of the
    tangent slope. -/
theorem psi3_derivative_identity (a b : K) :
    Cryptopals.SchoofTorsionRing.hostPsi3 a b +
        (Cryptopals.SchoofTorsionRing.cubic a b).derivative ^ 2 =
      12 * Polynomial.X * Cryptopals.SchoofTorsionRing.cubic a b := by
  rw [cubic_derivative_formula]
  simp only [Cryptopals.SchoofTorsionRing.hostPsi3,
    Cryptopals.SchoofTorsionRing.cubic, map_mul, map_neg]
  simp only [map_ofNat]
  ring_nf

/-- Nonsingularity makes every root of the curve cubic simple. -/
theorem cubic_derivative_nonzero_at_root (a b x : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (Cryptopals.SchoofTorsionRing.cubic a b).eval x = 0) :
    (Cryptopals.SchoofTorsionRing.cubic a b).derivative.eval x ≠ 0 := by
  intro slopeZero
  have identity := congrArg (Polynomial.eval x)
    (cubic_derivative_discriminant a b)
  simp only [Polynomial.eval_add, Polynomial.eval_mul, Polynomial.eval_C,
    root, slopeZero, mul_zero, add_zero] at identity
  exact nonsingular identity.symm

/-- The host's odd base polynomial ψ₃ and the curve cubic have no common
    root on a nonsingular short Weierstrass curve. -/
theorem psi3_nonzero_at_cubic_root (a b x : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (Cryptopals.SchoofTorsionRing.cubic a b).eval x = 0) :
    (Cryptopals.SchoofTorsionRing.hostPsi3 a b).eval x ≠ 0 := by
  have slopeNonzero := cubic_derivative_nonzero_at_root a b x nonsingular root
  have identity := congrArg (Polynomial.eval x) (psi3_derivative_identity a b)
  simp only [Polynomial.eval_add, Polynomial.eval_pow,
    Polynomial.eval_mul, Polynomial.eval_X,
    root, mul_zero] at identity
  intro psiZero
  rw [psiZero] at identity
  have slopeSquareZero :
      (Cryptopals.SchoofTorsionRing.cubic a b).derivative.eval x ^ 2 = 0 := by
    simpa using identity
  exact (pow_ne_zero 2 slopeNonzero) slopeSquareZero

/-- The actual ψ₃ base case of both host recurrences is coprime to the
    two-torsion cubic, so the cubic is invertible modulo ψ₃. -/
theorem cubic_psi3_isCoprime (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    IsCoprime (Cryptopals.SchoofTorsionRing.cubic a b)
      (Cryptopals.SchoofTorsionRing.hostPsi3 a b) := by
  let f := Cryptopals.SchoofTorsionRing.cubic a b
  let g := f.derivative
  let h := Cryptopals.SchoofTorsionRing.hostPsi3 a b
  have coprime : IsCoprime f g := cubic_derivative_isCoprime a b nonsingular
  have squared : IsCoprime f (g ^ 2) := by
    simpa [pow_two] using coprime.mul_right coprime
  have relation : h = -(g ^ 2) + f * (12 * Polynomial.X) := by
    have identity : h + g ^ 2 = 12 * Polynomial.X * f :=
      psi3_derivative_identity a b
    linear_combination identity
  change IsCoprime f h
  rw [relation]
  exact squared.neg_right.add_mul_left_right (12 * Polynomial.X)

/-- The third division polynomial has the exact kind of cubic inverse
    certificate checked by the Python and C# Schoof counters. -/
theorem cubic_inverse_mod_psi3 (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    ∃ inverse quotient : Polynomial K,
      Cryptopals.SchoofTorsionRing.cubic a b * inverse =
        Cryptopals.SchoofTorsionRing.hostPsi3 a b * quotient + 1 := by
  rcases cubic_psi3_isCoprime a b nonsingular with ⟨inverse, negativeQuotient, h⟩
  refine ⟨inverse, -negativeQuotient, ?_⟩
  linear_combination h

/-- The derivative of the host's ψ₃ is twelve times the curve cubic. -/
theorem psi3_derivative_formula (a b : K) :
    (Cryptopals.SchoofTorsionRing.hostPsi3 a b).derivative =
      Polynomial.C 12 * Cryptopals.SchoofTorsionRing.cubic a b := by
  unfold Cryptopals.SchoofTorsionRing.hostPsi3
  simp only [Polynomial.derivative_add, Polynomial.derivative_C,
    Polynomial.derivative_C_mul_X_pow, Polynomial.derivative_C_mul_X,
    Nat.reduceSub]
  unfold Cryptopals.SchoofTorsionRing.cubic
  simp only [map_mul, map_ofNat, map_natCast]
  ring_nf

/-- The ψ₃ initial odd-torsion factor passes the host's squarefree check
    on every nonsingular short curve in characteristic greater than three. -/
theorem psi3_squarefree (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (twelveNonzero : (12 : K) ≠ 0) :
    Squarefree (Cryptopals.SchoofTorsionRing.hostPsi3 a b) := by
  have coprime := (cubic_psi3_isCoprime a b nonsingular).symm
  have unitTwelve : IsUnit (Polynomial.C (12 : K)) :=
    Polynomial.isUnit_C.mpr (isUnit_iff_ne_zero.mpr twelveNonzero)
  have derivativeCoprime :
      IsCoprime (Cryptopals.SchoofTorsionRing.hostPsi3 a b)
        (Cryptopals.SchoofTorsionRing.hostPsi3 a b).derivative := by
    rw [psi3_derivative_formula]
    exact (isCoprime_mul_unit_left_right unitTwelve _ _).mpr coprime
  exact ((Polynomial.separable_def _).2 derivativeCoprime).squarefree

/-- At a two-torsion root, every odd division-polynomial recurrence value
    remains nonzero. The odd recurrence loses its even-index term because
    Ψ₂² is four times the curve cubic. -/
theorem odd_prePsi_nonzero_at_cubic_root (a b x : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (Cryptopals.SchoofTorsionRing.cubic a b).eval x = 0)
    (n : Nat) (odd : Odd n) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ' n).eval x ≠ 0 := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    rcases odd with ⟨k, rfl⟩
    cases k with
    | zero =>
        simp
    | succ k =>
        cases k with
        | zero =>
            simpa [WeierstrassCurve.preΨ'_three,
              ← Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical]
              using psi3_nonzero_at_cubic_root a b x nonsingular root
        | succ m =>
            have index : 2 * (m + 1 + 1) + 1 = 2 * (m + 2) + 1 := by omega
            rw [index, WeierstrassCurve.preΨ'_odd
              (Cryptopals.SchoofTorsionRing.shortCurve a b) m]
            have cubicFactor :
                ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x = 0 := by
              rw [Cryptopals.SchoofTorsionRing.shortCurve_psi2Squared]
              simp [Polynomial.eval_mul, root]
            by_cases even : Even m
            · have oddLeft : Odd (m + 1) := by
                rcases even with ⟨q, hq⟩
                exact ⟨q, by omega⟩
              have oddRight : Odd (m + 3) := by
                rcases even with ⟨q, hq⟩
                exact ⟨q + 1, by omega⟩
              have left := ih (m + 1) (by omega) oddLeft
              have right := ih (m + 3) (by omega) oddRight
              simp [even, cubicFactor, left, right]
            · have mOdd : Odd m := Nat.not_even_iff_odd.mp even
              have oddLeft : Odd (m + 4) := by
                rcases mOdd with ⟨q, hq⟩
                exact ⟨q + 2, by omega⟩
              have oddRight : Odd (m + 2) := by
                rcases mOdd with ⟨q, hq⟩
                exact ⟨q + 1, by omega⟩
              have left := ih (m + 4) (by omega) oddLeft
              have right := ih (m + 2) (by omega) oddRight
              simp [even, cubicFactor, left, right]

/-- Every odd univariate division polynomial is coprime to the curve cubic.
    This proves the cubic-unit check for all odd auxiliary primes, not only
    the ψ₃ base case, assuming the host recurrence matches Mathlib's. -/
theorem cubic_odd_prePsi_isCoprime (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (n : Nat) (odd : Odd n) :
    IsCoprime (Cryptopals.SchoofTorsionRing.cubic a b)
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ' n) := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    rcases odd with ⟨k, rfl⟩
    cases k with
    | zero =>
        simpa using (isCoprime_one_right :
          IsCoprime (Cryptopals.SchoofTorsionRing.cubic a b) (1 : Polynomial K))
    | succ k =>
        cases k with
        | zero =>
            simpa [WeierstrassCurve.preΨ'_three,
              ← Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical]
              using cubic_psi3_isCoprime a b nonsingular
        | succ m =>
            have index : 2 * (m + 1 + 1) + 1 = 2 * (m + 2) + 1 := by omega
            rw [index]
            let f := Cryptopals.SchoofTorsionRing.cubic a b
            let W := Cryptopals.SchoofTorsionRing.shortCurve a b
            by_cases even : Even m
            · have oddLeft : Odd (m + 1) := by
                rcases even with ⟨q, hq⟩
                exact ⟨q, by omega⟩
              have oddRight : Odd (m + 3) := by
                rcases even with ⟨q, hq⟩
                exact ⟨q + 1, by omega⟩
              have left : IsCoprime f (W.preΨ' (m + 1)) :=
                ih (m + 1) (by omega) oddLeft
              have right : IsCoprime f (W.preΨ' (m + 3)) :=
                ih (m + 3) (by omega) oddRight
              let product := W.preΨ' (m + 1) * (W.preΨ' (m + 3)) ^ 3
              let quotient := 16 * f * W.preΨ' (m + 4) *
                (W.preΨ' (m + 2)) ^ 3
              have relation :
                  W.preΨ' (2 * (m + 2) + 1) = -product + f * quotient := by
                rw [WeierstrassCurve.preΨ'_odd, ite_eq_left even, ite_eq_left even,
                  Cryptopals.SchoofTorsionRing.shortCurve_psi2Squared]
                dsimp [product, quotient]
                ring
              change IsCoprime f (W.preΨ' (2 * (m + 2) + 1))
              rw [relation]
              exact (left.mul_right (right.pow_right)).neg_right.add_mul_left_right quotient
            · have mOdd : Odd m := Nat.not_even_iff_odd.mp even
              have oddLeft : Odd (m + 4) := by
                rcases mOdd with ⟨q, hq⟩
                exact ⟨q + 2, by omega⟩
              have oddRight : Odd (m + 2) := by
                rcases mOdd with ⟨q, hq⟩
                exact ⟨q + 1, by omega⟩
              have left : IsCoprime f (W.preΨ' (m + 4)) :=
                ih (m + 4) (by omega) oddLeft
              have right : IsCoprime f (W.preΨ' (m + 2)) :=
                ih (m + 2) (by omega) oddRight
              let product := W.preΨ' (m + 4) * (W.preΨ' (m + 2)) ^ 3
              let quotient := -16 * f * W.preΨ' (m + 1) *
                (W.preΨ' (m + 3)) ^ 3
              have relation :
                  W.preΨ' (2 * (m + 2) + 1) = product + f * quotient := by
                rw [WeierstrassCurve.preΨ'_odd, ite_eq_right even, ite_eq_right even,
                  Cryptopals.SchoofTorsionRing.shortCurve_psi2Squared]
                dsimp [product, quotient]
                ring
              change IsCoprime f (W.preΨ' (2 * (m + 2) + 1))
              rw [relation]
              exact (left.mul_right (right.pow_right)).add_mul_left_right quotient

/-- Any tagged sequence satisfying the host's four bases and both recurrence
    rules has a cubic-unit coefficient at every odd index. -/
theorem cubic_host_odd_isCoprime (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (half : Polynomial K) (twoHalf : (2 : Polynomial K) * half = 1)
    (psi : ℤ → Cryptopals.SchoofTorsionRing.Tagged (Polynomial K))
    (baseOne : psi 1 = ⟨1, false⟩)
    (baseTwo : psi 2 = ⟨2, true⟩)
    (baseThree : psi 3 =
      ⟨Cryptopals.SchoofTorsionRing.hostPsi3 a b, false⟩)
    (baseFour : psi 4 =
      ⟨4 * Cryptopals.SchoofTorsionRing.hostPsi4Core a b, true⟩)
    (oddRule : ∀ m : Nat, 2 ≤ m →
      psi (2 * (m : ℤ) + 1) =
        Cryptopals.SchoofTorsionRing.hostOddStep a b psi m)
    (evenRule : ∀ m : Nat, 3 ≤ m →
      psi (2 * (m : ℤ)) =
        Cryptopals.SchoofTorsionRing.hostEvenStep a b half psi m)
    (n : Nat) (odd : Odd n) :
    IsCoprime (Cryptopals.SchoofTorsionRing.cubic a b)
      (psi (n : ℤ)).coefficient := by
  have positive : 1 ≤ n := by
    rcases odd with ⟨k, hk⟩
    omega
  have nIntegerOdd : ¬Even (n : ℤ) := by
    intro even
    rcases odd with ⟨k, hk⟩
    rcases even with ⟨j, hj⟩
    omega
  have equalsClassical := Cryptopals.SchoofTorsionRing.hostRecurrence_unique
    a b half twoHalf psi baseOne baseTwo baseThree baseFour
    oddRule evenRule n positive
  have coefficientEq : (psi (n : ℤ)).coefficient =
      (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ' n := by
    rw [equalsClassical, Cryptopals.SchoofTorsionRing.classicalTagged,
      ite_eq_right nIntegerOdd]
    simp
  rw [coefficientEq]
  exact cubic_odd_prePsi_isCoprime a b nonsingular n odd

/-- Every valid odd division polynomial has the exact cubic inverse
    certificate that the hosts verify before entering the sign split. -/
theorem cubic_inverse_mod_odd_prePsi (a b : K)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (n : Nat) (odd : Odd n) :
    ∃ inverse quotient : Polynomial K,
      Cryptopals.SchoofTorsionRing.cubic a b * inverse =
        (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ' n * quotient + 1 := by
  rcases cubic_odd_prePsi_isCoprime a b nonsingular n odd with
    ⟨inverse, negativeQuotient, h⟩
  refine ⟨inverse, -negativeQuotient, ?_⟩
  linear_combination h

section GcdCertificate

variable {F E : Type*} [Field F] [Field E] [DecidableEq F]

open Cryptopals.SchoofTorsionRing

omit [DecidableEq F] in
/-- The hosts' checked derivative inverse certifies squarefreeness of the
    initial odd-torsion polynomial. -/
theorem derivative_bezout_squarefree (modulus inverse quotient : Polynomial F)
    (certificate : modulus.derivative * inverse = modulus * quotient + 1) :
    Squarefree modulus := by
  have separable : modulus.Separable := by
    rw [Polynomial.separable_def']
    refine ⟨-quotient, inverse, ?_⟩
    linear_combination certificate
  exact separable.squarefree

omit [DecidableEq F] in
/-- Exact factor reconstruction carries squarefreeness to both children. -/
theorem squarefree_factor_children (modulus left right : Polynomial F)
    (squarefree : Squarefree modulus)
    (certificate : modulus = left * right) :
    Squarefree left ∧ Squarefree right := by
  have leftDivides : left ∣ modulus := ⟨right, certificate⟩
  have rightDivides : right ∣ modulus := ⟨left, by rw [certificate]; ring⟩
  exact ⟨Squarefree.squarefree_of_dvd leftDivides squarefree,
    Squarefree.squarefree_of_dvd rightDivides squarefree⟩

/-- A squarefree monic torsion factor has no nonzero reduced element whose
    square vanishes in its polynomial quotient. -/
theorem reduced_square_zero_implies_zero (modulus value : Polynomial F)
    (monic : modulus.Monic) (squarefree : Squarefree modulus)
    (reduced : value = 0 ∨ value.natDegree < modulus.natDegree)
    (squareZero : value ^ 2 %ₘ modulus = 0) :
    value = 0 := by
  by_contra nonzero
  have degreeLower : value.natDegree < modulus.natDegree :=
    reduced.resolve_left nonzero
  have dividesSquare : modulus ∣ value ^ 2 :=
    (Polynomial.modByMonic_eq_zero_iff_dvd monic).mp squareZero
  have dividesValue : modulus ∣ value :=
    (squarefree.dvd_pow_iff_dvd (by decide : (2 : Nat) ≠ 0)).mp dividesSquare
  have degreeUpper := Polynomial.natDegree_le_of_dvd dividesValue nonzero
  omega

/-- The host's residual nilpotent error branch is unreachable for a
    squarefree torsion factor when the y coefficient has vanished. -/
theorem zero_norm_zero_y_implies_zero_pair (modulus u v f : Polynomial F)
    (monic : modulus.Monic) (squarefree : Squarefree modulus)
    (reduced : u = 0 ∨ u.natDegree < modulus.natDegree)
    (yZero : v = 0)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0) :
    u = 0 ∧ v = 0 := by
  subst v
  have squareZero : u ^ 2 %ₘ modulus = 0 := by
    simpa using normZero
  exact ⟨reduced_square_zero_implies_zero modulus u monic squarefree
    reduced squareZero, rfl⟩

omit [DecidableEq F] in
/-- The low-first singleton represents the polynomial constant one. -/
theorem fromCoefficients_one : fromCoefficients ([1] : List F) = 1 := by
  rw [fromCoefficients_cons, fromCoefficients_empty]
  simp

omit [DecidableEq F] in
/-- A literal low-first coefficient identity denotes the Bézout identity. -/
theorem coefficient_bezout_certificate
    (modulus value inverse quotient : List F)
    (certificate : multiplyCoefficientLists value inverse =
      addCoefficientLists (multiplyCoefficientLists modulus quotient) [1]) :
    fromCoefficients value * fromCoefficients inverse =
      fromCoefficients modulus * fromCoefficients quotient + 1 := by
  have polynomial := congrArg fromCoefficients certificate
  simpa only [fromCoefficients_multiplyCoefficientLists,
    fromCoefficients_addCoefficientLists, fromCoefficients_one] using polynomial

def negateCoefficientList (values : List F) : List F := values.map (fun value => -value)

omit [DecidableEq F] in
theorem fromCoefficients_negateCoefficientList (values : List F) :
    fromCoefficients (negateCoefficientList values) =
      -fromCoefficients values := by
  induction values with
  | nil => simp [negateCoefficientList, fromCoefficients_empty]
  | cons value rest ih =>
      rw [show negateCoefficientList (value :: rest) =
        (-value) :: negateCoefficientList rest by rfl,
        fromCoefficients_cons, fromCoefficients_cons, ih, map_neg]
      ring

def quadraticNormCoefficients (u v f : List F) : List F :=
  addCoefficientLists (multiplyCoefficientLists u u)
    (negateCoefficientList
      (multiplyCoefficientLists (multiplyCoefficientLists v v) f))

omit [DecidableEq F] in
theorem fromCoefficients_quadraticNorm (u v f : List F) :
    fromCoefficients (quadraticNormCoefficients u v f) =
      (fromCoefficients u) ^ 2 -
        (fromCoefficients v) ^ 2 * fromCoefficients f := by
  simp only [quadraticNormCoefficients,
    fromCoefficients_addCoefficientLists,
    fromCoefficients_multiplyCoefficientLists,
    fromCoefficients_negateCoefficientList]
  ring

/-- A unit polynomial gcd rules out a shared root in every extension field. -/
theorem gcd_one_excludes_shared_root (hom : F →+* E)
    (modulus norm : Polynomial F) (x : E)
    (coprime : EuclideanDomain.gcd modulus norm = 1)
    (modulusRoot : modulus.eval₂ hom x = 0) :
    norm.eval₂ hom x ≠ 0 := by
  intro normRoot
  have shared := Polynomial.eval₂_gcd_eq_zero modulusRoot normRoot
  rw [coprime] at shared
  simp at shared

omit [DecidableEq F] in
/-- The exact polynomial identity checked after host extended Euclid is a
    nonzero certificate at every root of the torsion modulus. -/
theorem bezout_inverse_excludes_zero (hom : F →+* E)
    (modulus value inverse quotient : Polynomial F) (x : E)
    (certificate : value * inverse = modulus * quotient + 1)
    (modulusRoot : modulus.eval₂ hom x = 0) :
    value.eval₂ hom x ≠ 0 := by
  have evaluated := congrArg (Polynomial.eval₂ hom x) certificate
  simp only [Polynomial.eval₂_mul, Polynomial.eval₂_add,
    Polynomial.eval₂_one, modulusRoot, zero_mul, zero_add] at evaluated
  intro valueZero
  simp [valueZero] at evaluated

omit [DecidableEq F] in
/-- The coefficient certificate itself excludes a zero branch value. -/
theorem coefficient_bezout_excludes_zero (hom : F →+* E)
    (modulus value inverse quotient : List F) (x : E)
    (certificate : multiplyCoefficientLists value inverse =
      addCoefficientLists (multiplyCoefficientLists modulus quotient) [1])
    (modulusRoot : (fromCoefficients modulus).eval₂ hom x = 0) :
    (fromCoefficients value).eval₂ hom x ≠ 0 := by
  exact bezout_inverse_excludes_zero hom
    (fromCoefficients modulus) (fromCoefficients value)
    (fromCoefficients inverse) (fromCoefficients quotient) x
    (coefficient_bezout_certificate modulus value inverse quotient certificate)
    modulusRoot

omit [DecidableEq F] in
/-- A checked low-first norm certificate protects the literal pair `u+vy`. -/
theorem coefficient_pair_nonzero_at_root (hom : F →+* E)
    (modulus u v f inverse quotient : List F) (x y : E)
    (certificate :
      multiplyCoefficientLists (quadraticNormCoefficients u v f) inverse =
        addCoefficientLists (multiplyCoefficientLists modulus quotient) [1])
    (modulusRoot : (fromCoefficients modulus).eval₂ hom x = 0)
    (curve : y ^ 2 = (fromCoefficients f).eval₂ hom x) :
    (fromCoefficients u).eval₂ hom x +
      (fromCoefficients v).eval₂ hom x * y ≠ 0 := by
  have normNonzero := coefficient_bezout_excludes_zero hom modulus
    (quadraticNormCoefficients u v f) inverse quotient x certificate modulusRoot
  intro pairZero
  have productZero :
      ((fromCoefficients u).eval₂ hom x +
        (fromCoefficients v).eval₂ hom x * y) *
        ((fromCoefficients u).eval₂ hom x -
          (fromCoefficients v).eval₂ hom x * y) = 0 := by
    rw [pairZero, zero_mul]
  rw [norm_evaluation _ _ _ _ curve] at productZero
  apply normNonzero
  rw [fromCoefficients_quadraticNorm]
  simp only [Polynomial.eval₂_sub, Polynomial.eval₂_mul, Polynomial.eval₂_pow]
  exact productZero

omit [DecidableEq F] in
/-- Reduction modulo the torsion polynomial preserves evaluation at its roots. -/
theorem eval₂_remainder_at_root (hom : F →+* E)
    (modulus value : Polynomial F) (x : E)
    (root : modulus.eval₂ hom x = 0) :
    (value %ₘ modulus).eval₂ hom x = value.eval₂ hom x := by
  simp [Polynomial.modByMonic_eq_sub_mul_div,
    Polynomial.eval₂_sub, Polynomial.eval₂_mul, root]

omit [DecidableEq F] in
/-- The host can certify its reduced norm array rather than retaining the
    larger unreduced quadratic-norm coefficient list. -/
theorem reduced_coefficient_pair_nonzero_at_root (hom : F →+* E)
    (modulus u v f reducedNorm inverse quotient : List F) (x y : E)
    (normMeaning : fromCoefficients reducedNorm =
      fromCoefficients (quadraticNormCoefficients u v f) %ₘ
        fromCoefficients modulus)
    (certificate : multiplyCoefficientLists reducedNorm inverse =
      addCoefficientLists (multiplyCoefficientLists modulus quotient) [1])
    (modulusRoot : (fromCoefficients modulus).eval₂ hom x = 0)
    (curve : y ^ 2 = (fromCoefficients f).eval₂ hom x) :
    (fromCoefficients u).eval₂ hom x +
      (fromCoefficients v).eval₂ hom x * y ≠ 0 := by
  have normArrayNonzero := coefficient_bezout_excludes_zero hom modulus
    reducedNorm inverse quotient x certificate modulusRoot
  have normNonzero :
      (fromCoefficients (quadraticNormCoefficients u v f)).eval₂ hom x ≠ 0 := by
    intro zeroNorm
    apply normArrayNonzero
    rw [normMeaning, eval₂_remainder_at_root hom _ _ x modulusRoot]
    exact zeroNorm
  intro pairZero
  have productZero :
      ((fromCoefficients u).eval₂ hom x +
        (fromCoefficients v).eval₂ hom x * y) *
        ((fromCoefficients u).eval₂ hom x -
          (fromCoefficients v).eval₂ hom x * y) = 0 := by
    rw [pairZero, zero_mul]
  rw [norm_evaluation _ _ _ _ curve] at productZero
  apply normNonzero
  rw [fromCoefficients_quadraticNorm]
  simp only [Polynomial.eval₂_sub, Polynomial.eval₂_mul, Polynomial.eval₂_pow]
  exact productZero

omit [DecidableEq F] in
/-- The source's norm polynomial evaluates to the quadratic pair norm. -/
theorem norm_polynomial_evaluation (hom : F →+* E)
    (u v f : Polynomial F) (x : E) :
    (u ^ 2 - v ^ 2 * f).eval₂ hom x =
      (u.eval₂ hom x) ^ 2 - (v.eval₂ hom x) ^ 2 * f.eval₂ hom x := by
  simp only [Polynomial.eval₂_sub, Polynomial.eval₂_mul, Polynomial.eval₂_pow]

/-- The host's gcd-one check certifies a branch value nonzero at every root. -/
theorem pair_nonzero_at_root_of_gcd_one (hom : F →+* E)
    (modulus u v f : Polynomial F) (x y : E)
    (coprime : EuclideanDomain.gcd modulus (u ^ 2 - v ^ 2 * f) = 1)
    (modulusRoot : modulus.eval₂ hom x = 0)
    (curve : y ^ 2 = f.eval₂ hom x) :
    u.eval₂ hom x + v.eval₂ hom x * y ≠ 0 := by
  have normNonzero := gcd_one_excludes_shared_root hom modulus
    (u ^ 2 - v ^ 2 * f) x coprime modulusRoot
  intro zeroValue
  have productZero :
      (u.eval₂ hom x + v.eval₂ hom x * y) *
        (u.eval₂ hom x - v.eval₂ hom x * y) = 0 := by
    rw [zeroValue, zero_mul]
  rw [norm_evaluation _ _ _ _ curve] at productZero
  apply normNonzero
  rw [norm_polynomial_evaluation]
  exact productZero

omit [DecidableEq F] in
/-- The host's checked inverse certificate protects the actual pair branch. -/
theorem pair_nonzero_at_root_of_bezout (hom : F →+* E)
    (modulus u v f inverse quotient : Polynomial F) (x y : E)
    (certificate :
      (u ^ 2 - v ^ 2 * f) * inverse = modulus * quotient + 1)
    (modulusRoot : modulus.eval₂ hom x = 0)
    (curve : y ^ 2 = f.eval₂ hom x) :
    u.eval₂ hom x + v.eval₂ hom x * y ≠ 0 := by
  have normNonzero := bezout_inverse_excludes_zero hom modulus
    (u ^ 2 - v ^ 2 * f) inverse quotient x certificate modulusRoot
  intro zeroValue
  have productZero :
      (u.eval₂ hom x + v.eval₂ hom x * y) *
        (u.eval₂ hom x - v.eval₂ hom x * y) = 0 := by
    rw [zeroValue, zero_mul]
  rw [norm_evaluation _ _ _ _ curve] at productZero
  apply normNonzero
  rw [norm_polynomial_evaluation]
  exact productZero

/-- A zero branch value can only occur on the host's gcd-selected factor. -/
theorem zero_pair_lies_in_gcd_factor (hom : F →+* E)
    (modulus u v f : Polynomial F) (x y : E)
    (modulusRoot : modulus.eval₂ hom x = 0)
    (curve : y ^ 2 = f.eval₂ hom x)
    (zeroValue : u.eval₂ hom x + v.eval₂ hom x * y = 0) :
    (EuclideanDomain.gcd modulus (u ^ 2 - v ^ 2 * f)).eval₂ hom x = 0 := by
  apply Polynomial.eval₂_gcd_eq_zero modulusRoot
  rw [norm_polynomial_evaluation]
  have productZero :
      (u.eval₂ hom x + v.eval₂ hom x * y) *
        (u.eval₂ hom x - v.eval₂ hom x * y) = 0 := by
    rw [zeroValue, zero_mul]
  rw [norm_evaluation _ _ _ _ curve] at productZero
  exact productZero

end GcdCertificate

end Cryptopals.SchoofComponentSplit
