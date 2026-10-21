import Mathlib.Algebra.Polynomial.Derivation
import Mathlib.Algebra.Polynomial.AlgebraMap
import Mathlib.Algebra.Polynomial.Derivative
import Mathlib.Tactic

set_option autoImplicit false

/-! The chain rule for a kernel polynomial whose coefficients come from
the finite curve's base field. This is the precise step replacing the
polynomial quotient in the genuine Vélu function-field formula by the
logarithmic derivative of its evaluated kernel. -/
namespace Cryptopals.SEAElkiesPolynomialChain

theorem mapped_polynomial_chain
    {k F : Type*} [Field k] [Field F] [Algebra k F]
    (D : Derivation k F F) (P : Polynomial k) (x : F) :
    D ((P.map (algebraMap k F)).eval x) =
      D x * ((P.map (algebraMap k F)).derivative.eval x) := by
  rw [Polynomial.eval_map_algebraMap,
    Polynomial.derivative_map,
    Polynomial.eval_map_algebraMap]
  simpa only [smul_eq_mul, mul_comm] using
    (D.comp_aeval_eq (a := x) P)

end Cryptopals.SEAElkiesPolynomialChain
