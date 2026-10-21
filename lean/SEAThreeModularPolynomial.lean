import SEAThree

/-! The exact classical modular polynomial at level three, with coefficients
    from https://math.mit.edu/~drew/modpolys/jfiles/phi_j_3.txt . Its Kronecker congruence
    is a polynomial identity, not just an equality on nine field elements. -/
namespace Cryptopals.SEAThreeModularPolynomial

def phi3 {R : Type*} [CommRing R] (x y : R) : R :=
    x ^ 4 + y ^ 4 - x ^ 3 * y ^ 3
    + 2232 * (x ^ 3 * y ^ 2 + x ^ 2 * y ^ 3)
    - 1069956 * (x ^ 3 * y + x * y ^ 3)
    + 36864000 * (x ^ 3 + y ^ 3)
    + 2587918086 * x ^ 2 * y ^ 2
    + 8900222976000 * (x ^ 2 * y + x * y ^ 2)
    + 452984832000000 * (x ^ 2 + y ^ 2)
    - 770845966336000000 * x * y
    + 1855425871872000000000 * (x + y)

theorem phi3_symmetric {R : Type*} [CommRing R] (x y : R) :
    phi3 x y = phi3 y x := by
  unfold phi3
  ac_rfl

private def quotient3 {R : Type*} [CommRing R] (x y : R) : R :=
    744 * (x ^ 3 * y ^ 2 + x ^ 2 * y ^ 3)
    - 356652 * (x ^ 3 * y + x * y ^ 3)
    + 12288000 * (x ^ 3 + y ^ 3)
    + 862639362 * x ^ 2 * y ^ 2
    + 2966740992000 * (x ^ 2 * y + x * y ^ 2)
    + 150994944000000 * (x ^ 2 + y ^ 2)
    - 256948655445333333 * x * y
    + 618475290624000000000 * (x + y)

theorem phi3_integer_kronecker_difference {R : Type*} [CommRing R]
    (x y : R) :
    phi3 x y = (x ^ 3 - y) * (x - y ^ 3) + 3 * quotient3 x y := by
  unfold phi3 quotient3
  ring

theorem phi3_kronecker (x y : Polynomial (Polynomial (ZMod 3))) :
    phi3 x y = (x ^ 3 - y) * (x - y ^ 3) := by
  rw [phi3_integer_kronecker_difference]
  have h3 : (3 : ZMod 3) = 0 := by decide
  have hpoly : (3 : Polynomial (Polynomial (ZMod 3))) = 0 := by
    change Polynomial.C (Polynomial.C (3 : ZMod 3)) = 0
    simp [h3]
  simp [hpoly]

end Cryptopals.SEAThreeModularPolynomial
