import SchoofTwoTorsion

/-! The low-first integer-array binary power loop used in the first
    auxiliary-prime branch of Schoof. -/
namespace Cryptopals.SchoofTwoPower

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionRing
  (fromCoefficients fromCoefficients_cons arrayResult arrayResult_correct)
open Cryptopals.SchoofIntBridge
open Polynomial

/-- Multiply two low-first integer arrays and reduce the product by a
    monic modulus represented by its low cells. -/
def monicArrayProduct (p : ℕ) (modulusLow left right : List ℤ) : List ℤ :=
  normalizeFieldArray p
    (integerArrayResult p modulusLow (multiplyIntegerLoops p left right))

theorem monicArrayProduct_correct (p : ℕ) [Fact (Nat.Prime p)]
    (psi : Polynomial (ZMod p)) (modulusLow left right : List ℤ)
    (monic : psi.Monic)
    (lowLength : modulusLow.length = psi.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = psi.eraseLead) :
    fromCoefficients (castCoefficients p
      (monicArrayProduct p modulusLow left right)) =
      (fromCoefficients (castCoefficients p left) *
        fromCoefficients (castCoefficients p right)) % psi := by
  unfold monicArrayProduct
  rw [normalizeFieldArray_polynomial, cast_integerArrayResult]
  rw [arrayResult_correct psi
    (castCoefficients p modulusLow)
    (castCoefficients p (multiplyIntegerLoops p left right))
    monic (by simpa only [castCoefficients_length] using lowLength)
    lowDenotation]
  rw [Polynomial.modByMonic_eq_mod _ monic]
  exact congrArg (· % psi) (multiplyIntegerLoops_correct p left right)

/-- Reduction before exponentiation does not change the final remainder. -/
private theorem reduced_mod (n : ℕ) [Fact (Nat.Prime n)]
    (q : Polynomial (ZMod n)) (monic : q.Monic)
    (a : Polynomial (ZMod n)) : (a % q) % q = a % q := by
  have h : (a %ₘ q) %ₘ q = a %ₘ q :=
    (Polynomial.modByMonic_eq_self_iff monic).2
      (Polynomial.degree_modByMonic_lt a monic)
  simpa only [Polynomial.modByMonic_eq_mod _ monic] using h

private theorem reduced_pow (n : ℕ) [Fact (Nat.Prime n)]
    (p q : Polynomial (ZMod n)) (monic : q.Monic) (k : ℕ) :
    ((p % q) ^ k) % q = (p ^ k) % q := by
  induction k with
  | zero => simp
  | succ k ih =>
      rw [pow_succ, pow_succ, Polynomial.mul_mod,
        Polynomial.mul_mod, ih, reduced_mod n q monic p]
      rw [reduced_mod n q monic (p ^ k),
        reduced_mod n q monic p]
      exact (Polynomial.mul_mod (p ^ k) p q).symm

/-- The same conditional multiply, square and right-shift pattern used by
    Python `power_mod` and C# `PowerMod`, over canonical integer arrays. -/
def monicArrayPowerLoop (p : ℕ) (modulusLow : List ℤ)
    (exponent : ℕ) (acc base : List ℤ) : List ℤ :=
  if zero : exponent = 0 then acc
  else
    let nextAcc := if exponent % 2 = 1 then
      monicArrayProduct p modulusLow acc base else acc
    monicArrayPowerLoop p modulusLow (exponent / 2)
      nextAcc (monicArrayProduct p modulusLow base base)
termination_by exponent
decreasing_by
  exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

/-- The source-shaped binary loop computes the polynomial power modulo
    the represented monic modulus for every exponent and accumulator. -/
theorem monicArrayPowerLoop_correct (p : ℕ) [Fact (Nat.Prime p)]
    (psi : Polynomial (ZMod p)) (modulusLow : List ℤ)
    (monic : psi.Monic)
    (lowLength : modulusLow.length = psi.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = psi.eraseLead)
    (exponent : ℕ) (acc base : List ℤ) :
    (fromCoefficients (castCoefficients p
      (monicArrayPowerLoop p modulusLow exponent acc base))) % psi =
      (fromCoefficients (castCoefficients p acc) *
        (fromCoefficients (castCoefficients p base)) ^ exponent) % psi := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h n ih =>
      by_cases zero : n = 0
      · subst n
        simp [monicArrayPowerLoop]
      · have smaller : n / 2 < n :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        rw [monicArrayPowerLoop, dite_eq_right zero]
        rw [ih (n / 2) smaller]
        rw [monicArrayProduct_correct p psi modulusLow base base
          monic lowLength lowDenotation]
        by_cases odd : n % 2 = 1
        · rw [ite_eq_left odd]
          rw [monicArrayProduct_correct p psi modulusLow acc base
            monic lowLength lowDenotation]
          rw [Polynomial.mul_mod, reduced_pow p _ psi monic,
            reduced_mod p psi monic, ← Polynomial.mul_mod]
          have power :
              fromCoefficients (castCoefficients p base) *
                (fromCoefficients (castCoefficients p base) *
                  fromCoefficients (castCoefficients p base)) ^ (n / 2) =
                fromCoefficients (castCoefficients p base) ^ n := by
            calc
              _ = fromCoefficients (castCoefficients p base) ^
                    (2 * (n / 2) + 1) := by
                  rw [pow_add, pow_one, ← pow_two, ← pow_mul]
                  ring
              _ = fromCoefficients (castCoefficients p base) ^ n := by
                congr 1
                omega
          congr 1
          calc
            _ = fromCoefficients (castCoefficients p acc) *
                  (fromCoefficients (castCoefficients p base) *
                    (fromCoefficients (castCoefficients p base) *
                      fromCoefficients (castCoefficients p base)) ^
                        (n / 2)) := by ring
            _ = _ := by rw [power]
        · rw [ite_eq_right odd]
          rw [Polynomial.mul_mod, reduced_pow p _ psi monic,
            ← Polynomial.mul_mod]
          have power :
              (fromCoefficients (castCoefficients p base) *
                fromCoefficients (castCoefficients p base)) ^ (n / 2) =
                fromCoefficients (castCoefficients p base) ^ n := by
            calc
              _ = fromCoefficients (castCoefficients p base) ^
                    (2 * (n / 2)) := by rw [← pow_two, pow_mul]
              _ = fromCoefficients (castCoefficients p base) ^ n := by
                congr 1
                omega
          rw [power]

/-- The source-shaped modular exponentiation starts with accumulator one
    and the low-first array for `X`. -/
def monicArrayPowerX (p : ℕ) (modulusLow : List ℤ)
    (exponent : ℕ) : List ℤ :=
  monicArrayPowerLoop p modulusLow exponent [1] [0, 1]

theorem monicArrayPowerX_remainder (p : ℕ) [Fact (Nat.Prime p)]
    (psi : Polynomial (ZMod p)) (modulusLow : List ℤ)
    (monic : psi.Monic)
    (lowLength : modulusLow.length = psi.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = psi.eraseLead)
    (exponent : ℕ) :
    (fromCoefficients (castCoefficients p
      (monicArrayPowerX p modulusLow exponent))) % psi =
      (X ^ exponent : Polynomial (ZMod p)) % psi := by
  have loop := monicArrayPowerLoop_correct p psi modulusLow monic
    lowLength lowDenotation exponent [1] [0, 1]
  simpa [monicArrayPowerX, castCoefficients,
    fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty] using loop

/-- The exact low-first array fed to the host gcd after modular powering. -/
def monicArrayFrobeniusDifference (p : ℕ)
    (modulusLow : List ℤ) : List ℤ :=
  sourceIntegerAdd p (monicArrayPowerX p modulusLow p)
    (sourceIntegerNeg p [0, 1])

theorem monicArrayFrobeniusDifference_represents (p : ℕ)
    [Fact (Nat.Prime p)] (modulusLow : List ℤ) :
    fromCoefficients (castCoefficients p
      (monicArrayFrobeniusDifference p modulusLow)) =
      fromCoefficients (castCoefficients p
        (monicArrayPowerX p modulusLow p)) - X := by
  rw [monicArrayFrobeniusDifference,
    sourceIntegerAdd_correct, sourceIntegerNeg_correct]
  simp [castCoefficients, fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  ring

/-- The source-shaped binary powering, subtraction and Euclidean gcd
    return the `ell=2` trace residue with no abstract modular-power
    assumption. Only the concrete cubic-array representation remains a
    premise for this generic statement. -/
theorem trace_mod_two_iff_source_power_gcd_long
    (p : ℕ) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (modulusLow cubicArray : List ℤ)
    (lowLength : modulusLow.length =
      (Cryptopals.SchoofTorsionRing.cubic a b).natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) =
        (Cryptopals.SchoofTorsionRing.cubic a b).eraseLead)
    (cubicRepresentation :
      fromCoefficients (castCoefficients p cubicArray) =
        Cryptopals.SchoofTorsionRing.cubic a b) :
    ((p : ℤ) + 1 - (Nat.card (shortCurve a b).Point : ℤ)) % 2 = 0 ↔
      1 < (sourceMonicGcd p
        (monicArrayFrobeniusDifference p modulusLow)
        cubicArray).length := by
  let psi := Cryptopals.SchoofTorsionRing.cubic a b
  let remainder := fromCoefficients (castCoefficients p
    (monicArrayPowerX p modulusLow p))
  have monic : psi.Monic := Cryptopals.SchoofTorsionRing.cubic_monic a b
  have sameRemainder : remainder % psi =
      (X ^ p : Polynomial (ZMod p)) % psi :=
    monicArrayPowerX_remainder p psi modulusLow monic
      lowLength lowDenotation p
  have fixedRepresentation :
      fromCoefficients (castCoefficients p
        (monicArrayFrobeniusDifference p modulusLow)) =
        remainder - X := by
    exact monicArrayFrobeniusDifference_represents p modulusLow
  exact Cryptopals.SchoofTwoTorsion.trace_mod_two_iff_source_gcd_long
    p large a b cubicArray
    (monicArrayFrobeniusDifference p modulusLow) remainder
    cubicRepresentation fixedRepresentation sameRemainder

private theorem cubic_natDegree (p : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) :
    (Cryptopals.SchoofTorsionRing.cubic a b).natDegree = 3 := by
  unfold Cryptopals.SchoofTorsionRing.cubic
  compute_degree!

private theorem literal_cubic_represents (p : ℕ)
    [Fact (Nat.Prime p)] (a b : ℤ) :
    fromCoefficients (castCoefficients p [b, a, 0, 1]) =
      Cryptopals.SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p) := by
  simp [castCoefficients, fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    Cryptopals.SchoofTorsionRing.cubic]
  ring

private theorem literal_cubic_low_represents (p : ℕ)
    [Fact (Nat.Prime p)] (a b : ℤ) :
    fromCoefficients (castCoefficients p [b, a, 0]) =
      (Cryptopals.SchoofTorsionRing.cubic
        (a : ZMod p) (b : ZMod p)).eraseLead := by
  let psi := Cryptopals.SchoofTorsionRing.cubic
    (a : ZMod p) (b : ZMod p)
  have monic : psi.Monic :=
    Cryptopals.SchoofTorsionRing.cubic_monic (a : ZMod p) (b : ZMod p)
  have degree : psi.natDegree = 3 :=
    cubic_natDegree p (a : ZMod p) (b : ZMod p)
  have reconstructed : psi.eraseLead + X ^ 3 = psi := by
    have h := Polynomial.eraseLead_add_monomial_natDegree_leadingCoeff psi
    simpa [degree, monic.leadingCoeff, Polynomial.X_pow_eq_monomial]
      using h
  have literal : fromCoefficients (castCoefficients p [b, a, 0]) +
      X ^ 3 = psi := by
    simp [psi, castCoefficients, fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
      Cryptopals.SchoofTorsionRing.cubic]
    ring
  exact add_right_cancel (literal.trans reconstructed.symm)

/-- The complete literal low-first `ell=2` source model: the curve cubic
    is `[b,a,0,1]`, its reduction rows use `[b,a,0]`, and the binary
    power loop starts at `[0,1]`. Its gcd length returns exactly the
    actual trace residue modulo two. -/
theorem trace_mod_two_iff_literal_power_gcd_long
    (p : ℕ) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : ℤ)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    ((p : ℤ) + 1 -
      (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : ℤ)) % 2 = 0 ↔
      1 < (sourceMonicGcd p
        (monicArrayFrobeniusDifference p [b, a, 0])
        [b, a, 0, 1]).length := by
  apply trace_mod_two_iff_source_power_gcd_long p large
    (a : ZMod p) (b : ZMod p) [b, a, 0] [b, a, 0, 1]
  · simp only [List.length_cons, List.length_nil,
      cubic_natDegree p (a : ZMod p) (b : ZMod p)]
  · exact literal_cubic_low_represents p a b
  · exact literal_cubic_represents p a b

end Cryptopals.SchoofTwoPower
