import SchoofSourceSplitSelection

/-! Literal source guards and independence from inverse witnesses.
Any accepted inverse gives the same reduced root. Canonical array
uniqueness then connects that mathematical root to both host outputs. -/
namespace Cryptopals.SchoofSignedRootGuards

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofSourceSplitSelection

variable {F : Type*} [Field F]

theorem inverse_difference_divisible (modulus v first second qFirst qSecond : Polynomial F)
    (firstCertificate : v * first = modulus * qFirst + 1)
    (secondCertificate : v * second = modulus * qSecond + 1) :
    modulus ∣ first - second := by
  refine ⟨qFirst * second - qSecond * first, ?_⟩
  linear_combination second * firstCertificate - first * secondCertificate

theorem selected_root_independent (modulus u v first second qFirst qSecond : Polynomial F)
    (monic : modulus.Monic)
    (firstCertificate : v * first = modulus * qFirst + 1)
    (secondCertificate : v * second = modulus * qSecond + 1) :
    ((-u) * first) %ₘ modulus = ((-u) * second) %ₘ modulus := by
  obtain ⟨factor, difference⟩ := inverse_difference_divisible modulus v first second
    qFirst qSecond firstCertificate secondCertificate
  apply Polynomial.modByMonic_eq_of_dvd_sub monic
  refine ⟨(-u) * factor, ?_⟩
  calc
    (-u) * first - (-u) * second = (-u) * (first - second) := by ring
    _ = (-u) * (modulus * factor) := by rw [difference]
    _ = modulus * ((-u) * factor) := by ring

private theorem parent_monic (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    (poly p (initial ++ [1])).Monic := by
  simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using
    (normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)).monic

/-- Different valid extended-Euclid witnesses cannot change the chosen
source children: the Python and C# root arrays are literally equal. -/
theorem python_csharp_root_equal (p : Nat) [Fact (Nat.Prime p)]
    (initial u v pythonInverse csharpInverse : List Int)
    (pythonCheck : (sourceDivisionResult p initial
      (multiplyIntegerLoops p v pythonInverse) 1 1 (by simp)).2 = [1])
    (csharpCheck : (sourceDivisionResult p initial
      (multiplyIntegerLoops p v csharpInverse) 1 1 (by simp)).2 = [1]) :
    pythonSignedRoot p initial u pythonInverse = csharpSignedRoot p initial u csharpInverse := by
  have pythonCertificate := sourceDivisionResult_inverse_certificate p initial v pythonInverse
    1 1 (by simp) pythonCheck
  have csharpCertificate := sourceDivisionResult_inverse_certificate p initial v csharpInverse
    1 1 (by simp) csharpCheck
  have equalPolynomials : poly p (pythonSignedRoot p initial u pythonInverse) =
      poly p (csharpSignedRoot p initial u csharpInverse) := by
    dsimp only [poly]
    rw [pythonSignedRoot_correct, csharpSignedRoot_correct]
    exact selected_root_independent _ _ _ _ _ _ _ (parent_monic p initial)
      pythonCertificate csharpCertificate
  have equalArrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ equalPolynomials
  simpa only [pythonSignedRoot, csharpSignedRoot,
    pythonTorsionReduce_canonical, csharpTorsionReduce_canonical] using equalArrays

theorem python_distinct_guard (p : Nat) [Fact (Nat.Prime p)] (initial u inverse : List Int)
    (distinct : (((-poly p u) * poly p inverse) %ₘ poly p (initial ++ [1])) ≠
      -(((-poly p u) * poly p inverse) %ₘ poly p (initial ++ [1]))) :
    pythonSignedRoot p initial u inverse ≠
      sourceIntegerNeg p (pythonSignedRoot p initial u inverse) := by
  intro repeated
  apply distinct
  have polynomial := congrArg (poly p) repeated
  dsimp only [poly] at polynomial ⊢
  rwa [sourceIntegerNeg_correct, pythonSignedRoot_correct] at polynomial

theorem csharp_distinct_guard (p : Nat) [Fact (Nat.Prime p)] (initial u inverse : List Int)
    (distinct : (((-poly p u) * poly p inverse) %ₘ poly p (initial ++ [1])) ≠
      -(((-poly p u) * poly p inverse) %ₘ poly p (initial ++ [1]))) :
    csharpSignedRoot p initial u inverse ≠
      sourceIntegerNeg p (csharpSignedRoot p initial u inverse) := by
  intro repeated
  apply distinct
  have polynomial := congrArg (poly p) repeated
  dsimp only [poly] at polynomial ⊢
  rwa [sourceIntegerNeg_correct, csharpSignedRoot_correct] at polynomial

/-- The constructor's literal `root * root == f` check follows from the
quotient curve equation and canonicality of the manual reducer. -/
theorem reduced_square_guard (p : Nat) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p)) (monic : modulus.Monic)
    (reduce : List Int → List Int)
    (meaning : ∀ values, poly p (reduce values) = poly p values %ₘ modulus)
    (canonical : ∀ values, normalizeFieldArray p (reduce values) = reduce values)
    (root f : List Int) (curve : modulus ∣ poly p root ^ 2 - poly p f) :
    reduce (multiplyIntegerLoops p root root) = reduce f := by
  have sameRemainder := Polynomial.modByMonic_eq_of_dvd_sub monic curve
  have polynomial : poly p (reduce (multiplyIntegerLoops p root root)) =
      poly p (reduce f) := by
    rw [meaning, meaning]
    dsimp only [poly]
    rw [multiplyIntegerLoops_correct]
    simpa only [poly, pow_two] using sameRemainder
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rwa [canonical, canonical] at arrays

theorem python_square_guard (p : Nat) [Fact (Nat.Prime p)] (initial root f : List Int)
    (curve : poly p (initial ++ [1]) ∣ poly p root ^ 2 - poly p f) :
    pythonTorsionReduce p initial 1 1 (multiplyIntegerLoops p root root) =
      pythonTorsionReduce p initial 1 1 f := by
  apply reduced_square_guard p _ (parent_monic p initial) _ _
    (fun values => pythonTorsionReduce_canonical p initial values 1 1) root f curve
  intro values
  simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using
    pythonTorsionReduce_correct p initial values 1 1 (by simp)

theorem csharp_square_guard (p : Nat) [Fact (Nat.Prime p)] (initial root f : List Int)
    (curve : poly p (initial ++ [1]) ∣ poly p root ^ 2 - poly p f) :
    csharpTorsionReduce p initial 1 1 (multiplyIntegerLoops p root root) =
      csharpTorsionReduce p initial 1 1 f := by
  apply reduced_square_guard p _ (parent_monic p initial) _ _
    (fun values => csharpTorsionReduce_canonical p initial values 1 1) root f curve
  intro values
  simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using
    csharpTorsionReduce_correct p initial values 1 1 (by simp)

/-- Restrict the initial cubic inverse to a child factor and account for
the child's newly reduced cubic. No global-unit assumption on that new
polynomial away from the child factor is needed. -/
theorem restrict_cubic_inverse (original modulus baseCurve currentCurve inverse quotient : Polynomial F)
    (divides : modulus ∣ original) (curveDifference : modulus ∣ baseCurve - currentCurve)
    (certificate : baseCurve * inverse = original * quotient + 1) :
    ∃ childQuotient, currentCurve * inverse = modulus * childQuotient + 1 := by
  obtain ⟨factor, originalEquation⟩ := divides
  obtain ⟨difference, curveEquation⟩ := curveDifference
  refine ⟨factor * quotient - difference * inverse, ?_⟩
  rw [originalEquation] at certificate
  linear_combination certificate - inverse * curveEquation

theorem reduced_cubic_inverse (original modulus baseCurve inverse quotient : Polynomial F)
    (divides : modulus ∣ original)
    (certificate : baseCurve * inverse = original * quotient + 1) :
    ∃ childQuotient, (baseCurve %ₘ modulus) * inverse = modulus * childQuotient + 1 := by
  apply restrict_cubic_inverse original modulus baseCurve _ inverse quotient divides _ certificate
  refine ⟨baseCurve /ₘ modulus, ?_⟩
  rw [Polynomial.modByMonic_eq_sub_mul_div]
  ring

end Cryptopals.SchoofSignedRootGuards
