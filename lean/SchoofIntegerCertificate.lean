import SchoofComponentSplit
import SchoofIntBridge
import SchoofPairProjective

/-! The host's normalized integer coefficient arrays as Bézout certificates. -/
namespace Cryptopals.SchoofIntegerCertificate

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofComponentSplit

section DerivativeArray

variable {F : Type*} [Field F]

/-- Coefficients of the derivative of a low-first array tail. -/
def weightedDerivative (start : Nat) : List F → List F
  | [] => []
  | coefficient :: rest =>
      (start : F) * coefficient :: weightedDerivative (start + 1) rest

def derivativeCoefficients : List F → List F
  | [] => []
  | _ :: rest => weightedDerivative 1 rest

theorem fromCoefficients_weightedDerivative (start : Nat) (values : List F) :
    fromCoefficients (weightedDerivative start values) =
      Polynomial.C (start : F) * fromCoefficients values +
        Polynomial.X * (fromCoefficients values).derivative := by
  induction values generalizing start with
  | nil => simp [weightedDerivative, fromCoefficients_empty]
  | cons coefficient rest ih =>
      rw [weightedDerivative, fromCoefficients_cons, fromCoefficients_cons,
        ih (start + 1)]
      simp only [Polynomial.derivative_add, Polynomial.derivative_C,
        Polynomial.derivative_mul, Polynomial.derivative_X,
        zero_add, _root_.one_mul]
      push_cast
      simp only [map_add, map_mul, map_one]
      ring

theorem fromCoefficients_derivativeCoefficients (values : List F) :
    fromCoefficients (derivativeCoefficients values) =
      (fromCoefficients values).derivative := by
  cases values with
  | nil => simp [derivativeCoefficients, fromCoefficients_empty]
  | cons coefficient rest =>
      rw [derivativeCoefficients, fromCoefficients_cons,
        fromCoefficients_weightedDerivative 1 rest]
      simp [Polynomial.derivative_add, Polynomial.derivative_C,
        Polynomial.derivative_mul, Polynomial.derivative_X]

end DerivativeArray

/-- The exact low-first Python/C# ψ₃ base array denotes the classical
    third division polynomial in the prime field. -/
theorem integer_psi3_base (p : Nat) (a b : Int) :
    fromCoefficients (castCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3]) =
        hostPsi3 (a : ZMod p) (b : ZMod p) := by
  simp only [castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty, hostPsi3]
  simp only [Int.cast_mul, Int.cast_neg, Int.cast_ofNat, Int.cast_zero, map_ofNat]
  simp only [Polynomial.C_0, mul_zero, add_zero]
  ring

theorem twelve_nonzero_of_prime_gt_three (p : Nat)
    [Fact (Nat.Prime p)] (large : 3 < p) :
    (12 : ZMod p) ≠ 0 := by
  intro zero
  have divides : p ∣ 12 := (ZMod.natCast_eq_zero_iff 12 p).mp zero
  have bounded : p ≤ 12 := Nat.le_of_dvd (by decide : 0 < 12) divides
  have prime : Nat.Prime p := Fact.out
  interval_cases p <;> norm_num at prime <;> norm_num at divides

/-- For the host's admitted nonsingular curve, its ψ₃ base array is
    squarefree whenever the field characteristic does not divide twelve. -/
theorem integer_psi3_base_squarefree (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    (large : 3 < p)
    (nonsingular :
      4 * (a : ZMod p) ^ 3 + 27 * (b : ZMod p) ^ 2 ≠ 0) :
    Squarefree (fromCoefficients (castCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3])) := by
  rw [integer_psi3_base]
  exact psi3_squarefree (a : ZMod p) (b : ZMod p)
    nonsingular (twelve_nonzero_of_prime_gt_three p large)

/-- For the exact low-first base arrays, the host's cubic-inverse check
    succeeds mathematically on every admitted nonsingular curve. -/
theorem integer_psi3_cubic_inverse (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    (nonsingular :
      4 * (a : ZMod p) ^ 3 + 27 * (b : ZMod p) ^ 2 ≠ 0) :
    ∃ inverse quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p [b, a, 0, 1]) * inverse =
        fromCoefficients (castCoefficients p
          [-a * a, 12 * b, 6 * a, 0, 3]) * quotient + 1 := by
  rw [shortCubic_coefficients, integer_psi3_base]
  exact cubic_inverse_mod_psi3 (a : ZMod p) (b : ZMod p) nonsingular

/-- Python's torsion quotient first reduces every input coefficient modulo
    `p`, sweeps the monic modulus without clearing unused high cells, takes
    the low-degree prefix, then trims trailing zero coefficients. -/
def pythonTorsionReduce (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (input : List Int) : List Int :=
  let normalized := normalizeIntegerCoefficients p
    (initial ++ [lead]) inverseLead
  trimIntegerHighZeros
    (integerArrayResultSkip p (normalized.take initial.length)
      (reduceIntegerCoefficients p input))

/-- C# normalizes the input array before the same descending sweep. -/
def csharpTorsionReduce (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (input : List Int) : List Int :=
  let normalized := normalizeIntegerCoefficients p
    (initial ++ [lead]) inverseLead
  trimIntegerHighZeros
    (integerArrayResultSkip p (normalized.take initial.length)
      (trimIntegerHighZeros (reduceIntegerCoefficients p input)))

theorem pythonTorsionReduce_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (castCoefficients p
      (pythonTorsionReduce p initial lead inverseLead input)) =
      fromCoefficients (castCoefficients p input) %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p
            (initial ++ [lead]) inverseLead)) := by
  rw [pythonTorsionReduce, fromCoefficients_cast_trimIntegerHighZeros,
    cast_integerArrayResultSkip_eq,
    normalized_integerArrayResult_correct p initial
      (reduceIntegerCoefficients p input) lead inverseLead inverseLaw,
    cast_reduceIntegerCoefficients]

theorem csharpTorsionReduce_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (castCoefficients p
      (csharpTorsionReduce p initial lead inverseLead input)) =
      fromCoefficients (castCoefficients p input) %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p
            (initial ++ [lead]) inverseLead)) := by
  rw [csharpTorsionReduce, fromCoefficients_cast_trimIntegerHighZeros,
    cast_integerArrayResultSkip_eq,
    normalized_integerArrayResult_correct p initial
      (trimIntegerHighZeros (reduceIntegerCoefficients p input))
      lead inverseLead inverseLaw,
    fromCoefficients_cast_trimIntegerHighZeros,
    cast_reduceIntegerCoefficients]

theorem pythonTorsionReduce_length_le (p : Nat) (initial input : List Int)
    (lead inverseLead : Int) :
    (pythonTorsionReduce p initial lead inverseLead input).length ≤
      initial.length := by
  unfold pythonTorsionReduce
  exact (trimIntegerHighZeros_length_le _).trans (by simp [integerArrayResultSkip])

theorem csharpTorsionReduce_length_le (p : Nat) (initial input : List Int)
    (lead inverseLead : Int) :
    (csharpTorsionReduce p initial lead inverseLead input).length ≤
      initial.length := by
  unfold csharpTorsionReduce
  exact (trimIntegerHighZeros_length_le _).trans (by simp [integerArrayResultSkip])

/-- Both host reducers start from reduced cells, and every row update stays
    reduced; their final trimmed outputs are canonical source arrays. -/
theorem pythonTorsionReduce_canonical (p : Nat)
    (initial input : List Int) (lead inverseLead : Int) :
    normalizeFieldArray p
      (pythonTorsionReduce p initial lead inverseLead input) =
        pythonTorsionReduce p initial lead inverseLead input := by
  unfold pythonTorsionReduce
  apply normalizeFieldArray_trim_of_reduced
  exact integerArrayResultSkip_preserves_reduced p _ _
    (reduceIntegerCoefficients_reduced p input)

theorem csharpTorsionReduce_canonical (p : Nat)
    (initial input : List Int) (lead inverseLead : Int) :
    normalizeFieldArray p
      (csharpTorsionReduce p initial lead inverseLead input) =
        csharpTorsionReduce p initial lead inverseLead input := by
  unfold csharpTorsionReduce
  apply normalizeFieldArray_trim_of_reduced
  exact integerArrayResultSkip_preserves_reduced p _ _
    (trimIntegerHighZeros_preserves_reduced p _
      (reduceIntegerCoefficients_reduced p input))

/-- A source array fitting below the monic modulus degree is either zero
    or denotes a polynomial with strictly smaller degree. -/
theorem reduced_integer_array_degree (p : Nat) (value : List Int)
    (degree : Nat) (bounded : value.length ≤ degree) :
    fromCoefficients (castCoefficients p value) = 0 ∨
      (fromCoefficients (castCoefficients p value)).natDegree < degree := by
  classical
  cases value with
  | nil =>
      left
      simp [castCoefficients, fromCoefficients_empty]
  | cons head tail =>
      right
      have positive : 1 ≤ (castCoefficients p (head :: tail)).length := by
        simp [castCoefficients_length]
      have localBound :
          (fromCoefficients (castCoefficients p (head :: tail))).natDegree <
            (castCoefficients p (head :: tail)).length := by
        exact fromCoefficients_natDegree_lt_length _ positive
      rw [castCoefficients_length] at localBound
      omega

theorem pythonTorsionReduce_degree (p : Nat) (initial input : List Int)
    (lead inverseLead : Int) :
    let result := pythonTorsionReduce p initial lead inverseLead input
    fromCoefficients (castCoefficients p result) = 0 ∨
      (fromCoefficients (castCoefficients p result)).natDegree <
        initial.length := by
  exact reduced_integer_array_degree p _ _
    (pythonTorsionReduce_length_le p initial input lead inverseLead)

theorem csharpTorsionReduce_degree (p : Nat) (initial input : List Int)
    (lead inverseLead : Int) :
    let result := csharpTorsionReduce p initial lead inverseLead input
    fromCoefficients (castCoefficients p result) = 0 ∨
      (fromCoefficients (castCoefficients p result)).natDegree <
        initial.length := by
  exact reduced_integer_array_degree p _ _
    (csharpTorsionReduce_length_le p initial input lead inverseLead)

def integerWeightedDerivative (p start : Nat) : List Int → List Int
  | [] => []
  | coefficient :: rest =>
      (((start : Int) * coefficient) % (p : Int)) ::
        integerWeightedDerivative p (start + 1) rest

def integerDerivative (p : Nat) : List Int → List Int
  | [] => []
  | _ :: rest => trimIntegerHighZeros (integerWeightedDerivative p 1 rest)

theorem cast_integerWeightedDerivative (p start : Nat) [Fact (Nat.Prime p)]
    (values : List Int) :
    castCoefficients p (integerWeightedDerivative p start values) =
      weightedDerivative start (castCoefficients p values) := by
  induction values generalizing start with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [integerWeightedDerivative, castCoefficients,
        weightedDerivative, cast_mod, Int.cast_mul, Int.cast_natCast]
      rw [ih]

theorem integerDerivative_correct (p : Nat) [Fact (Nat.Prime p)]
    (values : List Int) :
    fromCoefficients (castCoefficients p (integerDerivative p values)) =
      (fromCoefficients (castCoefficients p values)).derivative := by
  cases values with
  | nil => simp [integerDerivative, castCoefficients, fromCoefficients_empty]
  | cons coefficient rest =>
      rw [integerDerivative, fromCoefficients_cast_trimIntegerHighZeros,
        cast_integerWeightedDerivative]
      exact fromCoefficients_derivativeCoefficients
        (castCoefficients p (coefficient :: rest))

def integerNorm (p : Nat) (u v f : List Int) : List Int :=
  sourceIntegerDifference p
    (multiplyIntegerLoops p u u)
    (multiplyIntegerLoops p (multiplyIntegerLoops p v v) f)

theorem integerNorm_correct (p : Nat) (u v f : List Int) :
    fromCoefficients (castCoefficients p (integerNorm p u v f)) =
      (fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 *
          fromCoefficients (castCoefficients p f) := by
  simp only [integerNorm, sourceIntegerDifference_correct,
    multiplyIntegerLoops_correct]
  ring

/-- The sequence of quotient operations used by `_TorsionComponent._norm`.
    Each product and the final sum is reduced, just as in the Python host. -/
def pythonReducedNorm (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (u v f : List Int) : List Int :=
  let reduce := pythonTorsionReduce p initial lead inverseLead
  reduce (sourceIntegerAdd p
    (reduce (multiplyIntegerLoops p u u))
    (sourceIntegerNeg p
      (reduce (multiplyIntegerLoops p
        (reduce (multiplyIntegerLoops p v v)) f))))

/-- The C# host performs the same quotient operations, trimming its input
    before each reduction. -/
def csharpReducedNorm (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (u v f : List Int) : List Int :=
  let reduce := csharpTorsionReduce p initial lead inverseLead
  reduce (sourceIntegerAdd p
    (reduce (multiplyIntegerLoops p u u))
    (sourceIntegerNeg p
      (reduce (multiplyIntegerLoops p
        (reduce (multiplyIntegerLoops p v v)) f))))

theorem pythonReducedNorm_canonical (p : Nat)
    (initial u v f : List Int) (lead inverseLead : Int) :
    normalizeFieldArray p
      (pythonReducedNorm p initial lead inverseLead u v f) =
        pythonReducedNorm p initial lead inverseLead u v f := by
  unfold pythonReducedNorm
  exact pythonTorsionReduce_canonical p initial _ lead inverseLead

theorem csharpReducedNorm_canonical (p : Nat)
    (initial u v f : List Int) (lead inverseLead : Int) :
    normalizeFieldArray p
      (csharpReducedNorm p initial lead inverseLead u v f) =
        csharpReducedNorm p initial lead inverseLead u v f := by
  unfold csharpReducedNorm
  exact csharpTorsionReduce_canonical p initial _ lead inverseLead

theorem pythonReducedNorm_short (p : Nat)
    (initial u v f : List Int) (lead inverseLead : Int) :
    (pythonReducedNorm p initial lead inverseLead u v f).length <
      (initial ++ [lead]).length := by
  let input := sourceIntegerAdd p
    (pythonTorsionReduce p initial lead inverseLead (multiplyIntegerLoops p u u))
    (sourceIntegerNeg p
      (pythonTorsionReduce p initial lead inverseLead
        (multiplyIntegerLoops p
          (pythonTorsionReduce p initial lead inverseLead
            (multiplyIntegerLoops p v v)) f)))
  have bound := pythonTorsionReduce_length_le p initial input lead inverseLead
  change (pythonTorsionReduce p initial lead inverseLead input).length <
    (initial ++ [lead]).length
  simp only [List.length_append, List.length_singleton]
  omega

theorem csharpReducedNorm_short (p : Nat)
    (initial u v f : List Int) (lead inverseLead : Int) :
    (csharpReducedNorm p initial lead inverseLead u v f).length <
      (initial ++ [lead]).length := by
  let input := sourceIntegerAdd p
    (csharpTorsionReduce p initial lead inverseLead (multiplyIntegerLoops p u u))
    (sourceIntegerNeg p
      (csharpTorsionReduce p initial lead inverseLead
        (multiplyIntegerLoops p
          (csharpTorsionReduce p initial lead inverseLead
            (multiplyIntegerLoops p v v)) f)))
  have bound := csharpTorsionReduce_length_le p initial input lead inverseLead
  change (csharpTorsionReduce p initial lead inverseLead input).length <
    (initial ++ [lead]).length
  simp only [List.length_append, List.length_singleton]
  omega

/-- Monic remainder is insensitive to the intermediate reductions in the
    host's norm. -/
private theorem norm_of_reduced_products [Fact (Nat.Prime p)]
    (q u v f : Polynomial (ZMod p))
    (monic : q.Monic) :
    (((u * u) %ₘ q + -(((v * v) %ₘ q * f) %ₘ q)) %ₘ q) =
      (u ^ 2 - v ^ 2 * f) %ₘ q := by
  have idem (z : Polynomial (ZMod p)) : (z %ₘ q) %ₘ q = z %ₘ q := by
    exact (Polynomial.modByMonic_eq_self_iff monic).2
      (Polynomial.degree_modByMonic_lt z monic)
  have mulLeft (a b : Polynomial (ZMod p)) :
      (a %ₘ q * b) %ₘ q = (a * b) %ₘ q := by
    calc
      (a %ₘ q * b) %ₘ q = ((a %ₘ q) %ₘ q * (b %ₘ q)) %ₘ q :=
        Polynomial.mul_modByMonic _ _ _
      _ = (a %ₘ q * (b %ₘ q)) %ₘ q := by rw [idem]
      _ = (a * b) %ₘ q := (Polynomial.mul_modByMonic _ _ _).symm
  calc
    (((u * u) %ₘ q + -(((v * v) %ₘ q * f) %ₘ q)) %ₘ q) =
        ((u * u) %ₘ q) %ₘ q + (-(((v * v) %ₘ q * f) %ₘ q)) %ₘ q :=
      Polynomial.add_modByMonic _ _
    _ = (u * u) %ₘ q - (((v * v) %ₘ q * f) %ₘ q) := by
      rw [idem, Polynomial.neg_modByMonic, idem]
      ring
    _ = (u * u) %ₘ q - ((v * v * f) %ₘ q) := by rw [mulLeft]
    _ = (u * u - v * v * f) %ₘ q :=
      (Polynomial.sub_modByMonic _ _ _).symm
    _ = (u ^ 2 - v ^ 2 * f) %ₘ q := by ring

theorem pythonReducedNorm_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (castCoefficients p
      (pythonReducedNorm p initial lead inverseLead u v f)) =
      fromCoefficients (castCoefficients p (integerNorm p u v f)) %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p
            (initial ++ [lead]) inverseLead)) := by
  unfold pythonReducedNorm
  simp only [pythonTorsionReduce_correct p _ _ _ _ inverseLaw,
    sourceIntegerAdd_correct, sourceIntegerNeg_correct,
    multiplyIntegerLoops_correct]
  rw [integerNorm_correct]
  exact norm_of_reduced_products _ _ _ _
    (normalized_modulus_isMonicOfDegree p initial lead inverseLead inverseLaw).monic

theorem csharpReducedNorm_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (castCoefficients p
      (csharpReducedNorm p initial lead inverseLead u v f)) =
      fromCoefficients (castCoefficients p (integerNorm p u v f)) %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p
            (initial ++ [lead]) inverseLead)) := by
  unfold csharpReducedNorm
  simp only [csharpTorsionReduce_correct p _ _ _ _ inverseLaw,
    sourceIntegerAdd_correct, sourceIntegerNeg_correct,
    multiplyIntegerLoops_correct]
  rw [integerNorm_correct]
  exact norm_of_reduced_products _ _ _ _
    (normalized_modulus_isMonicOfDegree p initial lead inverseLead inverseLaw).monic

variable {E : Type*} [Field E]

/-- Equality of the hosts' normalized integer arrays denotes Bézout. -/
theorem integer_bezout_certificate (p : Nat) [Fact (Nat.Prime p)]
    (modulus value inverse quotient : List Int)
    (certificate : multiplyIntegerLoops p value inverse =
      sourceIntegerAdd p (multiplyIntegerLoops p modulus quotient) [1]) :
    fromCoefficients (castCoefficients p value) *
      fromCoefficients (castCoefficients p inverse) =
        fromCoefficients (castCoefficients p modulus) *
          fromCoefficients (castCoefficients p quotient) + 1 := by
  have polynomial := congrArg
    (fun values => fromCoefficients (castCoefficients p values)) certificate
  have one : fromCoefficients (castCoefficients p ([1] : List Int)) = 1 := by
    simpa only [castCoefficients, Int.cast_one] using
      (fromCoefficients_one (F := ZMod p))
  rw [multiplyIntegerLoops_correct p value inverse,
    sourceIntegerAdd_correct p (multiplyIntegerLoops p modulus quotient) [1],
    multiplyIntegerLoops_correct p modulus quotient, one] at polynomial
  exact polynomial

/-- The integer derivative array and a checked inverse make the host's
    torsion modulus squarefree. -/
theorem integer_derivative_bezout_squarefree (p : Nat)
    [Fact (Nat.Prime p)]
    (modulus inverse quotient : List Int)
    (certificate : multiplyIntegerLoops p
      (integerDerivative p modulus) inverse =
        sourceIntegerAdd p (multiplyIntegerLoops p modulus quotient) [1]) :
    Squarefree (fromCoefficients (castCoefficients p modulus)) := by
  have polynomial := integer_bezout_certificate p modulus
    (integerDerivative p modulus) inverse quotient certificate
  rw [integerDerivative_correct] at polynomial
  exact derivative_bezout_squarefree _ _ _ polynomial

/-- The hosts' derivative inverse certificate rules out a nonzero square-zero
    value produced by either bounded low-first reduction loop. -/
theorem integer_reduced_square_zero_implies_zero (p : Nat)
    [Fact (Nat.Prime p)]
    (initial value derivativeInverse derivativeQuotient : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (bounded : value.length ≤ initial.length)
    (derivativeCertificate :
      multiplyIntegerLoops p
        (integerDerivative p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead))
        derivativeInverse =
      sourceIntegerAdd p
        (multiplyIntegerLoops p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)
          derivativeQuotient) [1])
    (squareZero :
      (fromCoefficients (castCoefficients p value)) ^ 2 %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)) = 0) :
    fromCoefficients (castCoefficients p value) = 0 := by
  let modulus := normalizeIntegerCoefficients p
    (initial ++ [lead]) inverseLead
  let psi := fromCoefficients (castCoefficients p modulus)
  have monicDegree := normalized_modulus_isMonicOfDegree p initial
    lead inverseLead inverseLaw
  have squarefree : Squarefree psi :=
    integer_derivative_bezout_squarefree p modulus
      derivativeInverse derivativeQuotient derivativeCertificate
  have reduced := reduced_integer_array_degree p value initial.length bounded
  have reducedAtModulus :
      fromCoefficients (castCoefficients p value) = 0 ∨
        (fromCoefficients (castCoefficients p value)).natDegree <
          psi.natDegree := by
    rwa [monicDegree.natDegree_eq]
  exact reduced_square_zero_implies_zero psi
    (fromCoefficients (castCoefficients p value)) monicDegree.monic
    squarefree reducedAtModulus squareZero

/-- The integer-array norm and Bézout reconstruction certify the pair branch
    at every extension-field torsion root. -/
theorem integer_pair_nonzero_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E)
    (modulus u v f inverse quotient : List Int) (x y : E)
    (certificate : multiplyIntegerLoops p (integerNorm p u v f) inverse =
      sourceIntegerAdd p (multiplyIntegerLoops p modulus quotient) [1])
    (modulusRoot :
      (fromCoefficients (castCoefficients p modulus)).eval₂ hom x = 0)
    (curve : y ^ 2 =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    (fromCoefficients (castCoefficients p u)).eval₂ hom x +
      (fromCoefficients (castCoefficients p v)).eval₂ hom x * y ≠ 0 := by
  have polynomial := integer_bezout_certificate p modulus
    (integerNorm p u v f) inverse quotient certificate
  rw [integerNorm_correct] at polynomial
  exact pair_nonzero_at_root_of_bezout hom
    (fromCoefficients (castCoefficients p modulus))
    (fromCoefficients (castCoefficients p u))
    (fromCoefficients (castCoefficients p v))
    (fromCoefficients (castCoefficients p f))
    (fromCoefficients (castCoefficients p inverse))
    (fromCoefficients (castCoefficients p quotient)) x y
    polynomial modulusRoot curve

/-- The source may feed a norm already reduced by its polynomial quotient.
    Its value at every torsion root is still the unreduced integer-array norm. -/
theorem reduced_integer_pair_nonzero_at_root (p : Nat)
    [Fact (Nat.Prime p)] (hom : ZMod p →+* E)
    (modulus u v f reducedNorm inverse quotient : List Int) (x y : E)
    (normMeaning :
      fromCoefficients (castCoefficients p reducedNorm) =
        fromCoefficients (castCoefficients p (integerNorm p u v f)) %ₘ
          fromCoefficients (castCoefficients p modulus))
    (certificate : multiplyIntegerLoops p reducedNorm inverse =
      sourceIntegerAdd p (multiplyIntegerLoops p modulus quotient) [1])
    (modulusRoot :
      (fromCoefficients (castCoefficients p modulus)).eval₂ hom x = 0)
    (curve : y ^ 2 =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    (fromCoefficients (castCoefficients p u)).eval₂ hom x +
      (fromCoefficients (castCoefficients p v)).eval₂ hom x * y ≠ 0 := by
  have polynomial := integer_bezout_certificate p modulus
    reducedNorm inverse quotient certificate
  have normArrayNonzero := bezout_inverse_excludes_zero hom
    (fromCoefficients (castCoefficients p modulus))
    (fromCoefficients (castCoefficients p reducedNorm))
    (fromCoefficients (castCoefficients p inverse))
    (fromCoefficients (castCoefficients p quotient)) x
    polynomial modulusRoot
  have normNonzero :
      (fromCoefficients (castCoefficients p (integerNorm p u v f))).eval₂ hom x ≠ 0 := by
    intro zeroNorm
    apply normArrayNonzero
    rw [normMeaning, eval₂_remainder_at_root hom _ _ x modulusRoot]
    exact zeroNorm
  intro pairZero
  have productZero :
      ((fromCoefficients (castCoefficients p u)).eval₂ hom x +
        (fromCoefficients (castCoefficients p v)).eval₂ hom x * y) *
        ((fromCoefficients (castCoefficients p u)).eval₂ hom x -
          (fromCoefficients (castCoefficients p v)).eval₂ hom x * y) = 0 := by
    rw [pairZero, zero_mul]
  rw [norm_evaluation _ _ _ _ curve] at productZero
  apply normNonzero
  rw [integerNorm_correct]
  simp only [Polynomial.eval₂_sub, Polynomial.eval₂_mul, Polynomial.eval₂_pow]
  exact productZero

/-- A successful Python inverse certificate for the actual nested norm
    excludes zero at every root of the normalized torsion modulus. -/
theorem python_reduced_pair_nonzero_at_root (p : Nat)
    [Fact (Nat.Prime p)] (hom : ZMod p →+* E)
    (initial u v f inverse quotient : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (certificate : multiplyIntegerLoops p
        (pythonReducedNorm p initial lead inverseLead u v f) inverse =
      sourceIntegerAdd p
        (multiplyIntegerLoops p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)
          quotient) [1])
    (modulusRoot :
      (fromCoefficients (castCoefficients p
        (normalizeIntegerCoefficients p
          (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y ^ 2 =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    (fromCoefficients (castCoefficients p u)).eval₂ hom x +
      (fromCoefficients (castCoefficients p v)).eval₂ hom x * y ≠ 0 := by
  exact reduced_integer_pair_nonzero_at_root p hom _ u v f _
    inverse quotient x y
    (pythonReducedNorm_correct p initial u v f lead inverseLead inverseLaw)
    certificate modulusRoot curve

/-- The same norm/certificate implication for the C# reduction route. -/
theorem csharp_reduced_pair_nonzero_at_root (p : Nat)
    [Fact (Nat.Prime p)] (hom : ZMod p →+* E)
    (initial u v f inverse quotient : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (certificate : multiplyIntegerLoops p
        (csharpReducedNorm p initial lead inverseLead u v f) inverse =
      sourceIntegerAdd p
        (multiplyIntegerLoops p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)
          quotient) [1])
    (modulusRoot :
      (fromCoefficients (castCoefficients p
        (normalizeIntegerCoefficients p
          (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y ^ 2 =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    (fromCoefficients (castCoefficients p u)).eval₂ hom x +
      (fromCoefficients (castCoefficients p v)).eval₂ hom x * y ≠ 0 := by
  exact reduced_integer_pair_nonzero_at_root p hom _ u v f _
    inverse quotient x y
    (csharpReducedNorm_correct p initial u v f lead inverseLead inverseLaw)
    certificate modulusRoot curve

/-- A Python-style integer reduction leaves evaluation unchanged at every
    root of its normalized torsion modulus. -/
theorem pythonTorsionReduce_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial input : List Int)
    (lead inverseLead : Int) (x : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p
      (pythonTorsionReduce p initial lead inverseLead input))).eval₂ hom x =
      (fromCoefficients (castCoefficients p input)).eval₂ hom x := by
  rw [pythonTorsionReduce_correct p initial input lead inverseLead inverseLaw]
  exact eval₂_remainder_at_root hom _ _ x root

theorem csharpTorsionReduce_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial input : List Int)
    (lead inverseLead : Int) (x : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p
      (csharpTorsionReduce p initial lead inverseLead input))).eval₂ hom x =
      (fromCoefficients (castCoefficients p input)).eval₂ hom x := by
  rw [csharpTorsionReduce_correct p initial input lead inverseLead inverseLaw]
  exact eval₂_remainder_at_root hom _ _ x root

/-- The actual nested `PAdd`/`PMul` schedule of both hosts, parameterized by
    their slightly different polynomial reduction routines. -/
def integerPairMulWith (p : Nat) (reduce : List Int → List Int)
    (f : List Int) (left right : Pair (List Int)) : Pair (List Int) :=
  let mul := fun a b => reduce (multiplyIntegerLoops p a b)
  let add := fun a b => reduce (sourceIntegerAdd p a b)
  ⟨add (mul left.constant right.constant)
      (mul (mul left.timesY right.timesY) f),
    add (mul left.constant right.timesY)
      (mul left.timesY right.constant)⟩

noncomputable def integerPairAt (p : Nat) (hom : ZMod p →+* E)
    (x y : E) (value : Pair (List Int)) : E :=
  (fromCoefficients (castCoefficients p value.constant)).eval₂ hom x +
    (fromCoefficients (castCoefficients p value.timesY)).eval₂ hom x * y

/-- One source-shaped quadratic-ring multiplication denotes actual
    multiplication at any curve point where the reducer preserves evaluation. -/
theorem integerPairMulWith_at_root (p : Nat) (hom : ZMod p →+* E)
    (x y : E) (reduce : List Int → List Int) (f : List Int)
    (left right : Pair (List Int))
    (reduceMeaning : ∀ values,
      (fromCoefficients (castCoefficients p (reduce values))).eval₂ hom x =
        (fromCoefficients (castCoefficients p values)).eval₂ hom x)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y (integerPairMulWith p reduce f left right) =
      integerPairAt p hom x y left * integerPairAt p hom x y right := by
  let denote (values : List Int) :=
    (fromCoefficients (castCoefficients p values)).eval₂ hom x
  let mul := fun a b => reduce (multiplyIntegerLoops p a b)
  let add := fun a b => reduce (sourceIntegerAdd p a b)
  have mulMeaning (a b : List Int) :
      denote (mul a b) = denote a * denote b := by
    simp only [mul, denote, reduceMeaning, multiplyIntegerLoops_correct,
      Polynomial.eval₂_mul]
  have addMeaning (a b : List Int) :
      denote (add a b) = denote a + denote b := by
    simp only [add, denote, reduceMeaning, sourceIntegerAdd_correct,
      Polynomial.eval₂_add]
  simp only [integerPairMulWith, integerPairAt]
  change denote (add (mul left.constant right.constant)
      (mul (mul left.timesY right.timesY) f)) +
    denote (add (mul left.constant right.timesY)
      (mul left.timesY right.constant)) * y = _
  rw [addMeaning, addMeaning, mulMeaning, mulMeaning, mulMeaning,
    mulMeaning, mulMeaning]
  change _ = (denote left.constant + denote left.timesY * y) *
    (denote right.constant + denote right.timesY * y)
  change y * y = denote f at curve
  rw [← curve]
  ring

def pythonIntegerPairMul (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (f : List Int)
    (left right : Pair (List Int)) : Pair (List Int) :=
  integerPairMulWith p
    (pythonTorsionReduce p initial lead inverseLead) f left right

def csharpIntegerPairMul (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (f : List Int)
    (left right : Pair (List Int)) : Pair (List Int) :=
  integerPairMulWith p
    (csharpTorsionReduce p initial lead inverseLead) f left right

theorem pythonIntegerPairMul_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (left right : Pair (List Int))
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
        (pythonIntegerPairMul p initial lead inverseLead f left right) =
      integerPairAt p hom x y left * integerPairAt p hom x y right := by
  exact integerPairMulWith_at_root p hom x y _ f left right
    (fun values => pythonTorsionReduce_at_root p hom initial values
      lead inverseLead x inverseLaw root) curve

theorem csharpIntegerPairMul_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (left right : Pair (List Int))
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
        (csharpIntegerPairMul p initial lead inverseLead f left right) =
      integerPairAt p hom x y left * integerPairAt p hom x y right := by
  exact integerPairMulWith_at_root p hom x y _ f left right
    (fun values => csharpTorsionReduce_at_root p hom initial values
      lead inverseLead x inverseLaw root) curve

/-- The source loop's accumulator, conditional multiply, squaring, and
    exponent shift, over either host's pair multiplication. -/
def integerPairBinaryPowerLoop
    (multiply : Pair (List Int) → Pair (List Int) → Pair (List Int))
    (exponent : Nat) (acc base : Pair (List Int)) : Pair (List Int) :=
  if zero : exponent = 0 then acc
  else
    let nextAcc := if exponent % 2 = 1 then multiply acc base else acc
    integerPairBinaryPowerLoop multiply (exponent / 2)
      nextAcc (multiply base base)
termination_by exponent
decreasing_by
  exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem integerPairBinaryPowerLoop_at_root
    (p : Nat) (hom : ZMod p →+* E) (x y : E)
    (multiply : Pair (List Int) → Pair (List Int) → Pair (List Int))
    (multiplyMeaning : ∀ left right,
      integerPairAt p hom x y (multiply left right) =
        integerPairAt p hom x y left * integerPairAt p hom x y right)
    (exponent : Nat) (acc base : Pair (List Int)) :
    integerPairAt p hom x y
        (integerPairBinaryPowerLoop multiply exponent acc base) =
      integerPairAt p hom x y acc *
        (integerPairAt p hom x y base) ^ exponent := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h n ih =>
      by_cases zero : n = 0
      · subst n
        simp [integerPairBinaryPowerLoop]
      · have smaller : n / 2 < n :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        rw [integerPairBinaryPowerLoop, dite_eq_right zero]
        rw [ih (n / 2) smaller]
        rw [multiplyMeaning]
        by_cases odd : n % 2 = 1
        · rw [ite_eq_left odd, multiplyMeaning]
          have exponentSplit : n = 2 * (n / 2) + 1 := by omega
          calc
            integerPairAt p hom x y acc * integerPairAt p hom x y base *
                (integerPairAt p hom x y base *
                  integerPairAt p hom x y base) ^ (n / 2) =
                integerPairAt p hom x y acc *
                  integerPairAt p hom x y base ^ (2 * (n / 2) + 1) := by
              rw [← pow_two, ← pow_mul, pow_add, pow_one]
              ring
            _ = integerPairAt p hom x y acc *
                integerPairAt p hom x y base ^ n := by rw [← exponentSplit]
        · rw [ite_eq_right odd]
          have exponentSplit : n = 2 * (n / 2) := by omega
          calc
            integerPairAt p hom x y acc *
                (integerPairAt p hom x y base *
                  integerPairAt p hom x y base) ^ (n / 2) =
                integerPairAt p hom x y acc *
                  integerPairAt p hom x y base ^ (2 * (n / 2)) := by
              rw [← pow_two, ← pow_mul]
            _ = integerPairAt p hom x y acc *
                integerPairAt p hom x y base ^ n := by rw [← exponentSplit]

def integerPairOne : Pair (List Int) := ⟨[1], []⟩

theorem integerPairOne_at_root (p : Nat) (hom : ZMod p →+* E)
    (x y : E) : integerPairAt p hom x y integerPairOne = 1 := by
  simp [integerPairAt, integerPairOne, castCoefficients,
    fromCoefficients_cons, fromCoefficients_empty]

def pythonIntegerPairPower (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (f : List Int)
    (value : Pair (List Int)) (exponent : Nat) : Pair (List Int) :=
  integerPairBinaryPowerLoop
    (pythonIntegerPairMul p initial lead inverseLead f)
    exponent integerPairOne value

def csharpIntegerPairPower (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (f : List Int)
    (value : Pair (List Int)) (exponent : Nat) : Pair (List Int) :=
  integerPairBinaryPowerLoop
    (csharpIntegerPairMul p initial lead inverseLead f)
    exponent integerPairOne value

theorem pythonIntegerPairPower_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (value : Pair (List Int)) (exponent : Nat)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
      (pythonIntegerPairPower p initial lead inverseLead f value exponent) =
        (integerPairAt p hom x y value) ^ exponent := by
  rw [pythonIntegerPairPower,
    integerPairBinaryPowerLoop_at_root p hom x y _
      (fun left right => pythonIntegerPairMul_at_root p hom initial f
        lead inverseLead x y left right inverseLaw root curve),
    integerPairOne_at_root, _root_.one_mul]

theorem csharpIntegerPairPower_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (value : Pair (List Int)) (exponent : Nat)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
      (csharpIntegerPairPower p initial lead inverseLead f value exponent) =
        (integerPairAt p hom x y value) ^ exponent := by
  rw [csharpIntegerPairPower,
    integerPairBinaryPowerLoop_at_root p hom x y _
      (fun left right => csharpIntegerPairMul_at_root p hom initial f
        lead inverseLead x y left right inverseLaw root curve),
    integerPairOne_at_root, _root_.one_mul]

def integerXSymbol : Pair (List Int) := ⟨[0, 1], []⟩
def integerYSymbol : Pair (List Int) := ⟨[], [1]⟩

theorem integerXSymbol_at_root (p : Nat) (hom : ZMod p →+* E)
    (x y : E) : integerPairAt p hom x y integerXSymbol = x := by
  simp [integerPairAt, integerXSymbol, castCoefficients,
    fromCoefficients_cons, fromCoefficients_empty]

theorem integerYSymbol_at_root (p : Nat) (hom : ZMod p →+* E)
    (x y : E) : integerPairAt p hom x y integerYSymbol = y := by
  simp [integerPairAt, integerYSymbol, castCoefficients,
    fromCoefficients_cons, fromCoefficients_empty]

/-- The Python host reduces its `X` constant at ring construction. -/
def pythonIntegerX (p : Nat) (initial : List Int)
    (lead inverseLead : Int) : Pair (List Int) :=
  ⟨pythonTorsionReduce p initial lead inverseLead [0, 1], []⟩

def csharpIntegerX (p : Nat) (initial : List Int)
    (lead inverseLead : Int) : Pair (List Int) :=
  ⟨csharpTorsionReduce p initial lead inverseLead [0, 1], []⟩

theorem pythonIntegerX_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0) :
    integerPairAt p hom x y
      (pythonIntegerX p initial lead inverseLead) = x := by
  rw [pythonIntegerX]
  change (fromCoefficients (castCoefficients p
      (pythonTorsionReduce p initial lead inverseLead [0, 1]))).eval₂ hom x +
    (fromCoefficients (castCoefficients p ([] : List Int))).eval₂ hom x * y = x
  rw [pythonTorsionReduce_at_root p hom initial [0, 1]
    lead inverseLead x inverseLaw root]
  exact integerXSymbol_at_root p hom x y

theorem csharpIntegerX_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0) :
    integerPairAt p hom x y
      (csharpIntegerX p initial lead inverseLead) = x := by
  rw [csharpIntegerX]
  change (fromCoefficients (castCoefficients p
      (csharpTorsionReduce p initial lead inverseLead [0, 1]))).eval₂ hom x +
    (fromCoefficients (castCoefficients p ([] : List Int))).eval₂ hom x * y = x
  rw [csharpTorsionReduce_at_root p hom initial [0, 1]
    lead inverseLead x inverseLaw root]
  exact integerXSymbol_at_root p hom x y

theorem pythonIntegerFrobeniusCoordinates (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
        (pythonIntegerPairPower p initial lead inverseLead f
          (pythonIntegerX p initial lead inverseLead) p) = x ^ p ∧
      integerPairAt p hom x y
        (pythonIntegerPairPower p initial lead inverseLead f
          integerYSymbol p) = y ^ p := by
  constructor
  · rw [pythonIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve,
      pythonIntegerX_at_root p hom initial lead inverseLead x y inverseLaw root]
  · rw [pythonIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve, integerYSymbol_at_root]

theorem csharpIntegerFrobeniusCoordinates (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
        (csharpIntegerPairPower p initial lead inverseLead f
          (csharpIntegerX p initial lead inverseLead) p) = x ^ p ∧
      integerPairAt p hom x y
        (csharpIntegerPairPower p initial lead inverseLead f
          integerYSymbol p) = y ^ p := by
  constructor
  · rw [csharpIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve,
      csharpIntegerX_at_root p hom initial lead inverseLead x y inverseLaw root]
  · rw [csharpIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve, integerYSymbol_at_root]

/-- The second application in the Python trace path denotes `pi^2`. -/
theorem pythonIntegerFrobeniusTwiceCoordinates (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
        (pythonIntegerPairPower p initial lead inverseLead f
          (pythonIntegerPairPower p initial lead inverseLead f
            (pythonIntegerX p initial lead inverseLead) p) p) =
        (x ^ p) ^ p ∧
      integerPairAt p hom x y
        (pythonIntegerPairPower p initial lead inverseLead f
          (pythonIntegerPairPower p initial lead inverseLead f
            integerYSymbol p) p) =
        (y ^ p) ^ p := by
  have first := pythonIntegerFrobeniusCoordinates p hom initial f
    lead inverseLead x y inverseLaw root curve
  constructor
  · rw [pythonIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve, first.1]
  · rw [pythonIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve, first.2]

/-- The same second-power bridge for C#'s input-trimming reduction route. -/
theorem csharpIntegerFrobeniusTwiceCoordinates (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial f : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    integerPairAt p hom x y
        (csharpIntegerPairPower p initial lead inverseLead f
          (csharpIntegerPairPower p initial lead inverseLead f
            (csharpIntegerX p initial lead inverseLead) p) p) =
        (x ^ p) ^ p ∧
      integerPairAt p hom x y
        (csharpIntegerPairPower p initial lead inverseLead f
          (csharpIntegerPairPower p initial lead inverseLead f
            integerYSymbol p) p) =
        (y ^ p) ^ p := by
  have first := csharpIntegerFrobeniusCoordinates p hom initial f
    lead inverseLead x y inverseLaw root curve
  constructor
  · rw [csharpIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve, first.1]
  · rw [csharpIntegerPairPower_at_root p hom initial f lead inverseLead
      x y _ p inverseLaw root curve, first.2]

/-- A quadratic child keeps both coordinates but reduces each against its
    new polynomial factor. -/
def integerQuadraticProject (reduce : List Int → List Int)
    (value : Pair (List Int)) : Pair (List Int) :=
  ⟨reduce value.constant, reduce value.timesY⟩

theorem integerQuadraticProject_at_root
    (p : Nat) (hom : ZMod p →+* E) (x y : E)
    (reduce : List Int → List Int) (value : Pair (List Int))
    (reduceMeaning : ∀ values,
      (fromCoefficients (castCoefficients p (reduce values))).eval₂ hom x =
        (fromCoefficients (castCoefficients p values)).eval₂ hom x) :
    integerPairAt p hom x y (integerQuadraticProject reduce value) =
      integerPairAt p hom x y value := by
  simp only [integerPairAt, integerQuadraticProject, reduceMeaning]

/-- In a linear child, `y` is represented by a polynomial root. The host
    first reduces both pair cells, multiplies by the stored root, adds, and
    returns a constant-only pair. -/
def integerLinearProjectWith (p : Nat)
    (reduce : List Int → List Int) (yRoot : List Int)
    (value : Pair (List Int)) : Pair (List Int) :=
  ⟨reduce (sourceIntegerAdd p (reduce value.constant)
      (reduce (multiplyIntegerLoops p
        (reduce value.timesY) (reduce yRoot)))), []⟩

theorem integerLinearProjectWith_at_root
    (p : Nat) (hom : ZMod p →+* E) (x y : E)
    (reduce : List Int → List Int) (yRoot : List Int)
    (value : Pair (List Int))
    (reduceMeaning : ∀ values,
      (fromCoefficients (castCoefficients p (reduce values))).eval₂ hom x =
        (fromCoefficients (castCoefficients p values)).eval₂ hom x)
    (rootMeaning :
      (fromCoefficients (castCoefficients p yRoot)).eval₂ hom x = y) :
    integerPairAt p hom x y
        (integerLinearProjectWith p reduce yRoot value) =
      integerPairAt p hom x y value := by
  let denote (values : List Int) :=
    (fromCoefficients (castCoefficients p values)).eval₂ hom x
  change denote (reduce (sourceIntegerAdd p (reduce value.constant)
      (reduce (multiplyIntegerLoops p
        (reduce value.timesY) (reduce yRoot))))) +
    denote ([] : List Int) * y =
      denote value.constant + denote value.timesY * y
  have empty : denote ([] : List Int) = 0 := by
    simp [denote, castCoefficients, fromCoefficients_empty]
  rw [empty, zero_mul, add_zero]
  have rootEq :
      (fromCoefficients (castCoefficients p yRoot)).eval₂ hom x = y :=
    rootMeaning
  simp only [denote, reduceMeaning, sourceIntegerAdd_correct,
    multiplyIntegerLoops_correct, Polynomial.eval₂_add,
    Polynomial.eval₂_mul]
  rw [rootEq]

/-- The constructor's checked equality `root * root = f` makes the stored
    linear sign a genuine curve point at every root of the factor. -/
theorem integerLinearRoot_curve
    (p : Nat) (hom : ZMod p →+* E) (x y : E)
    (reduce : List Int → List Int) (yRoot f : List Int)
    (reduceMeaning : ∀ values,
      (fromCoefficients (castCoefficients p (reduce values))).eval₂ hom x =
        (fromCoefficients (castCoefficients p values)).eval₂ hom x)
    (rootMeaning :
      (fromCoefficients (castCoefficients p yRoot)).eval₂ hom x = y)
    (squareCertificate :
      reduce (multiplyIntegerLoops p yRoot yRoot) = reduce f) :
    y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x := by
  have evaluated := congrArg
    (fun values : List Int =>
      (fromCoefficients (castCoefficients p values)).eval₂ hom x)
    squareCertificate
  rw [reduceMeaning, reduceMeaning, multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul, rootMeaning] at evaluated
  exact evaluated

def pythonIntegerLinearProject (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (yRoot : List Int)
    (value : Pair (List Int)) : Pair (List Int) :=
  integerLinearProjectWith p
    (pythonTorsionReduce p initial lead inverseLead) yRoot value

def csharpIntegerLinearProject (p : Nat) (initial : List Int)
    (lead inverseLead : Int) (yRoot : List Int)
    (value : Pair (List Int)) : Pair (List Int) :=
  integerLinearProjectWith p
    (csharpTorsionReduce p initial lead inverseLead) yRoot value

theorem pythonIntegerLinearProject_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial yRoot : List Int)
    (lead inverseLead : Int) (x y : E)
    (value : Pair (List Int))
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (rootMeaning :
      (fromCoefficients (castCoefficients p yRoot)).eval₂ hom x = y) :
    integerPairAt p hom x y
      (pythonIntegerLinearProject p initial lead inverseLead yRoot value) =
        integerPairAt p hom x y value := by
  exact integerLinearProjectWith_at_root p hom x y _ yRoot value
    (fun values => pythonTorsionReduce_at_root p hom initial values
      lead inverseLead x inverseLaw root) rootMeaning

theorem csharpIntegerLinearProject_at_root (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial yRoot : List Int)
    (lead inverseLead : Int) (x y : E)
    (value : Pair (List Int))
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (rootMeaning :
      (fromCoefficients (castCoefficients p yRoot)).eval₂ hom x = y) :
    integerPairAt p hom x y
      (csharpIntegerLinearProject p initial lead inverseLead yRoot value) =
        integerPairAt p hom x y value := by
  exact integerLinearProjectWith_at_root p hom x y _ yRoot value
    (fun values => csharpTorsionReduce_at_root p hom initial values
      lead inverseLead x inverseLaw root) rootMeaning

theorem pythonIntegerLinearRoot_curve (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial yRoot f : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (rootMeaning :
      (fromCoefficients (castCoefficients p yRoot)).eval₂ hom x = y)
    (squareCertificate :
      pythonTorsionReduce p initial lead inverseLead
        (multiplyIntegerLoops p yRoot yRoot) =
      pythonTorsionReduce p initial lead inverseLead f) :
    y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x := by
  exact integerLinearRoot_curve p hom x y _ yRoot f
    (fun values => pythonTorsionReduce_at_root p hom initial values
      lead inverseLead x inverseLaw root)
    rootMeaning squareCertificate

theorem csharpIntegerLinearRoot_curve (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* E) (initial yRoot f : List Int)
    (lead inverseLead : Int) (x y : E)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (root : (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p
        (initial ++ [lead]) inverseLead))).eval₂ hom x = 0)
    (rootMeaning :
      (fromCoefficients (castCoefficients p yRoot)).eval₂ hom x = y)
    (squareCertificate :
      csharpTorsionReduce p initial lead inverseLead
        (multiplyIntegerLoops p yRoot yRoot) =
      csharpTorsionReduce p initial lead inverseLead f) :
    y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x := by
  exact integerLinearRoot_curve p hom x y _ yRoot f
    (fun values => csharpTorsionReduce_at_root p hom initial values
      lead inverseLead x inverseLaw root)
    rootMeaning squareCertificate

/-- The literal extended-Euclid success path proves the branch certificate
    consumed by the source-shaped Jacobian loop. The inverse routine divides
    the reduced norm times its candidate inverse by the current modulus and
    accepts only remainder `[1]`; no theorem about an unverified library
    inverse is required. -/
theorem checkedValue_of_source_inverse_success (p : Nat)
    [Fact (Nat.Prime p)]
    (psi f : Polynomial (ZMod p))
    (value : Pair (Polynomial (ZMod p)))
    (initial reducedNorm inverse : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (modulusMeaning :
      fromCoefficients (castCoefficients p (initial ++ [lead])) = psi)
    (normMeaning : fromCoefficients (castCoefficients p reducedNorm) =
      (value.constant ^ 2 - value.timesY ^ 2 * f) %ₘ psi)
    (remainderOne :
      (sourceDivisionResult p initial
        (multiplyIntegerLoops p reducedNorm inverse)
        lead inverseLead inverseLaw).2 = [1]) :
    SchoofPairProjective.CheckedValue psi f value := by
  have certificate := sourceDivisionResult_inverse_certificate p initial
    reducedNorm inverse lead inverseLead inverseLaw remainderOne
  rw [modulusMeaning] at certificate
  exact SchoofPairProjective.checkedValue_of_reduced_norm_inverse
    psi f value (fromCoefficients (castCoefficients p reducedNorm))
    (fromCoefficients (castCoefficients p inverse))
    (fromCoefficients (castCoefficients p
      (sourceDivisionResult p initial
        (multiplyIntegerLoops p reducedNorm inverse)
        lead inverseLead inverseLaw).1))
    normMeaning certificate

/-- Python's reduced norm followed by the source-shaped inverse's
    remainder-one check certifies its literal pair zero test. The current
    torsion modulus is monic, so the source divisor has leading cell one. -/
theorem pythonCheckedValue_of_inverse_success (p : Nat)
    [Fact (Nat.Prime p)]
    (initial u v f inverse : List Int)
    (remainderOne :
      (sourceDivisionResult p initial
        (multiplyIntegerLoops p
          (pythonReducedNorm p initial 1 1 u v f) inverse)
        1 1 (by simp)).2 = [1]) :
    SchoofPairProjective.CheckedValue
      (fromCoefficients (castCoefficients p (initial ++ [1])))
      (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p u),
        fromCoefficients (castCoefficients p v)⟩ := by
  have inverseLaw : ((1 : Int) : ZMod p) * ((1 : Int) : ZMod p) = 1 := by simp
  have normMeaning :
      fromCoefficients (castCoefficients p
        (pythonReducedNorm p initial 1 1 u v f)) =
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) := by
    simpa [integerNorm_correct, normalized_polynomial_is_scaled] using
      (pythonReducedNorm_correct p initial u v f 1 1 inverseLaw)
  exact checkedValue_of_source_inverse_success p
    (fromCoefficients (castCoefficients p (initial ++ [1])))
    (fromCoefficients (castCoefficients p f))
    ⟨fromCoefficients (castCoefficients p u),
      fromCoefficients (castCoefficients p v)⟩
    initial (pythonReducedNorm p initial 1 1 u v f) inverse
    1 1 inverseLaw rfl normMeaning remainderOne

/-- The C# reducer uses a different source path, but its own proved norm
    invariant and the same checked inverse division yield the same branch
    certificate. -/
theorem csharpCheckedValue_of_inverse_success (p : Nat)
    [Fact (Nat.Prime p)]
    (initial u v f inverse : List Int)
    (remainderOne :
      (sourceDivisionResult p initial
        (multiplyIntegerLoops p
          (csharpReducedNorm p initial 1 1 u v f) inverse)
        1 1 (by simp)).2 = [1]) :
    SchoofPairProjective.CheckedValue
      (fromCoefficients (castCoefficients p (initial ++ [1])))
      (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p u),
        fromCoefficients (castCoefficients p v)⟩ := by
  have inverseLaw : ((1 : Int) : ZMod p) * ((1 : Int) : ZMod p) = 1 := by simp
  have normMeaning :
      fromCoefficients (castCoefficients p
        (csharpReducedNorm p initial 1 1 u v f)) =
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) := by
    simpa [integerNorm_correct, normalized_polynomial_is_scaled] using
      (csharpReducedNorm_correct p initial u v f 1 1 inverseLaw)
  exact checkedValue_of_source_inverse_success p
    (fromCoefficients (castCoefficients p (initial ++ [1])))
    (fromCoefficients (castCoefficients p f))
    ⟨fromCoefficients (castCoefficients p u),
      fromCoefficients (castCoefficients p v)⟩
    initial (csharpReducedNorm p initial 1 1 u v f) inverse
    1 1 inverseLaw rfl normMeaning remainderOne

/-- The low-first array emitted by Python's `polys.mul(polys.neg(u), inverse)`
    in the signed-root branch. -/
def pythonSignedRoot (p : Nat) (initial u inverse : List Int) : List Int :=
  pythonTorsionReduce p initial 1 1
    (multiplyIntegerLoops p (sourceIntegerNeg p u) inverse)

/-- C# uses its own input-normalizing quotient reducer for `PMul`. -/
def csharpSignedRoot (p : Nat) (initial u inverse : List Int) : List Int :=
  csharpTorsionReduce p initial 1 1
    (multiplyIntegerLoops p (sourceIntegerNeg p u) inverse)

theorem pythonSignedRoot_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial u inverse : List Int) :
    fromCoefficients (castCoefficients p
      (pythonSignedRoot p initial u inverse)) =
      ((-fromCoefficients (castCoefficients p u)) *
        fromCoefficients (castCoefficients p inverse)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) := by
  rw [pythonSignedRoot,
    pythonTorsionReduce_correct p initial _ 1 1 (by simp),
    multiplyIntegerLoops_correct, sourceIntegerNeg_correct]
  simp [normalized_polynomial_is_scaled]

theorem csharpSignedRoot_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial u inverse : List Int) :
    fromCoefficients (castCoefficients p
      (csharpSignedRoot p initial u inverse)) =
      ((-fromCoefficients (castCoefficients p u)) *
        fromCoefficients (castCoefficients p inverse)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) := by
  rw [csharpSignedRoot,
    csharpTorsionReduce_correct p initial _ 1 1 (by simp),
    multiplyIntegerLoops_correct, sourceIntegerNeg_correct]
  simp [normalized_polynomial_is_scaled]

/-- A completed integer-array Euclid trace ending in `[1]` certifies the
    hosts' unit decision at every torsion root, including extension roots. -/
theorem sourceGcdOne_excludes_shared_root (p : Nat)
    [Fact (Nat.Prime p)] {E : Type*} [Field E]
    (hom : ZMod p →+* E) (modulus norm : List Int)
    (trace : SourceGcdTrace p norm modulus [1]) (x : E)
    (modulusRoot :
      (fromCoefficients (castCoefficients p modulus)).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p norm)).eval₂ hom x ≠ 0 := by
  have coprime :
      EuclideanDomain.gcd
        (fromCoefficients (castCoefficients p modulus))
        (fromCoefficients (castCoefficients p norm)) = 1 := by
    simpa [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty] using trace.gcd_correct p
  exact gcd_one_excludes_shared_root hom _ _ x coprime modulusRoot

/-- When the branch norm does vanish at a torsion root, the completed
    source-shaped gcd trace places that root in the factor it returned. -/
theorem sourceGcdFactor_contains_shared_root (p : Nat)
    [Fact (Nat.Prime p)] {E : Type*} [Field E]
    (hom : ZMod p →+* E) (modulus norm factor : List Int)
    (trace : SourceGcdTrace p norm modulus factor) (x : E)
    (modulusRoot :
      (fromCoefficients (castCoefficients p modulus)).eval₂ hom x = 0)
    (normRoot :
      (fromCoefficients (castCoefficients p norm)).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p factor)).eval₂ hom x = 0 := by
  rw [← trace.gcd_correct p]
  exact Polynomial.eval₂_gcd_eq_zero modulusRoot normRoot

/-- The total integer-array Euclid route returns a factor containing every
    shared torsion root, including when its mathematical gcd is zero. -/
theorem sourceMonicGcd_contains_shared_root (p : Nat)
    [Fact (Nat.Prime p)] {E : Type*} [Field E]
    (hom : ZMod p →+* E) (modulus norm : List Int) (x : E)
    (modulusRoot :
      (fromCoefficients (castCoefficients p modulus)).eval₂ hom x = 0)
    (normRoot :
      (fromCoefficients (castCoefficients p norm)).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p
      (sourceMonicGcd p norm modulus))).eval₂ hom x = 0 := by
  have gcdRoot := Polynomial.eval₂_gcd_eq_zero modulusRoot normRoot
  rcases sourceMonicGcd_spec p norm modulus with
    ⟨outputZero, _⟩ | ⟨_, scalar, _, outputEq⟩
  · rw [outputZero]
    simp
  · rw [outputEq, Polynomial.eval₂_mul, gcdRoot]
    simp

/-- An actual `[1]` return from the total source-shaped gcd loop rules out
    a shared norm root; this is the runtime unit-branch decision. -/
theorem sourceMonicGcd_one_excludes_shared_root (p : Nat)
    [Fact (Nat.Prime p)] {E : Type*} [Field E]
    (hom : ZMod p →+* E) (modulus norm : List Int) (x : E)
    (outputOne : sourceMonicGcd p norm modulus = [1])
    (modulusRoot :
      (fromCoefficients (castCoefficients p modulus)).eval₂ hom x = 0) :
    (fromCoefficients (castCoefficients p norm)).eval₂ hom x ≠ 0 := by
  intro normRoot
  have outputRoot := sourceMonicGcd_contains_shared_root p hom modulus norm
    x modulusRoot normRoot
  rw [outputOne] at outputRoot
  simp [castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty] at outputRoot

/-- A whole-modulus y-gcd after a zero norm cannot produce a nonzero reduced nilpotent pair. -/
theorem zero_norm_whole_y_forces_zero_pair (p : Nat)
    [Fact (Nat.Prime p)]
    (parent u v f norm : List Int)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentMonic : (fromCoefficients (castCoefficients p parent)).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p parent)))
    (uShort : u.length < parent.length)
    (vShort : v.length < parent.length)
    (normMeaning : fromCoefficients (castCoefficients p norm) =
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p parent))
    (normZero : norm = [])
    (wholeY : sourceMonicGcd p v parent = parent) :
    u = [] ∧ v = [] := by
  have parentNonempty : parent ≠ [] := by
    intro empty
    apply parentMonic.ne_zero
    rw [empty]
    rfl
  have vEmpty := sourceMonicGcd_whole_forces_norm_empty p v parent
    parentCanonical vCanonical parentNonempty vShort wholeY
  have vPolyZero : fromCoefficients (castCoefficients p v) = 0 := by
    rw [vEmpty]
    rfl
  have normPolynomialZero :
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p parent) = 0 := by
    rw [normZero] at normMeaning
    simpa [castCoefficients, fromCoefficients_empty] using normMeaning.symm
  have parentDegree := normalizeFieldArray_natDegree p parent
    (by rw [parentCanonical]; exact parentNonempty)
  rw [parentCanonical] at parentDegree
  have uReduced := reduced_integer_array_degree p u (parent.length - 1)
    (by omega)
  have uReducedAtParent :
      fromCoefficients (castCoefficients p u) = 0 ∨
        (fromCoefficients (castCoefficients p u)).natDegree <
          (fromCoefficients (castCoefficients p parent)).natDegree := by
    rw [parentDegree]
    exact uReduced
  have pairZero := zero_norm_zero_y_implies_zero_pair
    (fromCoefficients (castCoefficients p parent))
    (fromCoefficients (castCoefficients p u))
    (fromCoefficients (castCoefficients p v))
    (fromCoefficients (castCoefficients p f))
    parentMonic parentSquarefree uReducedAtParent vPolyZero normPolynomialZero
  have uEmpty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p u).2 pairZero.1
  rw [uCanonical] at uEmpty
  exact ⟨uEmpty, vEmpty⟩

end Cryptopals.SchoofIntegerCertificate
