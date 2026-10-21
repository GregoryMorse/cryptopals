import SchoofNewtonQuotient
import SchoofKaratsuba

/-! Integer-array refinement for the accelerated Schoof quotient. The
    Karatsuba convolution is reduced to `ZMod p` only at the field boundary;
    its possibly short product is padded exactly as in the C# reducer. -/

namespace Cryptopals.SchoofNewtonInteger

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofKaratsuba
open Cryptopals.SchoofNewtonListBridge
open Cryptopals.SchoofNewtonQuotient

theorem cast_reverse (p : ℕ) (values : List ℤ) :
    castCoefficients p values.reverse = (castCoefficients p values).reverse := by
  induction values with
  | nil => rfl
  | cons head tail ih =>
      simp [List.reverse_cons, castCoefficients_append, castCoefficients, ih]

theorem cast_rtake (p : ℕ) (values : List ℤ) (width : ℕ) :
    castCoefficients p (values.rtake width) =
      (castCoefficients p values).rtake width := by
  rw [List.rtake_eq_reverse_take_reverse,
    List.rtake_eq_reverse_take_reverse, cast_reverse,
    castCoefficients_take, cast_reverse]

theorem cast_reversed_high (p : ℕ) (values : List ℤ) (width : ℕ) :
    castCoefficients p ((values.rtake width).reverse) =
      ((castCoefficients p values).rtake width).reverse := by
  rw [cast_reverse, cast_rtake]

theorem cast_replicate_zero (p width : ℕ) :
    castCoefficients p (List.replicate width (0 : ℤ)) =
      List.replicate width (0 : ZMod p) := by
  induction width with
  | zero => rfl
  | succ width ih =>
      rw [List.replicate_succ, List.replicate_succ, castCoefficients, ih]
      simp

theorem cast_paddedTake (p width : ℕ) (values : List ℤ) :
    castCoefficients p (paddedTake width values) =
      paddedTake width (castCoefficients p values) := by
  simp only [paddedTake, castCoefficients_append,
    castCoefficients_take, cast_replicate_zero,
    castCoefficients_length]

theorem cast_neg_map (p : ℕ) (values : List ℤ) :
    castCoefficients p (values.map (-·)) =
      (castCoefficients p values).map (-·) := by
  induction values with
  | nil => rfl
  | cons head tail ih =>
      simp [castCoefficients, ih]

/-- Integer-array Newton correction with the host's `% p` operation at
    the correction boundary and an explicit fixed-width result. -/
def integerNewtonCorrection (p : ℕ)
    (a inverse : List ℤ) (width : ℕ) : List ℤ :=
  let product := karatsuba (a.take width) inverse
  paddedTake width (addIntegerLists p [2] (product.map (-·)))

def integerNewtonStep (p : ℕ)
    (a inverse : List ℤ) (width : ℕ) : List ℤ :=
  paddedTake width
    (karatsuba inverse (integerNewtonCorrection p a inverse width))

theorem integerNewtonCorrection_denotation (p : ℕ) [Fact (Nat.Prime p)]
    (a inverse : List ℤ) (width : ℕ) :
    fromCoefficients (castCoefficients p
      (integerNewtonCorrection p a inverse width)) =
      Cryptopals.SchoofNewtonInverse.truncate width
        (2 - Cryptopals.SchoofNewtonInverse.truncate width
          (fromCoefficients (castCoefficients p a) *
            fromCoefficients (castCoefficients p inverse))) := by
  unfold integerNewtonCorrection
  rw [cast_paddedTake, fromCoefficients_paddedTake,
    cast_addIntegerLists, fromCoefficients_addCoefficientLists,
    cast_neg_map, Cryptopals.SchoofKaratsuba.fromCoefficients_neg,
    cast_karatsuba_correct, castCoefficients_take,
    take_eq_truncate]
  simp only [castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty, mul_zero, add_zero, Int.cast_ofNat,
    map_ofNat, sub_eq_add_neg]
  calc
    Cryptopals.SchoofNewtonInverse.truncate width
        (2 + -(Cryptopals.SchoofNewtonInverse.truncate width
            (fromCoefficients (castCoefficients p a)) *
          fromCoefficients (castCoefficients p inverse))) =
      Cryptopals.SchoofNewtonInverse.truncate width
        (2 - Cryptopals.SchoofNewtonInverse.truncate width
          (Cryptopals.SchoofNewtonInverse.truncate width
            (fromCoefficients (castCoefficients p a)) *
            fromCoefficients (castCoefficients p inverse))) := by
              change Cryptopals.SchoofNewtonInverse.truncate width
                  (2 - (Cryptopals.SchoofNewtonInverse.truncate width
                    (fromCoefficients (castCoefficients p a)) *
                    fromCoefficients (castCoefficients p inverse))) =
                Cryptopals.SchoofNewtonInverse.truncate width
                  (2 - Cryptopals.SchoofNewtonInverse.truncate width
                    (Cryptopals.SchoofNewtonInverse.truncate width
                      (fromCoefficients (castCoefficients p a)) *
                      fromCoefficients (castCoefficients p inverse)))
              exact (Cryptopals.SchoofNewtonInverse.truncate_sub_right
                width 2 _).symm
    _ = _ := by
      rw [Cryptopals.SchoofNewtonInverse.truncate_left_factor]
      simp only [sub_eq_add_neg]

theorem integerNewtonStep_denotation (p : ℕ) [Fact (Nat.Prime p)]
    (a inverse : List ℤ) (width : ℕ) :
    fromCoefficients (castCoefficients p (integerNewtonStep p a inverse width)) =
      Cryptopals.SchoofNewtonInverse.sourceUpdate
        (fromCoefficients (castCoefficients p a))
        (fromCoefficients (castCoefficients p inverse)) width := by
  unfold integerNewtonStep
  rw [cast_paddedTake, fromCoefficients_paddedTake,
    cast_karatsuba_correct, integerNewtonCorrection_denotation]
  unfold Cryptopals.SchoofNewtonInverse.sourceUpdate
  let correction :=
    2 - Cryptopals.SchoofNewtonInverse.truncate width
      (fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p inverse))
  change Cryptopals.SchoofNewtonInverse.truncate width
      (fromCoefficients (castCoefficients p inverse) *
        Cryptopals.SchoofNewtonInverse.truncate width correction) =
    Cryptopals.SchoofNewtonInverse.truncate width
      (fromCoefficients (castCoefficients p inverse) * correction)
  rw [_root_.mul_comm
      (fromCoefficients (castCoefficients p inverse))
      (Cryptopals.SchoofNewtonInverse.truncate width correction),
    Cryptopals.SchoofNewtonInverse.truncate_left_factor,
    _root_.mul_comm correction
      (fromCoefficients (castCoefficients p inverse))]

def integerNewtonIterate (p : ℕ) (a : List ℤ) (target : ℕ) :
    ℕ → (ℕ × List ℤ) → (ℕ × List ℤ)
  | 0, state => state
  | fuel + 1, state =>
      let next := min (2 * state.1) target
      integerNewtonIterate p a target fuel
        (next, integerNewtonStep p a state.2 next)

noncomputable def denoteIntegerNewtonState (p : ℕ)
    (state : ℕ × List ℤ) : ℕ × Polynomial (ZMod p) :=
  (state.1, fromCoefficients (castCoefficients p state.2))

theorem integerNewtonIterate_denotation
    (p : ℕ) [Fact (Nat.Prime p)]
    (a : List ℤ) (target fuel : ℕ) (state : ℕ × List ℤ) :
    denoteIntegerNewtonState p
      (integerNewtonIterate p a target fuel state) =
      Cryptopals.SchoofNewtonInverse.iterate
        (fromCoefficients (castCoefficients p a)) target fuel
        (denoteIntegerNewtonState p state) := by
  induction fuel generalizing state with
  | zero => rfl
  | succ fuel ih =>
      simp only [integerNewtonIterate,
        Cryptopals.SchoofNewtonInverse.iterate]
      rw [ih]
      simp [denoteIntegerNewtonState, integerNewtonStep_denotation]

theorem integerNewtonIterate_reciprocal
    (p : ℕ) [Fact (Nat.Prime p)]
    (a : List ℤ) (target : ℕ)
    (positive : 0 < target)
    (constantOne :
      (fromCoefficients (castCoefficients p a)).coeff 0 = 1) :
    X ^ target ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p
          (integerNewtonIterate p a target target (1, [1])).2) := by
  have denotation := congrArg Prod.snd
    (integerNewtonIterate_denotation p a target target (1, [1]))
  have initial : fromCoefficients (castCoefficients p ([1] : List ℤ)) = 1 := by
    simp [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  change fromCoefficients (castCoefficients p
      (integerNewtonIterate p a target target (1, [1])).2) =
    (Cryptopals.SchoofNewtonInverse.iterate
      (fromCoefficients (castCoefficients p a)) target target
      (1, fromCoefficients (castCoefficients p ([1] : List ℤ)))).2
    at denotation
  rw [initial] at denotation
  rw [denotation]
  exact Cryptopals.SchoofNewtonInverse.reciprocal_complete
    (fromCoefficients (castCoefficients p a)) target positive constantOne

/-- If an integer array is the normalized source polynomial, the exact
    integer Karatsuba product, low-prefix padding, and quotient reversal
    compute its remainder modulo a monic prime-field torsion polynomial. -/
theorem integer_fast_reduction_eq_remainder
    (p : ℕ) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p)) (values inverse : List ℤ)
    (width : ℕ) (positive : 0 < width) (monic : modulus.Monic)
    (sourceLength : values.length = modulus.natDegree + width)
    (inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p inverse)) :
    let reversedHigh := (values.rtake width).reverse
    let reversedProduct := karatsuba reversedHigh inverse
    let reversedQuotient := paddedTake width reversedProduct
    fromCoefficients (castCoefficients p values) -
      modulus * fromCoefficients
        (castCoefficients p reversedQuotient.reverse) =
      fromCoefficients (castCoefficients p values) %ₘ modulus := by
  let reversedHigh := (values.rtake width).reverse
  let reversedProduct := karatsuba reversedHigh inverse
  let reversedQuotient := paddedTake width reversedProduct
  have castHigh : castCoefficients p reversedHigh =
      ((castCoefficients p values).rtake width).reverse :=
    cast_reversed_high p values width
  have productCorrect :
      fromCoefficients (castCoefficients p reversedProduct) =
        fromCoefficients ((castCoefficients p values).rtake width).reverse *
          fromCoefficients (castCoefficients p inverse) := by
    simpa [reversedProduct, castHigh] using
      (cast_karatsuba_correct p reversedHigh inverse)
  have sourceLengthCast :
      (castCoefficients p values).length = modulus.natDegree + width := by
    rw [castCoefficients_length, sourceLength]
  have fieldResult := padded_list_fast_reduction_eq_remainder
    modulus (castCoefficients p values) (castCoefficients p inverse)
    (castCoefficients p reversedProduct) width positive monic
    sourceLengthCast productCorrect inverseCorrect
  change fromCoefficients (castCoefficients p values) -
      modulus * fromCoefficients
        (castCoefficients p reversedQuotient.reverse) =
      fromCoefficients (castCoefficients p values) %ₘ modulus
  have quotientCast : castCoefficients p reversedQuotient.reverse =
      (paddedTake width (castCoefficients p reversedProduct)).reverse := by
    rw [cast_reverse, cast_paddedTake]
  rw [quotientCast]
  exact fieldResult

/-- Once the cached integer inverse array denotes the proved Newton loop,
    its reciprocal postcondition follows from monicity; the accelerated
    integer-array reduction has no additional arithmetic premise. -/
theorem integer_fast_reduction_from_newton
    (p : ℕ) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p)) (values inverse : List ℤ)
    (width : ℕ) (positive : 0 < width) (monic : modulus.Monic)
    (sourceLength : values.length = modulus.natDegree + width)
    (inverseDenotation :
      fromCoefficients (castCoefficients p inverse) =
        (Cryptopals.SchoofNewtonInverse.iterate
          (modulus.reflect modulus.natDegree)
          width width (1, 1)).2) :
    let reversedHigh := (values.rtake width).reverse
    let reversedProduct := karatsuba reversedHigh inverse
    let reversedQuotient := paddedTake width reversedProduct
    fromCoefficients (castCoefficients p values) -
      modulus * fromCoefficients
        (castCoefficients p reversedQuotient.reverse) =
      fromCoefficients (castCoefficients p values) %ₘ modulus := by
  have constantOne :
      (modulus.reflect modulus.natDegree).coeff 0 = 1 := by
    rw [coeff_reflect, revAt_le (by omega : 0 ≤ modulus.natDegree),
      Nat.sub_zero]
    exact monic
  have inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p inverse) := by
    rw [inverseDenotation]
    exact Cryptopals.SchoofNewtonInverse.reciprocal_complete
      (modulus.reflect modulus.natDegree) width positive constantOne
  exact integer_fast_reduction_eq_remainder p modulus values inverse
    width positive monic sourceLength inverseCorrect

/-- Complete integer-array fast-reduction model: the monic modulus is
    reversed, its reciprocal is grown by the explicit integer Newton loop,
    and a Karatsuba high-slice product supplies the exact quotient. -/
theorem integer_newton_fast_reduction_eq_remainder
    (p : ℕ) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p))
    (modulusValues values : List ℤ) (width : ℕ)
    (positive : 0 < width) (monic : modulus.Monic)
    (modulusLength : modulusValues.length = modulus.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = modulus)
    (sourceLength : values.length = modulus.natDegree + width) :
    let reversedModulus := modulusValues.reverse
    let inverse :=
      (integerNewtonIterate p reversedModulus width width (1, [1])).2
    let reversedHigh := (values.rtake width).reverse
    let reversedProduct := karatsuba reversedHigh inverse
    let reversedQuotient := paddedTake width reversedProduct
    fromCoefficients (castCoefficients p values) -
      modulus * fromCoefficients
        (castCoefficients p reversedQuotient.reverse) =
      fromCoefficients (castCoefficients p values) %ₘ modulus := by
  let reversedModulus := modulusValues.reverse
  let inverse :=
    (integerNewtonIterate p reversedModulus width width (1, [1])).2
  have modulusNonempty : 0 < modulusValues.length := by omega
  have reversedDenotation :
      fromCoefficients (castCoefficients p reversedModulus) =
        modulus.reflect modulus.natDegree := by
    dsimp [reversedModulus]
    rw [cast_reverse,
      reverse_eq_reflect (castCoefficients p modulusValues)
        (by rw [castCoefficients_length]; exact modulusNonempty),
      castCoefficients_length, modulusLength,
      Nat.add_sub_cancel_right, modulusDenotation]
  have constantOne :
      (fromCoefficients (castCoefficients p reversedModulus)).coeff 0 = 1 := by
    rw [reversedDenotation, coeff_reflect,
      revAt_le (by omega : 0 ≤ modulus.natDegree), Nat.sub_zero]
    exact monic
  have inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p inverse) := by
    rw [← reversedDenotation]
    exact integerNewtonIterate_reciprocal p reversedModulus width
      positive constantOne
  exact integer_fast_reduction_eq_remainder p modulus values inverse
    width positive monic sourceLength inverseCorrect

end Cryptopals.SchoofNewtonInteger
