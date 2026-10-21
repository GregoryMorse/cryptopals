import SchoofSourceBinaryPower
import SchoofFrobeniusHalfPower
import SchoofIntegerProjective

/-! The hosts' actual polynomial-power/half-exponent preparation, including
projection onto a stored y sign. This covers the optimized source path,
rather than replacing it by a pair-ring power postcondition. -/
namespace Cryptopals.SchoofFrobeniusPreparation

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerProjective

def constant (values : List Int) : Coordinate := ⟨values, []⟩
def timesY (values : List Int) : Coordinate := ⟨[], values⟩

def polynomialMul (p : Nat) (reduce : List Int → List Int) (left right : List Int) : List Int :=
  reduce (multiplyIntegerLoops p left right)

def polynomialPower (p : Nat) (reduce : List Int → List Int)
    (value : List Int) (exponent : Nat) : List Int :=
  SchoofSourceBinaryPower.loop (polynomialMul p reduce) exponent [1] value

def project (p : Nat) (reduce : List Int → List Int)
    (yRoot : Option (List Int)) (value : Coordinate) : Coordinate :=
  match yRoot with
  | none => integerQuadraticProject reduce value
  | some root => integerLinearProjectWith p reduce root value

def storedY (reduce : List Int → List Int) (yRoot : Option (List Int)) : Coordinate :=
  match yRoot with
  | none => integerYSymbol
  | some root => constant (reduce root)

structure Inputs where
  point : SchoofProjective.Point Coordinate
  image : SchoofProjective.Point Coordinate
  second : SchoofProjective.Point Coordinate

def prepare (p characteristic : Nat) (reduce : List Int → List Int)
    (f : List Int) (yRoot : Option (List Int)) : Inputs :=
  let x := reduce [0, 1]
  let cubic := reduce f
  let xToP := polynomialPower p reduce x characteristic
  let xToPSquared := polynomialPower p reduce xToP characteristic
  let halfFactor := polynomialPower p reduce cubic ((characteristic - 1) / 2)
  let secondFactor := polynomialMul p reduce halfFactor
    (polynomialPower p reduce halfFactor characteristic)
  ⟨⟨constant x, storedY reduce yRoot, integerPairOne⟩,
    ⟨constant xToP, project p reduce yRoot (timesY halfFactor), integerPairOne⟩,
    ⟨constant xToPSquared, project p reduce yRoot (timesY secondFactor), integerPairOne⟩⟩

def curveA (reduce : List Int → List Int) (a : Int) : Coordinate := constant (reduce [a])

noncomputable abbrev polyAt (p : Nat) {K : Type*} [Field K]
    (hom : ZMod p →+* K) (x : K) (values : List Int) : K :=
  (fromCoefficients (castCoefficients p values)).eval₂ hom x

variable {K : Type*} [Field K]

theorem constant_meaning (p : Nat) (hom : ZMod p →+* K) (x y : K) (values : List Int) :
    integerPairAt p hom x y (constant values) = polyAt p hom x values := by
  simp [constant, integerPairAt, polyAt, castCoefficients, fromCoefficients_empty]

theorem timesY_meaning (p : Nat) (hom : ZMod p →+* K) (x y : K) (values : List Int) :
    integerPairAt p hom x y (timesY values) = polyAt p hom x values * y := by
  simp [timesY, integerPairAt, polyAt, castCoefficients, fromCoefficients_empty]

theorem polynomialMul_meaning (p : Nat) (hom : ZMod p →+* K) (x : K)
    (reduce : List Int → List Int)
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (left right : List Int) :
    polyAt p hom x (polynomialMul p reduce left right) =
      polyAt p hom x left * polyAt p hom x right := by
  rw [polynomialMul, reduceMeaning]
  dsimp only [polyAt]
  rw [multiplyIntegerLoops_correct, Polynomial.eval₂_mul]

theorem polynomialPower_meaning (p : Nat) (hom : ZMod p →+* K) (x : K)
    (reduce : List Int → List Int)
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (value : List Int) (exponent : Nat) :
    polyAt p hom x (polynomialPower p reduce value exponent) =
      polyAt p hom x value ^ exponent := by
  rw [polynomialPower, SchoofSourceBinaryPower.loop_meaning _ _
    (polynomialMul_meaning p hom x reduce reduceMeaning)]
  have oneAt : polyAt p hom x [1] = 1 := by
    simp [polyAt, castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  rw [oneAt, _root_.one_mul]

theorem project_meaning (p : Nat) (hom : ZMod p →+* K) (x y : K)
    (reduce : List Int → List Int) (yRoot : Option (List Int))
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (rootMeaning : ∀ root, yRoot = some root → polyAt p hom x root = y)
    (value : Coordinate) :
    integerPairAt p hom x y (project p reduce yRoot value) = integerPairAt p hom x y value := by
  cases yRoot with
  | none => exact integerQuadraticProject_at_root p hom x y reduce value reduceMeaning
  | some root =>
    exact integerLinearProjectWith_at_root p hom x y reduce root value
      reduceMeaning (rootMeaning root rfl)

theorem storedY_meaning (p : Nat) (hom : ZMod p →+* K) (x y : K)
    (reduce : List Int → List Int) (yRoot : Option (List Int))
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (rootMeaning : ∀ root, yRoot = some root → polyAt p hom x root = y) :
    integerPairAt p hom x y (storedY reduce yRoot) = y := by
  cases yRoot with
  | none => exact integerYSymbol_at_root p hom x y
  | some root =>
    rw [storedY, constant_meaning, reduceMeaning]
    exact rootMeaning root rfl

theorem curveA_meaning (p : Nat) (hom : ZMod p →+* K) (x y : K)
    (reduce : List Int → List Int)
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (a : Int) : integerPairAt p hom x y (curveA reduce a) = (a : K) := by
  rw [curveA, constant_meaning, reduceMeaning]
  change (fromCoefficients [(a : ZMod p)]).eval₂ hom x = (a : K)
  rw [fromCoefficients_cons, fromCoefficients_empty, mul_zero, add_zero, Polynomial.eval₂_C]
  exact map_intCast hom a

theorem prepare_meaning (p characteristic : Nat) (hom : ZMod p →+* K) (x y : K)
    (reduce : List Int → List Int) (f : List Int) (yRoot : Option (List Int))
    (reduceMeaning : ∀ values, polyAt p hom x (reduce values) = polyAt p hom x values)
    (rootMeaning : ∀ root, yRoot = some root → polyAt p hom x root = y)
    (odd : characteristic % 2 = 1) (curve : y * y = polyAt p hom x f) :
    let inputs := prepare p characteristic reduce f yRoot
    mapPoint (integerPairAt p hom x y) inputs.point = ⟨x, y, 1⟩ ∧
      mapPoint (integerPairAt p hom x y) inputs.image = ⟨x ^ characteristic, y ^ characteristic, 1⟩ ∧
      mapPoint (integerPairAt p hom x y) inputs.second =
        ⟨(x ^ characteristic) ^ characteristic, (y ^ characteristic) ^ characteristic, 1⟩ := by
  have xMeaning : polyAt p hom x (reduce [0, 1]) = x := by
    rw [reduceMeaning]
    simp [polyAt, castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  have xPower : polyAt p hom x
      (polynomialPower p reduce (reduce [0, 1]) characteristic) = x ^ characteristic := by
    rw [polynomialPower_meaning p hom x reduce reduceMeaning, xMeaning]
  have xSecond : polyAt p hom x
      (polynomialPower p reduce
        (polynomialPower p reduce (reduce [0, 1]) characteristic) characteristic) =
      (x ^ characteristic) ^ characteristic := by
    rw [polynomialPower_meaning p hom x reduce reduceMeaning, xPower]
  have halfMeaning : polyAt p hom x
      (polynomialPower p reduce (reduce f) ((characteristic - 1) / 2)) =
      polyAt p hom x f ^ ((characteristic - 1) / 2) := by
    rw [polynomialPower_meaning p hom x reduce reduceMeaning, reduceMeaning]
  have firstY : integerPairAt p hom x y
      (project p reduce yRoot
        (timesY (polynomialPower p reduce (reduce f) ((characteristic - 1) / 2)))) =
      y ^ characteristic := by
    rw [project_meaning p hom x y reduce yRoot reduceMeaning rootMeaning,
      timesY_meaning, halfMeaning]
    rw [SchoofFrobeniusHalfPower.frobenius_y_from_square y (polyAt p hom x f)
      characteristic odd curve]
    exact mul_comm _ _
  have secondY : integerPairAt p hom x y
      (project p reduce yRoot (timesY
        (polynomialMul p reduce
          (polynomialPower p reduce (reduce f) ((characteristic - 1) / 2))
          (polynomialPower p reduce
            (polynomialPower p reduce (reduce f) ((characteristic - 1) / 2)) characteristic)))) =
      (y ^ characteristic) ^ characteristic := by
    rw [project_meaning p hom x y reduce yRoot reduceMeaning rootMeaning, timesY_meaning,
      polynomialMul_meaning p hom x reduce reduceMeaning]
    rw [halfMeaning, polynomialPower_meaning p hom x reduce reduceMeaning, halfMeaning]
    conv_rhs =>
      rw [← pow_mul, SchoofFrobeniusHalfPower.frobenius_square_reuses_half_factor
        y (polyAt p hom x f) characteristic odd curve]
    exact mul_comm _ _
  constructor
  · apply SchoofProjective.Point.ext <;>
      simp only [prepare, mapPoint, constant_meaning, xMeaning,
        storedY_meaning p hom x y reduce yRoot reduceMeaning rootMeaning, integerPairOne_at_root]
  · constructor
    · apply SchoofProjective.Point.ext <;>
        simp only [prepare, mapPoint, constant_meaning, xPower, firstY, integerPairOne_at_root]
    · apply SchoofProjective.Point.ext <;>
        simp only [prepare, mapPoint, constant_meaning, xSecond, secondY, integerPairOne_at_root]

end Cryptopals.SchoofFrobeniusPreparation
