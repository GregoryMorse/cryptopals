import SchoofFrobeniusPreparation
import SchoofTraceSplitSelection

/-! Canonicality, degree bounds, and constant-pair properties for the
prepared source inputs. In particular the curve coefficient is reduced
even when it is zero, matching both corrected host constructors. -/
namespace Cryptopals.SchoofFrobeniusInputValidity

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerValidity
open Cryptopals.SchoofIntegerSplitRequest
open Cryptopals.SchoofIntegerLinearComponent
open Cryptopals.SchoofFrobeniusPreparation

theorem nil_valid (p degree : Nat) : ArrayValid p degree [] := by
  simp [ArrayValid, normalizeFieldArray, reduceIntegerCoefficients, trimIntegerHighZeros]

theorem one_valid (p degree : Nat) [Fact (Nat.Prime p)] (positive : 0 < degree) :
    ArrayValid p degree [1] := by
  constructor
  · apply (normalizeFieldArray_eq_one_iff_polynomial_one p [1]).mpr
    simp [castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  · simp only [List.length_singleton]
    omega

theorem constant_valid (p degree : Nat) (values : List Int) (valid : ArrayValid p degree values) :
    CoordinateValid p degree (constant values) := ⟨valid, nil_valid p degree⟩

theorem polynomialPower_valid (p degree : Nat) [Fact (Nat.Prime p)]
    (positive : 0 < degree) (reduce : List Int → List Int)
    (reduceValid : ∀ values, ArrayValid p degree (reduce values))
    (value : List Int) (valueValid : ArrayValid p degree value) (exponent : Nat) :
    ArrayValid p degree (polynomialPower p reduce value exponent) :=
  SchoofSourceBinaryPower.loop_valid (polynomialMul p reduce) (ArrayValid p degree)
    (fun _ _ _ _ => reduceValid _) exponent [1] value (one_valid p degree positive) valueValid

theorem project_valid (p degree : Nat) (reduce : List Int → List Int)
    (reduceValid : ∀ values, ArrayValid p degree (reduce values))
    (yRoot : Option (List Int)) (value : Coordinate) :
    CoordinateValid p degree (project p reduce yRoot value) := by
  cases yRoot with
  | none => exact ⟨reduceValid value.constant, reduceValid value.timesY⟩
  | some root => exact ⟨reduceValid _, nil_valid p degree⟩

theorem storedY_valid (p degree : Nat) [Fact (Nat.Prime p)]
    (positive : 0 < degree) (reduce : List Int → List Int)
    (reduceValid : ∀ values, ArrayValid p degree (reduce values)) (yRoot : Option (List Int)) :
    CoordinateValid p degree (storedY reduce yRoot) := by
  cases yRoot with
  | none => exact ⟨nil_valid p degree, one_valid p degree positive⟩
  | some root => exact constant_valid p degree _ (reduceValid root)

theorem curveA_valid (p degree : Nat) (reduce : List Int → List Int)
    (reduceValid : ∀ values, ArrayValid p degree (reduce values)) (a : Int) :
    CoordinateValid p degree (curveA reduce a) := constant_valid p degree _ (reduceValid [a])

theorem prepare_valid (p degree characteristic : Nat) [Fact (Nat.Prime p)]
    (positive : 0 < degree) (reduce : List Int → List Int)
    (reduceValid : ∀ values, ArrayValid p degree (reduce values))
    (f : List Int) (yRoot : Option (List Int)) :
    let inputs := prepare p characteristic reduce f yRoot
    PointValid (CoordinateValid p degree) inputs.point ∧
      PointValid (CoordinateValid p degree) inputs.image ∧
      PointValid (CoordinateValid p degree) inputs.second := by
  have xValid := reduceValid [0, 1]
  have xPowerValid := polynomialPower_valid p degree positive reduce reduceValid
    (reduce [0, 1]) xValid characteristic
  have xSecondValid := polynomialPower_valid p degree positive reduce reduceValid
    (polynomialPower p reduce (reduce [0, 1]) characteristic) xPowerValid characteristic
  have oneValid : CoordinateValid p degree integerPairOne :=
    constant_valid p degree [1] (one_valid p degree positive)
  refine ⟨⟨constant_valid p degree _ xValid,
      storedY_valid p degree positive reduce reduceValid yRoot, oneValid⟩,
    ⟨constant_valid p degree _ xPowerValid, project_valid p degree reduce reduceValid yRoot _, oneValid⟩,
    ⟨constant_valid p degree _ xSecondValid, project_valid p degree reduce reduceValid yRoot _, oneValid⟩⟩

theorem curveA_constant (reduce : List Int → List Int) (a : Int) :
    Constant (curveA reduce a) := rfl

theorem prepare_linear (p characteristic : Nat) (reduce : List Int → List Int)
    (f root : List Int) :
    let inputs := prepare p characteristic reduce f (some root)
    PointValid Constant inputs.point ∧ PointValid Constant inputs.image ∧
      PointValid Constant inputs.second := by
  exact ⟨⟨rfl, rfl, rfl⟩, ⟨rfl, rfl, rfl⟩, ⟨rfl, rfl, rfl⟩⟩

theorem python_prepare_valid (p characteristic : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (positive : 0 < initial.length) (yRoot : Option (List Int)) :
    let inputs := prepare p characteristic (pythonTorsionReduce p initial 1 1) f yRoot
    PointValid (CoordinateValid p initial.length) inputs.point ∧
      PointValid (CoordinateValid p initial.length) inputs.image ∧
      PointValid (CoordinateValid p initial.length) inputs.second := by
  apply prepare_valid p initial.length characteristic positive
  intro values
  exact ⟨pythonTorsionReduce_canonical p initial values 1 1,
    pythonTorsionReduce_length_le p initial values 1 1⟩

theorem csharp_prepare_valid (p characteristic : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) (positive : 0 < initial.length) (yRoot : Option (List Int)) :
    let inputs := prepare p characteristic (csharpTorsionReduce p initial 1 1) f yRoot
    PointValid (CoordinateValid p initial.length) inputs.point ∧
      PointValid (CoordinateValid p initial.length) inputs.image ∧
      PointValid (CoordinateValid p initial.length) inputs.second := by
  apply prepare_valid p initial.length characteristic positive
  intro values
  exact ⟨csharpTorsionReduce_canonical p initial values 1 1,
    csharpTorsionReduce_length_le p initial values 1 1⟩

end Cryptopals.SchoofFrobeniusInputValidity
