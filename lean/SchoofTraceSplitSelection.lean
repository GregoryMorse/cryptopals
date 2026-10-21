import SchoofSourceSplitSelection
import SchoofIntegerLinearComponent

/-! Connect exceptions raised by the complete reached trace attempt to
source-shaped split choices. Both handwritten hosts instantiate the same
interface with their own norm/reducer and certified positive cache. -/
namespace Cryptopals.SchoofTraceSplitSelection

open Polynomial
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerOperations
open Cryptopals.SchoofIntegerValidity
open Cryptopals.SchoofIntegerSplitRequest
open Cryptopals.SchoofIntegerLinearComponent
open Cryptopals.SchoofIntegerSplitInvariant
open Cryptopals.SchoofIntegerExceptions
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSourceSplitSelection

structure Host (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int) where
  model : NormModel p initial f
  arithmetic : SchoofIntegerZeroCache.Cache p initial
    (fun value => model.norm value.constant value.timesY) → Arithmetic Coordinate
  zeroTest : ∀ cache value, (arithmetic cache).isZero value =
    SchoofIntegerZeroCache.cachedZeroTest p initial _ cache value
  closed : ∀ cache, 0 < initial.length →
    Closed (arithmetic cache) (CoordinateValid p initial.length)
  constant : ∀ cache, Closed (arithmetic cache) Constant

noncomputable def pythonHost (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int) :
    Host p initial f where
  model := pythonModel p initial f
  arithmetic := pythonOps p initial f
  zeroTest := by intro cache value; rfl
  closed := fun cache positive => pythonOps_closed p initial f positive cache
  constant := python_constant_closed p initial f

noncomputable def csharpHost (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int) :
    Host p initial f where
  model := csharpModel p initial f
  arithmetic := csharpOps p initial f
  zeroTest := by intro cache value; rfl
  closed := fun cache positive => csharpOps_closed p initial f positive cache
  constant := csharp_constant_closed p initial f

/-- No visited-coordinate or valid-split callback is assumed. The actual
failed coordinate is bounded/canonical; on a linear component it remains
constant. Its source selection preserves both component validity and the
finite retry weight. Preparing the concrete inputs is a separate step. -/
theorem trace_failure_selection (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial f : List Int) (host : Host p initial f)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : Valid original (poly p f) ⟨poly p (initial ++ [1]), yRoot⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : Cryptopals.SchoofIntBridge.normalizeFieldArray p
      (initial ++ [1]) = initial ++ [1])
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun value => host.model.norm value.constant value.timesY))
    (a : Coordinate) (aValid : CoordinateValid p initial.length a)
    (characteristic ell : Nat) (point image second : SchoofProjective.Point Coordinate)
    (pointValid : PointValid (CoordinateValid p initial.length) point)
    (imageValid : PointValid (CoordinateValid p initial.length) image)
    (secondValid : PointValid (CoordinateValid p initial.length) second)
    (linearInputs : ∀ root, yRoot = some root → Constant a ∧ PointValid Constant point ∧
      PointValid Constant image ∧ PointValid Constant second)
    (value : Coordinate) (failed : (host.arithmetic cache).isZero value = none)
    (raised : traceScan (host.arithmetic cache) a characteristic ell point image second =
      .split value failed)
    (twoNonzero : (2 : K) ≠ 0) (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p f * inverseF = poly p (initial ++ [1]) * quotientF + 1) :
    Nonempty { selection : Selection p initial value.constant value.timesY f
        (host.model.norm value.constant value.timesY) yRoot //
      Preserved original (poly p f)
        (selection.children p initial value.constant value.timesY f
          (host.model.norm value.constant value.timesY) yRoot parentCanonical parentValid.monic) } := by
  have degree := Cryptopals.SchoofIntBridge.normalized_modulus_isMonicOfDegree
    p initial 1 1 (by simp)
  have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
    simpa only [Cryptopals.SchoofIntBridge.normalized_polynomial_is_scaled,
      Int.cast_one, map_one, _root_.mul_one] using degree.natDegree_eq
  have positive : 0 < initial.length := by
    rw [← degreeEq]
    exact parentValid.positive
  have valueValid := traceScan_exception_valid _ _ (host.closed cache positive)
    a aValid characteristic ell point image second pointValid imageValid secondValid
    value failed raised
  have projected : ∀ root, yRoot = some root → value.timesY = [] := by
    intro root selected
    obtain ⟨aConstant, pointConstant, imageConstant, secondConstant⟩ := linearInputs root selected
    exact traceScan_exception_valid _ Constant (host.constant cache)
      a aConstant characteristic ell point image second pointConstant imageConstant secondConstant
      value failed raised
  have failedCached : SchoofIntegerZeroCache.cachedZeroTest p initial _ cache value = none := by
    exact (host.zeroTest cache value).symm.trans failed
  obtain ⟨selection⟩ := selection_of_failed_test p hom original initial value.constant value.timesY f
    host.model yRoot parentValid originalSquarefree parentCanonical valueValid.1.1 valueValid.2.1
    valueValid.1.2 valueValid.2.2 projected cache failedCached twoNonzero inverseF quotientF cubicCertificate
  exact ⟨⟨selection, selection.preserved p original initial value.constant value.timesY f
    (host.model.norm value.constant value.timesY) yRoot parentCanonical parentValid⟩⟩

end Cryptopals.SchoofTraceSplitSelection
