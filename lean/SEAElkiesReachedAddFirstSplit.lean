import SEAElkiesReachedAddCacheFlow
import SEAElkiesReachedAddStepBridge

set_option autoImplicit false

/-! The first failed zero test in a reached SEA addition carries its
actual positive-unit cache snapshot into the checked source split.
Its canonical operand and normalized children are both identified. -/
namespace Cryptopals.SEAElkiesReachedAddFirstSplit

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SchoofIntegerZeroCacheRun SchoofIntegerZeroCacheMachine
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedAddOperand SEAElkiesReachedAddZeroCall
open SEAElkiesReachedAddCacheFlow
open SEAElkiesReachedAddStepBridge
open SEAElkiesReachedRootNormalization
open SEAElkiesLeafTranscript
open SEAElkiesReachedTrajectory

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

theorem first_failed_add_call_checked_children
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (rootNormalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat) (failed : SchoofIntegerZeroTest.Coordinate)
    (returned : cachedAdd p component curve arrays model cache a steps =
      .error failed) :
    ∃ kind : Kind, ∃ atFailure : Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY),
      ∃ children : RuntimeSplit (poly p arrays.curveArray)
        ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
        failed = reachedCoordinate p component curve a steps kind ∧
        reachedAddZeroCall p hom original curve component valid
          rootNormalized arrays model originalSquarefree atFailure
          twoNonzero inverseF quotientF cubicCertificate a steps kind =
            .error children ∧
        SchoofIntegerSplitInvariant.Preserved original
          (poly p arrays.curveArray) (normalizeSplit children) ∧
        RootNormalized (normalizeSplit children).left ∧
          RootNormalized (normalizeSplit children).right := by
  obtain ⟨kind, same⟩ := first_split_has_source_kind p component
    curve arrays model cache a steps failed returned
  obtain ⟨_, atFailure, _, stepFailed⟩ :=
    first_split_cache_witness p arrays.initial
      (fun value => model.norm value.constant value.timesY)
      (SchoofIntegerZeroCacheAdd.next
        (reachedCoordinate p component curve a steps .leftZ)
        (reachedCoordinate p component curve a steps .rightZ)
        (reachedCoordinate p component curve a steps .crossX)
        (reachedCoordinate p component curve a steps .crossY)
        (reachedCoordinate p component curve a steps .leftY))
      SchoofIntegerZeroCacheAdd.advance 6 .leftZ cache failed
      (by simpa only [cachedAdd, SchoofIntegerZeroCacheAdd.cached]
        using returned)
  have stepReified : step p arrays.initial
      (fun value => model.norm value.constant value.timesY) atFailure
      (canonicalPair p (reachedValue p component curve a steps kind)) =
        .error
          (canonicalPair p (reachedValue p component curve a steps kind)) := by
    simpa only [same, reachedCoordinate] using stepFailed
  obtain ⟨children, call, preserved, left, right⟩ :=
    reached_failed_step_checked_children p hom original curve
      component valid rootNormalized arrays model originalSquarefree
      atFailure twoNonzero inverseF quotientF cubicCertificate
      a steps kind stepReified
  exact ⟨kind, atFailure, children, same, call, preserved, left, right⟩

end Cryptopals.SEAElkiesReachedAddFirstSplit
