import SEAElkiesSourceSameCacheFlow
import SEAElkiesSignedSameZeroCall
import SEAElkiesSamePointLocalCertificate

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! The first failed source same-point call on a signed SEA candidate
retains its cache snapshot and enters the checked component split. -/
namespace Cryptopals.SEAElkiesSignedSameFirstSplit

open Polynomial SchoofTorsionRing SchoofPairProjective SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SchoofIntegerZeroCacheRun SchoofIntegerZeroCacheMachine
open SchoofIntegerZeroTest SEAElkiesArrayReification
open SEAElkiesComponentReification SEAElkiesReachedTrajectory
open SEAElkiesReachedRootNormalization
open SEAElkiesFrobeniusOperand SEAElkiesCandidateOperand
open SEAElkiesSourceSameCacheFlow SEAElkiesSignedSameOperand
open SEAElkiesSignedSameZeroCall
open SEAElkiesSamePointLocalCertificate

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

noncomputable def cachedSignedSame (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) :
    Except Coordinate (SchoofIntegerZeroCacheSame.Stage ×
      Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY)) :=
  cachedSame p arrays.initial
    (fun value => model.norm value.constant value.timesY) cache
    component.modulus curve
    (hostFrobenius python component.modulus curve p
      (SEAElkiesLeafTranscript.componentBase component))
    (signedRaw component.modulus curve a
      (SEAElkiesLeafTranscript.componentBase component) candidate)

theorem cachedSignedSame_sourceCall (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) :
    (cachedSignedSame p component curve arrays model cache
      a python candidate).map
        (fun returned => SchoofIntegerZeroCacheSame.result returned.1) =
    SEAElkiesSourceSamePointCall.sourceSameCall component.modulus curve
      (fun value => statelessStep p arrays.initial
        (fun coordinate => model.norm coordinate.constant coordinate.timesY)
        (coordinate p value))
      (hostFrobenius python component.modulus curve p
        (SEAElkiesLeafTranscript.componentBase component))
      (signedRaw component.modulus curve a
        (SEAElkiesLeafTranscript.componentBase component) candidate) := by
  exact cachedSame_sourceCall p arrays.initial
    (fun value => model.norm value.constant value.timesY) cache
    component.modulus curve _ _

/-- Every successful cache-threaded signed comparison is a certified
same-point trace, including both infinity cases and both signs. The four
needed zero-test decisions come from the literal reified source operands. -/
theorem cachedSignedSame_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool)
    (finalStage : SchoofIntegerZeroCacheSame.Stage)
    (finalCache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (returned : cachedSignedSame p component curve arrays model cache
      a python candidate = .ok (finalStage, finalCache)) :
    SEAElkiesSourceSamePointTrace.SameTrace component.modulus curve
      (hostFrobenius python component.modulus curve p
        (SEAElkiesLeafTranscript.componentBase component))
      (signedRaw component.modulus curve a
        (SEAElkiesLeafTranscript.componentBase component) candidate)
      (SchoofIntegerZeroCacheSame.result finalStage) := by
  let left := hostFrobenius python component.modulus curve p
    (SEAElkiesLeafTranscript.componentBase component)
  let right := signedRaw component.modulus curve a
    (SEAElkiesLeafTranscript.componentBase component) candidate
  let zeroCall := fun value => statelessStep p arrays.initial
    (fun entry => model.norm entry.constant entry.timesY)
    (coordinate p value)
  have certified (kind : Kind) (bit : Bool)
      (call : SEAElkiesSourceSamePointCall.zeroOption zeroCall
        (signedValue p component curve a python candidate kind) = some bit) :
      SEAElkiesSourceBranchTrace.ValueDecision component.modulus curve
        (signedValue p component curve a python candidate kind) bit := by
    have step : statelessStep p arrays.initial
        (fun entry => model.norm entry.constant entry.timesY)
        (canonicalPair p
          (signedValue p component curve a python candidate kind)) =
          .ok bit := by
      cases h : statelessStep p arrays.initial
          (fun entry => model.norm entry.constant entry.timesY)
          (canonicalPair p
            (signedValue p component curve a python candidate kind)) with
      | error failed =>
          simp [SEAElkiesSourceSamePointCall.zeroOption,
            SEAElkiesSourceSamePointCall.optionOfCall,
            zeroCall, coordinate, h] at call
      | ok observed =>
          have equal : observed = bit := by
            simpa [SEAElkiesSourceSamePointCall.zeroOption,
              SEAElkiesSourceSamePointCall.optionOfCall,
              zeroCall, coordinate, h] using call
          subst observed
          rfl
    exact stateless_signed_zero_ok p hom original curve component valid
      arrays model originalSquarefree cache twoNonzero inverseF quotientF
      cubicCertificate a python candidate kind bit step
  have sourceCall := cachedSignedSame_sourceCall p component curve arrays
    model cache a python candidate
  rw [returned] at sourceCall
  have hostReturn : SEAElkiesSamePointHost.sourceSameReturn
      component.modulus curve
      (SEAElkiesSourceSamePointCall.zeroOption zeroCall) left right =
        some (SchoofIntegerZeroCacheSame.result finalStage) := by
    rw [← SEAElkiesSourceSamePointCall.source_same_call_to_return]
    simpa [zeroCall, left, right, Except.map,
      SEAElkiesSourceSamePointCall.optionOfCall] using
        congrArg SEAElkiesSourceSamePointCall.optionOfCall sourceCall.symm
  apply same_trace_of_four_certificates component.modulus curve
    (SEAElkiesSourceSamePointCall.zeroOption zeroCall) left right
    (SchoofIntegerZeroCacheSame.result finalStage)
  · intro bit call
    exact certified .leftZ bit (by simpa only [signedValue, left] using call)
  · intro bit call
    exact certified .rightZ bit (by simpa only [signedValue, right] using call)
  · intro bit call
    exact certified .crossX bit
      (by simpa only [signedValue, left, right] using call)
  · intro bit call
    exact certified .crossY bit
      (by simpa only [signedValue, left, right] using call)
  · exact hostReturn

theorem first_failed_same_call_checked_children
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) (failed : Coordinate)
    (returned : cachedSignedSame p component curve arrays model
      cache a python candidate = .error failed) :
    ∃ kind : Kind, ∃ atFailure : Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY),
      ∃ children : RuntimeSplit (poly p arrays.curveArray)
        ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
        failed = canonicalPair p
          (signedValue p component curve a python candidate kind) ∧
        signedSameZeroCall p hom original curve component valid arrays
          model originalSquarefree atFailure twoNonzero inverseF quotientF
          cubicCertificate a python candidate kind = .error children ∧
        SchoofIntegerSplitInvariant.Preserved original
          (poly p arrays.curveArray) (normalizeSplit children) ∧
        RootNormalized (normalizeSplit children).left ∧
          RootNormalized (normalizeSplit children).right := by
  let left := hostFrobenius python component.modulus curve p
    (SEAElkiesLeafTranscript.componentBase component)
  let right := signedRaw component.modulus curve a
    (SEAElkiesLeafTranscript.componentBase component) candidate
  have source := first_split_is_source_operand p arrays.initial
    (fun value => model.norm value.constant value.timesY) cache
    component.modulus curve left right failed
    (by simpa only [cachedSignedSame] using returned)
  have sourceKind : ∃ kind : Kind,
      failed = canonicalPair p
        (signedValue p component curve a python candidate kind) := by
    rcases source with h | h | h | h
    · exact ⟨.leftZ, h⟩
    · exact ⟨.rightZ, h⟩
    · exact ⟨.crossX, h⟩
    · exact ⟨.crossY, h⟩
  obtain ⟨kind, same⟩ := sourceKind
  obtain ⟨_, atFailure, _, stepFailed⟩ :=
    first_split_cache_witness p arrays.initial
      (fun value => model.norm value.constant value.timesY)
      (SchoofIntegerZeroCacheSame.next
        (coordinate p left.z) (coordinate p right.z)
        (coordinate p (qsameCrossX component.modulus curve left right))
        (coordinate p (qsameCrossY component.modulus curve left right)))
      SchoofIntegerZeroCacheSame.advance 4 .leftZ cache failed
      (by simpa only [cachedSignedSame, cachedSame,
        SchoofIntegerZeroCacheSame.cached] using returned)
  have stepReified : step p arrays.initial
      (fun value => model.norm value.constant value.timesY) atFailure
      (canonicalPair p
        (signedValue p component curve a python candidate kind)) =
        .error (canonicalPair p
          (signedValue p component curve a python candidate kind)) := by
    simpa only [same, coordinate] using stepFailed
  obtain ⟨children, call, preserved, leftValid, rightValid⟩ :=
    failed_step_checked_children p hom original curve component valid
      arrays model originalSquarefree atFailure twoNonzero inverseF
      quotientF cubicCertificate a python candidate kind stepReified
  exact ⟨kind, atFailure, children, same, call,
    preserved, leftValid, rightValid⟩

end Cryptopals.SEAElkiesSignedSameFirstSplit
