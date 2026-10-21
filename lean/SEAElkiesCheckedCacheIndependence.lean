import SEAElkiesSignedSameFirstSplit
import SEAElkiesReachedAddCacheFlow

set_option autoImplicit false

/-! Component-local positive-unit cache contents cannot change the
observable signed comparison or reached point-addition decision. Both
successful branch results and the first failed source operand are
preserved; only the final cache state may differ. -/
namespace Cryptopals.SEAElkiesCheckedCacheIndependence

open Polynomial SchoofSplitTermination SchoofIntegerZeroCache
open SchoofSourceSplitSelection
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesSignedSameFirstSplit SEAElkiesReachedAddCacheFlow

theorem signed_comparison_observation_independent
    (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (first second : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) :
    (cachedSignedSame p component curve arrays model first
      a python candidate).map
        (fun returned => SchoofIntegerZeroCacheSame.result returned.1) =
    (cachedSignedSame p component curve arrays model second
      a python candidate).map
        (fun returned => SchoofIntegerZeroCacheSame.result returned.1) := by
  calc
    (cachedSignedSame p component curve arrays model first
        a python candidate).map
          (fun returned => SchoofIntegerZeroCacheSame.result returned.1) =
      SEAElkiesSourceSamePointCall.sourceSameCall component.modulus curve
        (fun value => SchoofIntegerZeroCacheRun.statelessStep p arrays.initial
          (fun entry => model.norm entry.constant entry.timesY)
          (SEAElkiesSourceSameCacheFlow.coordinate p value))
        (SEAElkiesFrobeniusOperand.hostFrobenius python
          component.modulus curve p
          (SEAElkiesLeafTranscript.componentBase component))
        (SEAElkiesCandidateOperand.signedRaw component.modulus curve a
          (SEAElkiesLeafTranscript.componentBase component) candidate) :=
      cachedSignedSame_sourceCall p component curve arrays model first
        a python candidate
    _ = (cachedSignedSame p component curve arrays model second
        a python candidate).map
          (fun returned => SchoofIntegerZeroCacheSame.result returned.1) :=
      (cachedSignedSame_sourceCall p component curve arrays model second
        a python candidate).symm

theorem reached_addition_observation_independent
    (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (first second : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (steps : Nat) :
    (cachedAdd p component curve arrays model first a steps).map
      Prod.fst =
    (cachedAdd p component curve arrays model second a steps).map
      Prod.fst := by
  calc
    (cachedAdd p component curve arrays model first a steps).map
        Prod.fst = statelessAdd p component curve arrays model a steps :=
      cachedAdd_erased p component curve arrays model first a steps
    _ = (cachedAdd p component curve arrays model second a steps).map
        Prod.fst :=
      (cachedAdd_erased p component curve arrays model second a steps).symm

end Cryptopals.SEAElkiesCheckedCacheIndependence
