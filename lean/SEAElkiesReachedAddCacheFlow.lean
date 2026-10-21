import SEAElkiesReachedAddZeroCall
import SchoofIntegerZeroCacheAdd

set_option autoImplicit false

/-! Bind the cache-threaded branch schedule to the actual canonical arrays
of the reached SEA Jacobian addition. A split always names one of the five
typed source operands; the left z operand is deliberately reached twice
on the doubling path. -/
namespace Cryptopals.SEAElkiesReachedAddCacheFlow

open Polynomial SchoofSplitTermination SchoofIntBridge
open SchoofSourceSplitSelection
open SchoofIntegerZeroTest SchoofIntegerZeroCache
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesReachedAddOperand SEAElkiesReachedAddZeroCall

noncomputable def reachedCoordinate (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p)) (a : ZMod p)
    (steps : Nat) (kind : Kind) : Coordinate :=
  canonicalPair p (reachedValue p component curve a steps kind)

noncomputable def cachedAdd (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (steps : Nat) :
    Except Coordinate (SchoofIntegerZeroCacheAdd.Stage ×
      Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY)) :=
  SchoofIntegerZeroCacheAdd.cached p arrays.initial _ cache
    (reachedCoordinate p component curve a steps .leftZ)
    (reachedCoordinate p component curve a steps .rightZ)
    (reachedCoordinate p component curve a steps .crossX)
    (reachedCoordinate p component curve a steps .crossY)
    (reachedCoordinate p component curve a steps .leftY)

noncomputable def statelessAdd (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (a : ZMod p) (steps : Nat) :
    Except Coordinate SchoofIntegerZeroCacheAdd.Stage :=
  SchoofIntegerZeroCacheAdd.stateless p arrays.initial
    (fun value => model.norm value.constant value.timesY)
    (reachedCoordinate p component curve a steps .leftZ)
    (reachedCoordinate p component curve a steps .rightZ)
    (reachedCoordinate p component curve a steps .crossX)
    (reachedCoordinate p component curve a steps .crossY)
    (reachedCoordinate p component curve a steps .leftY)

theorem cachedAdd_erased (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (steps : Nat) :
    (cachedAdd p component curve arrays model cache a steps).map Prod.fst =
      statelessAdd p component curve arrays model a steps :=
  SchoofIntegerZeroCacheAdd.cached_erased p arrays.initial
    (fun value => model.norm value.constant value.timesY) cache
    (reachedCoordinate p component curve a steps .leftZ)
    (reachedCoordinate p component curve a steps .rightZ)
    (reachedCoordinate p component curve a steps .crossX)
    (reachedCoordinate p component curve a steps .crossY)
    (reachedCoordinate p component curve a steps .leftY)

theorem first_split_iff (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (steps : Nat) (failed : Coordinate) :
    cachedAdd p component curve arrays model cache a steps = .error failed ↔
      statelessAdd p component curve arrays model a steps = .error failed :=
  SchoofIntegerZeroCacheAdd.first_split_iff p arrays.initial
    (fun value => model.norm value.constant value.timesY) cache
    (reachedCoordinate p component curve a steps .leftZ)
    (reachedCoordinate p component curve a steps .rightZ)
    (reachedCoordinate p component curve a steps .crossX)
    (reachedCoordinate p component curve a steps .crossY)
    (reachedCoordinate p component curve a steps .leftY) failed

theorem first_split_has_source_kind (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (curve : Polynomial (ZMod p))
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (a : ZMod p) (steps : Nat) (failed : Coordinate)
    (returned : cachedAdd p component curve arrays model cache a steps =
      .error failed) :
    ∃ kind : Kind, failed = reachedCoordinate p component curve a steps kind := by
  have source := SchoofIntegerZeroCacheAdd.first_split_is_tested_operand
    p arrays.initial (fun value => model.norm value.constant value.timesY)
    cache
    (reachedCoordinate p component curve a steps .leftZ)
    (reachedCoordinate p component curve a steps .rightZ)
    (reachedCoordinate p component curve a steps .crossX)
    (reachedCoordinate p component curve a steps .crossY)
    (reachedCoordinate p component curve a steps .leftY)
    failed returned
  rcases source with leftZ | rightZ | crossX | crossY | leftY
  · exact ⟨.leftZ, leftZ⟩
  · exact ⟨.rightZ, rightZ⟩
  · exact ⟨.crossX, crossX⟩
  · exact ⟨.crossY, crossY⟩
  · exact ⟨.leftY, leftY⟩

end Cryptopals.SEAElkiesReachedAddCacheFlow
