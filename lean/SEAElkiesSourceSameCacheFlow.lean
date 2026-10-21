import SEAElkiesSourceSamePointCall
import SEAElkiesArrayReification
import SchoofIntegerZeroCacheSame

set_option autoImplicit false

/-! Bind the cache-threaded same-point schedule to the four canonical
source operands used by `sourceSameCall`. The x/y differences are the
literal reduced source cross products, not arbitrary test placeholders. -/
namespace Cryptopals.SEAElkiesSourceSameCacheFlow

open Polynomial SchoofPairProjective SchoofTorsionRing
open SchoofIntegerZeroTest SchoofIntegerZeroCache
open SchoofIntegerZeroCacheRun
open SEAElkiesArrayReification

noncomputable def coordinate (p : Nat) [Fact (Nat.Prime p)]
    (value : Pair (Polynomial (ZMod p))) : Coordinate :=
  canonicalPair p value

noncomputable def cachedSame (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) :
    Except Coordinate (SchoofIntegerZeroCacheSame.Stage ×
      Cache p initial norm) :=
  SchoofIntegerZeroCacheSame.cached p initial norm cache
    (coordinate p left.z) (coordinate p right.z)
    (coordinate p (qsameCrossX psi f left right))
    (coordinate p (qsameCrossY psi f left right))

noncomputable def statelessSame (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) :
    Except Coordinate SchoofIntegerZeroCacheSame.Stage :=
  SchoofIntegerZeroCacheSame.stateless p initial norm
    (coordinate p left.z) (coordinate p right.z)
    (coordinate p (qsameCrossX psi f left right))
    (coordinate p (qsameCrossY psi f left right))

theorem cachedSame_erased (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) :
    (cachedSame p initial norm cache psi f left right).map Prod.fst =
      statelessSame p initial norm psi f left right :=
  SchoofIntegerZeroCacheSame.cached_erased p initial norm cache
    (coordinate p left.z) (coordinate p right.z)
    (coordinate p (qsameCrossX psi f left right))
    (coordinate p (qsameCrossY psi f left right))

theorem sourceSame_eq_sourceCall (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) :
    SchoofIntegerZeroCacheSame.sourceSame p initial norm
      (coordinate p left.z) (coordinate p right.z)
      (coordinate p (qsameCrossX psi f left right))
      (coordinate p (qsameCrossY psi f left right)) =
    SEAElkiesSourceSamePointCall.sourceSameCall psi f
      (fun value => statelessStep p initial norm (coordinate p value))
      left right := by
  cases leftCall : statelessStep p initial norm (coordinate p left.z) with
  | error failed =>
      simp [SchoofIntegerZeroCacheSame.sourceSame,
        SEAElkiesSourceSamePointCall.sourceSameCall, leftCall]
      rfl
  | ok leftZero =>
      cases rightCall : statelessStep p initial norm
          (coordinate p right.z) with
      | error failed =>
          simp [SchoofIntegerZeroCacheSame.sourceSame,
            SEAElkiesSourceSamePointCall.sourceSameCall,
            leftCall, rightCall]
          rfl
      | ok rightZero =>
          cases leftZero <;> cases rightZero
          · cases xCall : statelessStep p initial norm
              (coordinate p (qsameCrossX psi f left right)) with
            | error failed =>
                simp [SchoofIntegerZeroCacheSame.sourceSame,
                  SEAElkiesSourceSamePointCall.sourceSameCall,
                  leftCall, rightCall, xCall]
                rfl
            | ok sameX =>
                cases sameX
                · simp [SchoofIntegerZeroCacheSame.sourceSame,
                    SEAElkiesSourceSamePointCall.sourceSameCall,
                    leftCall, rightCall, xCall]
                  rfl
                · cases yCall : statelessStep p initial norm
                    (coordinate p (qsameCrossY psi f left right)) with
                  | error failed =>
                      simp [SchoofIntegerZeroCacheSame.sourceSame,
                        SEAElkiesSourceSamePointCall.sourceSameCall,
                        leftCall, rightCall, xCall, yCall]
                      rfl
                  | ok sameY =>
                      cases sameY <;>
                        simp [SchoofIntegerZeroCacheSame.sourceSame,
                          SEAElkiesSourceSamePointCall.sourceSameCall,
                          leftCall, rightCall, xCall, yCall] <;> rfl
          all_goals simp [SchoofIntegerZeroCacheSame.sourceSame,
            SEAElkiesSourceSamePointCall.sourceSameCall,
            leftCall, rightCall] ; rfl

theorem cachedSame_sourceCall (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) :
    (cachedSame p initial norm cache psi f left right).map
      (fun returned => SchoofIntegerZeroCacheSame.result returned.1) =
    SEAElkiesSourceSamePointCall.sourceSameCall psi f
      (fun value => statelessStep p initial norm (coordinate p value))
      left right := by
  rw [cachedSame, SchoofIntegerZeroCacheSame.cached_source_result]
  exact sourceSame_eq_sourceCall p initial norm psi f left right

theorem cachedSame_sourceReturn (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) :
    SEAElkiesSourceSamePointCall.optionOfCall
      ((cachedSame p initial norm cache psi f left right).map
        (fun returned => SchoofIntegerZeroCacheSame.result returned.1)) =
    SEAElkiesSamePointHost.sourceSameReturn psi f
      (SEAElkiesSourceSamePointCall.zeroOption
        (fun value => statelessStep p initial norm (coordinate p value)))
      left right := by
  rw [cachedSame_sourceCall]
  exact SEAElkiesSourceSamePointCall.source_same_call_to_return psi f
    (fun value => statelessStep p initial norm (coordinate p value))
    left right

theorem first_split_iff (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) (failed : Coordinate) :
    cachedSame p initial norm cache psi f left right = .error failed ↔
      statelessSame p initial norm psi f left right = .error failed :=
  SchoofIntegerZeroCacheSame.first_split_iff p initial norm cache
    (coordinate p left.z) (coordinate p right.z)
    (coordinate p (qsameCrossX psi f left right))
    (coordinate p (qsameCrossY psi f left right)) failed

theorem first_split_is_source_operand (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm)
    (psi f : Polynomial (ZMod p))
    (left right : RawPoint (K := ZMod p)) (failed : Coordinate)
    (returned : cachedSame p initial norm cache psi f left right =
      .error failed) :
    failed = coordinate p left.z ∨ failed = coordinate p right.z ∨
      failed = coordinate p (qsameCrossX psi f left right) ∨
      failed = coordinate p (qsameCrossY psi f left right) :=
  SchoofIntegerZeroCacheSame.first_split_is_tested_operand p initial norm
    cache (coordinate p left.z) (coordinate p right.z)
    (coordinate p (qsameCrossX psi f left right))
    (coordinate p (qsameCrossY psi f left right)) failed returned

end Cryptopals.SEAElkiesSourceSameCacheFlow
