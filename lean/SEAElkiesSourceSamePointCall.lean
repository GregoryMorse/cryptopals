import SEAElkiesSamePointHost
import SEAElkiesSourceComparisonBridge

set_option autoImplicit false

/-! The source `same_point` control flow, with each zero test able to
return a Boolean or request a certified component split. It tests the
two infinity coordinates, then the x cross-product, then y only when
the x coordinates agree. -/
namespace Cryptopals.SEAElkiesSourceSamePointCall

open Polynomial SchoofPairProjective
open SchoofTorsionRing (Pair)

def optionOfCall {S A : Type*} : Except S A → Option A
  | .error _ => none
  | .ok value => some value

def zeroOption {F S : Type*} [Field F]
    (zeroCall : Pair F[X] → Except S Bool) (value : Pair F[X]) : Option Bool :=
  optionOfCall (zeroCall value)

noncomputable def sourceSameCall {F S : Type*} [Field F]
    (psi f : F[X]) (zeroCall : Pair F[X] → Except S Bool)
    (left right : RawPoint (K := F)) : Except S Bool := do
  let leftZero ← zeroCall left.z
  let rightZero ← zeroCall right.z
  if leftZero || rightZero then
    return leftZero && rightZero
  let sameX ← zeroCall (qsameCrossX psi f left right)
  if !sameX then
    return false
  zeroCall (qsameCrossY psi f left right)

theorem source_same_call_to_return {F S : Type*} [Field F]
    (psi f : F[X]) (zeroCall : Pair F[X] → Except S Bool)
    (left right : RawPoint (K := F)) :
    optionOfCall (sourceSameCall psi f zeroCall left right) =
      SEAElkiesSamePointHost.sourceSameReturn psi f
        (zeroOption zeroCall) left right := by
  cases leftCall : zeroCall left.z with
  | error split =>
      simp [sourceSameCall, SEAElkiesSamePointHost.sourceSameReturn,
        zeroOption, optionOfCall, leftCall] ; rfl
  | ok leftZero =>
      cases rightCall : zeroCall right.z with
      | error split =>
          simp [sourceSameCall, SEAElkiesSamePointHost.sourceSameReturn,
            zeroOption, optionOfCall, leftCall, rightCall] ; rfl
      | ok rightZero =>
          cases leftZero with
          | true =>
              cases rightZero <;>
                simp [sourceSameCall, SEAElkiesSamePointHost.sourceSameReturn,
                  zeroOption, optionOfCall, leftCall, rightCall] <;> rfl
          | false =>
              cases rightZero with
              | true =>
                  simp [sourceSameCall, SEAElkiesSamePointHost.sourceSameReturn,
                    zeroOption, optionOfCall, leftCall, rightCall] ; rfl
              | false =>
                  cases xCall : zeroCall (qsameCrossX psi f left right) with
                  | error split =>
                      simp [sourceSameCall, SEAElkiesSamePointHost.sourceSameReturn,
                        zeroOption, optionOfCall, leftCall, rightCall, xCall] ; rfl
                  | ok sameX =>
                      cases sameX with
                      | false =>
                          simp [sourceSameCall, SEAElkiesSamePointHost.sourceSameReturn,
                            zeroOption, optionOfCall, leftCall, rightCall, xCall] ; rfl
                      | true =>
                          cases yCall : zeroCall (qsameCrossY psi f left right) with
                          | error split =>
                              simp [sourceSameCall,
                                SEAElkiesSamePointHost.sourceSameReturn,
                                zeroOption, optionOfCall, leftCall, rightCall,
                                xCall, yCall] ; rfl
                          | ok sameY =>
                              simp [sourceSameCall,
                                SEAElkiesSamePointHost.sourceSameReturn,
                                zeroOption, optionOfCall, leftCall, rightCall,
                                xCall, yCall] ; rfl

theorem source_same_call_refines {F S : Type*} [Field F]
    (psi f : F[X]) (zeroCall : Pair F[X] → Except S Bool)
    (left right : RawPoint (K := F)) (result : Bool)
    (returned : sourceSameCall psi f zeroCall left right = .ok result) :
    SEAElkiesSamePointHost.sourceSameReturn psi f
      (zeroOption zeroCall) left right = some result := by
  rw [← source_same_call_to_return]
  simp [optionOfCall, returned]

end Cryptopals.SEAElkiesSourceSamePointCall
