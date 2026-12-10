import Fault66NativeManualAffineAdd
import Fault66NativeScalarLoop
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! The low-bit-first scalar loop with an explicit manual-inverse failure
channel. For represented points of a prime-field curve, each reached add and
double succeeds and the final raw coordinates encode scalar multiplication. -/
namespace Cryptopals.Fault66NativeManualAffineScale

open Cryptopals.AffinePointArithmetic
open Cryptopals.Fault66NativeManualAffineAdd
open Cryptopals.Fault66NativeScalarLoop

variable (p : Nat) [Fact (Nat.Prime p)]

def sourceScaleLoop (a : ZMod p) :
    Nat → Raw (ZMod p) → Raw (ZMod p) → Except Unit (Raw (ZMod p))
  | 0, result, _ => .ok result
  | scalar + 1, result, addend =>
      let updated :=
        if (scalar + 1) % 2 = 1 then sourceAdd p a result addend
        else .ok result
      match updated with
      | .error error => .error error
      | .ok nextResult =>
          match sourceAdd p a addend addend with
          | .error error => .error error
          | .ok nextAddend =>
              sourceScaleLoop a ((scalar + 1) / 2) nextResult nextAddend
termination_by scalar _ _ => scalar
decreasing_by omega

theorem source_scale_loop_eq_group (a b : ZMod p) (scalar : Nat)
    (result addend : (curve a b).Point) :
    sourceScaleLoop p a scalar (encode result) (encode addend) =
      .ok (encode (binaryScaleLoop scalar result addend)) := by
  induction scalar using Nat.strong_induction_on generalizing result addend with
  | h scalar ih =>
      cases scalar with
      | zero => simp [sourceScaleLoop, binaryScaleLoop]
      | succ n =>
          have updated :
              (if (n + 1) % 2 = 1 then
                  sourceAdd p a (encode result) (encode addend)
                else .ok (encode result)) =
                .ok (encode (if (n + 1) % 2 = 1 then
                  result + addend else result)) := by
            split_ifs <;> simp [source_add_eq_group]
          have doubled : sourceAdd p a (encode addend) (encode addend) =
              .ok (encode (addend + addend)) :=
            source_add_eq_group p a b addend addend
          rw [sourceScaleLoop, binaryScaleLoop]
          simp only [Nat.succ_ne_zero, ↓reduceIte]
          rw [updated, doubled]
          exact ih ((n + 1) / 2) (by omega)
            (if (n + 1) % 2 = 1 then result + addend else result)
            (addend + addend)

def sourceScale (a : ZMod p) (base : Raw (ZMod p))
    (scalar : Nat) : Except Unit (Raw (ZMod p)) :=
  sourceScaleLoop p a scalar none base

theorem source_scale_eq_group (a b : ZMod p)
    (base : (curve a b).Point) (scalar : Nat) :
    sourceScale p a (encode base) scalar =
      .ok (encode (scalar • base)) := by
  change sourceScaleLoop p a scalar (encode (0 : (curve a b).Point))
    (encode base) = .ok (encode (scalar • base))
  rw [source_scale_loop_eq_group]
  have group : binaryScaleLoop scalar (0 : (curve a b).Point) base =
      scalar • base := by
    simpa [binaryScale] using binary_scale_meaning base scalar
  rw [group]

end Cryptopals.Fault66NativeManualAffineScale
