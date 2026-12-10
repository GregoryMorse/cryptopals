import Fault66NativeScalarLoop
import AffinePointArithmetic
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! The hosts represent infinity as an absent coordinate pair and perform
low-bit-first double-and-add using the explicit affine formulas. This module
composes the generic scalar-loop theorem with the existing all-branch affine
addition theorem. It does not interpret Python or C# runtime semantics. -/
namespace Cryptopals.Fault66NativeAffineScalar

open Cryptopals.AffinePointArithmetic
open Cryptopals.Fault66NativeScalarLoop

variable {F : Type*} [Field F] [DecidableEq F]

def rawScaleLoop (a : F) : Nat → Raw F → Raw F → Raw F
  | 0, result, _ => result
  | scalar + 1, result, addend =>
      rawScaleLoop a ((scalar + 1) / 2)
        (if (scalar + 1) % 2 = 1 then add a result addend else result)
        (add a addend addend)
termination_by scalar _ _ => scalar
decreasing_by omega

theorem raw_scale_loop_commutes (a b : F) (scalar : Nat)
    (result addend : (curve a b).Point) :
    rawScaleLoop a scalar (encode result) (encode addend) =
      encode (binaryScaleLoop scalar result addend) := by
  induction scalar using Nat.strong_induction_on generalizing result addend with
  | h scalar ih =>
      by_cases empty : scalar = 0
      · subst scalar
        simp [rawScaleLoop, binaryScaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        have updated :
            (if scalar % 2 = 1 then
                add a (encode result) (encode addend)
              else encode result) =
              encode (if scalar % 2 = 1 then result + addend else result) := by
          split_ifs <;> simp [encode_add]
        have doubled : add a (encode addend) (encode addend) =
            encode (addend + addend) := encode_add a b addend addend
        cases scalar with
        | zero => contradiction
        | succ n =>
            rw [rawScaleLoop, binaryScaleLoop]
            simp only [Nat.succ_ne_zero, ↓reduceIte]
            rw [updated, doubled]
            exact ih ((n + 1) / 2) (by omega)
              (if (n + 1) % 2 = 1 then result + addend else result)
              (addend + addend)

def rawScale (a : F) (base : Raw F) (scalar : Nat) : Raw F :=
  rawScaleLoop a scalar none base

theorem raw_scale_eq_group (a b : F)
    (base : (curve a b).Point) (scalar : Nat) :
    rawScale a (encode base) scalar = encode (scalar • base) := by
  change rawScaleLoop a scalar (encode (0 : (curve a b).Point))
    (encode base) = encode (scalar • base)
  rw [raw_scale_loop_commutes]
  have group : binaryScaleLoop scalar (0 : (curve a b).Point) base =
      scalar • base := by
    simpa [binaryScale] using binary_scale_meaning base scalar
  rw [group]

end Cryptopals.Fault66NativeAffineScalar
