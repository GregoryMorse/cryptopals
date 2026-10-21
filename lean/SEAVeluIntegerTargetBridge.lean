import SEAVeluSourceArrayHead
import SchoofIntBridge

set_option autoImplicit false

/-! The actual host calculation reduces each intermediate Newton sum
modulo p. Casting its integer result to ZMod p agrees with the
field-reduced array target used in the quotient proof. -/
namespace Cryptopals.SEAVeluIntegerTargetBridge

open SchoofIntBridge SEAVeluSourceArrayHead

def integerTarget (p : Nat) (a b : Int) (coefficients : List Int) :
    Prod Int (Prod Int Int) :=
  let d := coefficients.length - 1
  let c1 := if 1 <= d then coefficients.getD (d - 1) 0 % (p : Int) else 0
  let c2 := if 2 <= d then coefficients.getD (d - 2) 0 % (p : Int) else 0
  let c3 := if 3 <= d then coefficients.getD (d - 3) 0 % (p : Int) else 0
  let s1 := (-c1) % (p : Int)
  let s2 := (c1 * c1 - 2 * c2) % (p : Int)
  let s3 := (-c1 * s2 - c2 * s1 - 3 * c3) % (p : Int)
  ((a - 5 * (6 * s2 + 2 * a * d)) % (p : Int),
   (b - 7 * (10 * s3 + 6 * a * s1 + 4 * b * d)) % (p : Int), s1)

def castTarget (p : Nat) (target : Prod Int (Prod Int Int)) :
    Prod (ZMod p) (Prod (ZMod p) (ZMod p)) :=
  ((target.1 : ZMod p), (target.2.1 : ZMod p),
    (target.2.2 : ZMod p))

theorem castCoefficients_getD (p : Nat) (values : List Int) (i : Nat) :
    ((values.getD i 0 : Int) : ZMod p) =
      (castCoefficients p values).getD i 0 := by
  induction values generalizing i with
  | nil => simp [castCoefficients]
  | cons head tail ih =>
    cases i with
    | zero => rfl
    | succ i => simpa [castCoefficients] using ih i

theorem integer_target_cast (p : Nat) (a b : Int)
    (coefficients : List Int) :
    castTarget p (integerTarget p a b coefficients) =
      sourceArrayTarget (a : ZMod p) (b : ZMod p)
        (castCoefficients p coefficients) := by
  simp only [integerTarget, castTarget, sourceArrayTarget,
    castCoefficients_length, Int.cast_ite, cast_mod,
    Int.cast_add, Int.cast_sub, Int.cast_mul, Int.cast_neg,
    Int.cast_ofNat, Int.cast_natCast, Int.cast_zero,
    castCoefficients_getD]

end Cryptopals.SEAVeluIntegerTargetBridge
