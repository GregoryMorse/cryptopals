import BinaryScalarLoop

set_option autoImplicit false

/-! Natural and signed scalar programs built from the proved manual
affine addition. Every reached accumulator/addend remains a genuine curve
point, so the actual Euclidean denominator checks never reject. -/
namespace Cryptopals.AffineScalarArithmetic

open Cryptopals.AffinePointArithmetic
open Cryptopals.BinaryScalarLoop

variable (p : Nat) [Fact (Nat.Prime p)]

def natural (a : ZMod p) (point : Raw (ZMod p)) (scalar : Nat) : Except Unit (Raw (ZMod p)) :=
  loop (Cryptopals.AffineManualAddition.add p a) scalar none point

def signed (a : ZMod p) (point : Raw (ZMod p)) : Int → Except Unit (Raw (ZMod p))
  | .ofNat scalar => natural p a point scalar
  | .negSucc scalar => natural p a (negate point) (scalar + 1)

theorem reached_loop (a b : ZMod p) (scalar : Nat) (accumulator addend : (curve a b).Point) :
    loop (Cryptopals.AffineManualAddition.add p a) scalar (encode accumulator) (encode addend) =
      .ok (encode (accumulator + scalar • addend)) :=
  loop_exact encode (Cryptopals.AffineManualAddition.add p a)
    (Cryptopals.AffineManualAddition.add_group p a b) scalar accumulator addend

theorem natural_exact (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    natural p a (encode point) scalar = .ok (encode (scalar • point)) := by
  have result := reached_loop p a b scalar 0 point
  simpa only [natural, encode_zero, zero_add] using result

theorem signed_exact (a b : ZMod p) (point : (curve a b).Point) (scalar : Int) :
    signed p a (encode point) scalar = .ok (encode (scalar • point)) := by
  cases scalar with
  | ofNat scalar => simpa only [signed, Int.ofNat_eq_natCast, natCast_zsmul] using natural_exact p a b point scalar
  | negSucc scalar =>
      rw [signed, encode_negate, natural_exact, negSucc_zsmul, neg_nsmul]

theorem natural_ne_error (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    natural p a (encode point) scalar ≠ .error () := by
  rw [natural_exact]
  intro impossible
  cases impossible

theorem signed_ne_error (a b : ZMod p) (point : (curve a b).Point) (scalar : Int) :
    signed p a (encode point) scalar ≠ .error () := by
  rw [signed_exact]
  intro impossible
  cases impossible

theorem zero_scalar (a b : ZMod p) (point : (curve a b).Point) : natural p a (encode point) 0 = .ok none := by
  rw [natural_exact, zero_nsmul, encode_zero]

theorem identity_scalar (a b : ZMod p) (scalar : Int) : signed p a (encode (0 : (curve a b).Point)) scalar = .ok none := by
  rw [signed_exact, zsmul_zero, encode_zero]

theorem signed_negation (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    signed p a (encode point) (-(scalar : Int)) = natural p a (negate (encode point)) scalar := by
  rw [signed_exact, encode_negate, natural_exact]
  simp only [neg_zsmul, natCast_zsmul, neg_nsmul]

theorem repeated_addition (a b : ZMod p) (point : (curve a b).Point) (left right : Nat) :
    ((natural p a (encode point) left).bind fun first =>
      (natural p a (encode point) right).bind fun second =>
        Cryptopals.AffineManualAddition.add p a first second) = natural p a (encode point) (left + right) := by
  rw [natural_exact, natural_exact, natural_exact]
  change Cryptopals.AffineManualAddition.add p a (encode (left • point)) (encode (right • point)) = _
  rw [Cryptopals.AffineManualAddition.add_group, add_nsmul]

theorem scalar_composition (a b : ZMod p) (point : (curve a b).Point) (left right : Nat) :
    ((natural p a (encode point) right).bind fun scaled => natural p a scaled left) =
      natural p a (encode point) (left * right) := by
  rw [natural_exact, natural_exact]
  change natural p a (encode (right • point)) left = _
  rw [natural_exact, ← mul_nsmul, Nat.mul_comm]

end Cryptopals.AffineScalarArithmetic
