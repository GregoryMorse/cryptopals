import AffineCanonicalCoordinates
import BinaryScalarCounts

set_option autoImplicit false

/-! The complete binary scalar program on canonical integer coordinates.
Every reached addition uses the explicit manual Euclid route. Computed
answers, both scalar signs and exact operation counts share one group law. -/
namespace Cryptopals.CanonicalScalarArithmetic

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)]

def natural (a : ZMod p) (point : Raw Nat) (scalar : Nat) : Except Unit (Raw Nat) :=
  Cryptopals.BinaryScalarLoop.loop (addCoordinates p a) scalar none point

def signed (a : ZMod p) (point : Raw Nat) : Int → Except Unit (Raw Nat)
  | .ofNat scalar => natural p a point scalar
  | .negSucc scalar => natural p a (negateCoordinates p point) (scalar + 1)

def countedNatural (a : ZMod p) (point : Raw Nat) (scalar : Nat) : Except Unit (Raw Nat × (Nat × Nat)) :=
  Cryptopals.BinaryScalarCounts.counted (addCoordinates p a) scalar none point

theorem natural_exact (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    natural p a (pointCoordinates p point) scalar = .ok (pointCoordinates p (scalar • point)) := by
  have result := Cryptopals.BinaryScalarLoop.loop_exact (pointCoordinates p) (addCoordinates p a)
    (add_coordinates_group p a b) scalar 0 point
  simpa only [natural, pointCoordinates, encode_zero, exportCoordinates, Option.map_none, zero_add] using result

theorem signed_exact (a b : ZMod p) (point : (curve a b).Point) (scalar : Int) :
    signed p a (pointCoordinates p point) scalar = .ok (pointCoordinates p (scalar • point)) := by
  cases scalar with
  | ofNat scalar => simpa only [signed, Int.ofNat_eq_natCast, natCast_zsmul] using natural_exact p a b point scalar
  | negSucc scalar => rw [signed, point_coordinates_negate, natural_exact, negSucc_zsmul, neg_nsmul]

theorem counted_exact (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    countedNatural p a (pointCoordinates p point) scalar =
      .ok (pointCoordinates p (scalar • point), Cryptopals.BinaryScalarLoop.counts scalar) := by
  have result := Cryptopals.BinaryScalarCounts.counted_exact (pointCoordinates p) (addCoordinates p a)
    (add_coordinates_group p a b) scalar 0 point
  simpa only [countedNatural, pointCoordinates, encode_zero, exportCoordinates, Option.map_none, zero_add] using result

theorem counted_budget (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    ∃ calls ≤ 2 * scalar.size, countedNatural p a (pointCoordinates p point) scalar =
      .ok (pointCoordinates p (scalar • point), scalar.size, calls) := by
  have result := Cryptopals.BinaryScalarCounts.counted_budget (pointCoordinates p) (addCoordinates p a)
    (add_coordinates_group p a b) scalar 0 point
  simpa only [countedNatural, pointCoordinates, encode_zero, exportCoordinates, Option.map_none, zero_add] using result

theorem natural_canonical (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    ∃ result, natural p a (pointCoordinates p point) scalar = .ok result ∧ Canonical p result :=
  ⟨pointCoordinates p (scalar • point), natural_exact p a b point scalar,
    point_coordinates_canonical p a b (scalar • point)⟩

theorem signed_canonical (a b : ZMod p) (point : (curve a b).Point) (scalar : Int) :
    ∃ result, signed p a (pointCoordinates p point) scalar = .ok result ∧ Canonical p result :=
  ⟨pointCoordinates p (scalar • point), signed_exact p a b point scalar,
    point_coordinates_canonical p a b (scalar • point)⟩

theorem natural_field_agreement (a b : ZMod p) (point : (curve a b).Point) (scalar : Nat) :
    natural p a (pointCoordinates p point) scalar =
      (Cryptopals.AffineScalarArithmetic.natural p a (encode point) scalar).map (exportCoordinates p) := by
  rw [natural_exact, Cryptopals.AffineScalarArithmetic.natural_exact]
  rfl

theorem signed_field_agreement (a b : ZMod p) (point : (curve a b).Point) (scalar : Int) :
    signed p a (pointCoordinates p point) scalar =
      (Cryptopals.AffineScalarArithmetic.signed p a (encode point) scalar).map (exportCoordinates p) := by
  rw [signed_exact, Cryptopals.AffineScalarArithmetic.signed_exact]
  rfl

theorem source_zero_scalar (a b : ZMod p) (point : (curve a b).Point) :
    natural p a (pointCoordinates p point) 0 = .ok none := by
  rw [natural_exact, zero_nsmul]
  rfl

theorem source_identity (a b : ZMod p) (scalar : Int) :
    signed p a (pointCoordinates p (0 : (curve a b).Point)) scalar = .ok none := by
  rw [signed_exact, zsmul_zero]
  rfl

end Cryptopals.CanonicalScalarArithmetic
