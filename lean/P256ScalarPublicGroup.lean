import P256ScalarByteReduction
import P256ScalarGroupComplete

set_option autoImplicit false

/-! Public big-endian scalar normalization stays separate from the
unreduced internal 256-bit API. Periodicity requires an explicit proved
annihilator for the input point, rather than silently assuming its order. -/
namespace Cryptopals.P256ScalarPublicGroup

open P256ScalarByteReduction P256ScalarGroupPrimitives P256CarryFault
open P256PointAlgebra (Point)

def reference (order : Nat) (bytes : List (Fin 256)) : Nat :=
  let scalar := value bytes 0
  if scalar < order then scalar else scalar % order

def run (input : Point Nat) (order : Nat) (bytes : List (Fin 256)) : Option (Point Nat) :=
  P256ScalarComplete.run input (reduceBytes order bytes 0)

theorem manual_equals_reference (order : Nat) (bytes : List (Fin 256)) (positive : 0 < order) :
    reduceBytes order bytes 0 = reference order bytes := by
  rw [reduced_scalar order bytes positive]
  dsimp only [reference]
  split_ifs with small
  · exact Nat.mod_eq_of_lt small
  · rfl

theorem periodic {G : Type*} [AddGroup G] (P : G) (order scalar : Nat) (annihilates : order • P = 0) :
    ((scalar % order : Nat) : Int) • P = (scalar : Int) • P := by
  simp only [natCast_zsmul]
  have division := Nat.mod_add_div scalar order
  have result := congrArg (fun coefficient : Nat => coefficient • P) division
  simpa only [add_nsmul, mul_nsmul, annihilates, smul_zero, add_zero] using result

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

theorem complete_reduced_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (within : P256TableRaw.IntegerBound input)
    (order : Nat) (positive : 0 < order) (orderBound : order ≤ limbModulus) (bytes : List (Fin 256))
    (checked : P256ScalarGroupComplete.check input (P256CarryLimb.unpack (reduceBytes order bytes 0)) = true)
    (represents : Rep b input P) :
    ∃ output, run input order bytes = some output ∧ P256TableRaw.IntegerBound output ∧
      Rep b output (((value bytes 0 % order : Nat) : Int) • P) := by
  have result := P256ScalarGroupComplete.complete_api_group b input P (reduceBytes order bytes 0)
    ⟨within, scalar_width order bytes positive orderBound⟩ checked represents
  simpa only [run, reduced_scalar order bytes positive] using result

theorem complete_public_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (within : P256TableRaw.IntegerBound input)
    (order : Nat) (positive : 0 < order) (orderBound : order ≤ limbModulus) (bytes : List (Fin 256))
    (annihilates : order • P = 0)
    (checked : P256ScalarGroupComplete.check input (P256CarryLimb.unpack (reduceBytes order bytes 0)) = true)
    (represents : Rep b input P) :
    ∃ output, run input order bytes = some output ∧ P256TableRaw.IntegerBound output ∧
      Rep b output ((value bytes 0 : Int) • P) := by
  simpa only [periodic P order (value bytes 0) annihilates] using
    complete_reduced_group b input P within order positive orderBound bytes checked represents

end Cryptopals.P256ScalarPublicGroup
