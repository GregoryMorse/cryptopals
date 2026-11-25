import ConcreteCurve

set_option autoImplicit false

namespace Cryptopals.Fault66IntegerRhs

open Cryptopals.ConcreteCurve

private abbrev prime : Nat := 233970423115425145524320034830162017933

/-- The signed integer polynomial used by both Python and C# point lifts. -/
def rhsInt (x : Nat) : Int :=
  (x : Int) ^ 3 - 95051 * (x : Int) + 11279326

/-- Python `%` and the C# nonnegative modular reduction return this
    canonical natural representative of the signed polynomial. -/
def rhsReduced (x : Nat) : Nat :=
  (rhsInt x % (prime : Int)).toNat

theorem rhs_int_cast (x : Nat) :
    (rhsInt x : F) =
      (x : F) ^ 3 - 95051 * (x : F) + 11279326 := by
  simp [rhsInt]

theorem rhs_reduced_eq_val (x : Nat) :
    rhsReduced x = (rhsInt x : F).val := by
  have valCast : ((rhsInt x : F).val : Int) =
      rhsInt x % (prime : Int) :=
    ZMod.val_intCast (n := prime) (rhsInt x)
  unfold rhsReduced
  omega

theorem rhs_reduced_bound (x : Nat) : rhsReduced x < prime := by
  rw [rhs_reduced_eq_val]
  exact ZMod.val_lt (rhsInt x : F)

theorem rhs_reduced_cast (x : Nat) :
    ((rhsReduced x : Nat) : F) =
      (x : F) ^ 3 - 95051 * (x : F) + 11279326 := by
  rw [rhs_reduced_eq_val, ZMod.natCast_zmod_val]
  exact rhs_int_cast x

theorem normalized_x_cast (x : Nat) :
    (((x % prime : Nat) : F)) = (x : F) := by
  exact ZMod.natCast_mod x prime

theorem normalized_rhs_cast (x : Nat) :
    ((rhsReduced (x % prime) : Nat) : F) =
      (x : F) ^ 3 - 95051 * (x : F) + 11279326 := by
  rw [rhs_reduced_cast, normalized_x_cast]

end Cryptopals.Fault66IntegerRhs
