import RSA61CrtEuclidCoreWork

set_option autoImplicit false
set_option Elab.async false

/-! Signed operands in one compatible generalized-CRT update. -/
namespace Cryptopals.RSA61CrtSignedBounds

theorem difference_abs_bound (x residue : Int) (cap : Nat)
    (xRange : 0 <= x ∧ x < (cap : Int))
    (residueRange : 0 <= residue ∧ residue < (cap : Int)) :
    (residue - x).natAbs < cap := by
  omega

theorem compatible_quotient_abs_bound (x residue : Int)
    (common cap : Nat)
    (xRange : 0 <= x ∧ x < (cap : Int))
    (residueRange : 0 <= residue ∧ residue < (cap : Int))
    (compatible : (residue - x) % (common : Int) = 0) :
    ((residue - x) / (common : Int)).natAbs < cap := by
  have divisible : (common : Int) ∣ (residue - x) :=
    Int.dvd_of_emod_eq_zero compatible
  rw [Int.natAbs_ediv_of_dvd divisible, Int.natAbs_natCast]
  exact (Nat.div_le_self _ _).trans_lt
    (difference_abs_bound x residue cap xRange residueRange)

end Cryptopals.RSA61CrtSignedBounds
