import SEAEtaSourceLoop
import Mathlib.RingTheory.PowerSeries.Substitution

/-! The source's `_substitute(eta, ell, precision)` array is the retained
prefix of formal substitution `E(q^ell)` for Euler's eta unit `E(q)`. -/

namespace Cryptopals.SEAEtaSubstitution

open Cryptopals.SEAEtaSourceLoop

variable {R : Type*} [CommRing R]

def sourceSubstitute (precision ell n : Nat) : R :=
  if n % ell = 0 then (whileCell precision (n / ell) : R) else 0

theorem source_substitute_correct (precision ell n : Nat)
    (positivePrecision : 0 < precision) (positiveEll : 0 < ell)
    (inside : n < precision) :
    sourceSubstitute (R := R) precision ell n =
      PowerSeries.coeff n
        (PowerSeries.subst (PowerSeries.X ^ ell)
          (PowerSeries.pentagonalSeries R)) := by
  have divisor : ell ≠ 0 := Nat.ne_of_gt positiveEll
  rw [PowerSeries.coeff_subst_X_pow divisor]
  by_cases divisible : ell ∣ n
  · have quotientInside : n / ell < precision :=
      lt_of_le_of_lt (Nat.div_le_self n ell) inside
    simp [sourceSubstitute, Nat.mod_eq_zero_of_dvd divisible, divisible,
      while_cell_cast precision (n / ell) positivePrecision quotientInside]
  · have remainder : n % ell ≠ 0 := by
      intro zero
      exact divisible (Nat.dvd_of_mod_eq_zero zero)
    simp [sourceSubstitute, divisible, remainder]

end Cryptopals.SEAEtaSubstitution
