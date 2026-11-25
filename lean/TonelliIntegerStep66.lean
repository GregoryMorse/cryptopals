import PrimeRootManualCriterion66
import TonelliStepInvariant66

set_option autoImplicit false

namespace Cryptopals.TonelliIntegerStep66

open Cryptopals.ModularArithmetic Cryptopals.PrimeRootManualCriterion66
open Cryptopals.TonelliStepInvariant66

/-- The integer adjustment computed by handwritten modular powers is the
    exact field adjustment in the Tonelli step. -/
theorem adjustment_cast (p : Nat) [Fact p.Prime]
    (factor : Nat) (factorBound : factor < p) (exponent index : Nat) :
    ((powMod factor (2 ^ (exponent - index - 1)) p : Nat) : ZMod p) =
      adjustment (factor : ZMod p) exponent index := by
  have factorVal : (factor : ZMod p).val = factor :=
    ZMod.val_natCast_of_lt factorBound
  simpa only [adjustment, factorVal] using
    pow_mod_cast p (factor : ZMod p) (2 ^ (exponent - index - 1))

/-- The three integer modulo assignments in Python and C# implement the
    three field updates in the abstract Tonelli transition. -/
theorem integer_updates_refine (p : Nat) [Fact p.Prime]
    (root residue factor : Nat) (factorBound : factor < p)
    (exponent index : Nat) :
    let adj := powMod factor (2 ^ (exponent - index - 1)) p
    let fieldAdj := adjustment (factor : ZMod p) exponent index
    (((root * adj) % p : Nat) : ZMod p) =
        (root : ZMod p) * fieldAdj ∧
      (((residue * adj * adj) % p : Nat) : ZMod p) =
        (residue : ZMod p) * fieldAdj ^ 2 ∧
      (((adj * adj) % p : Nat) : ZMod p) = fieldAdj ^ 2 := by
  dsimp
  have adjCast := adjustment_cast p factor factorBound exponent index
  constructor
  · rw [ZMod.natCast_mod, Nat.cast_mul, adjCast]
  constructor
  · rw [ZMod.natCast_mod, Nat.cast_mul, Nat.cast_mul, adjCast, pow_two]
    ac_rfl
  · rw [ZMod.natCast_mod, Nat.cast_mul, adjCast, pow_two]

/-- All three integer assignments remain canonical representatives below
    the prime, so the field join can be reused at every later loop step. -/
theorem integer_updates_bounded (p : Nat) [Fact p.Prime]
    (root residue factor : Nat) (exponent index : Nat) :
    let adj := powMod factor (2 ^ (exponent - index - 1)) p
    (root * adj) % p < p ∧
      (residue * adj * adj) % p < p ∧
      (adj * adj) % p < p := by
  dsimp
  have positive : 0 < p := (Fact.out : p.Prime).pos
  exact ⟨Nat.mod_lt _ positive, Nat.mod_lt _ positive,
    Nat.mod_lt _ positive⟩

/-- The inner loop's integer squaring and reduction has the same field
    value as squaring and remains a canonical integer representative. -/
theorem integer_scan_square_refines (p : Nat) [Fact p.Prime]
    (square : Nat) :
    (((square * square) % p : Nat) : ZMod p) =
        (square : ZMod p) ^ 2 ∧
      (square * square) % p < p := by
  constructor
  · rw [ZMod.natCast_mod, Nat.cast_mul, pow_two]
  · exact Nat.mod_lt _ (Fact.out : p.Prime).pos

/-- Initial handwritten powers also lie below the modulus; together with
    `integer_updates_bounded`, this supplies the loop's range invariant. -/
theorem integer_initial_bounded (p : Nat) [Fact p.Prime]
    (value nonresidue odd : Nat) :
    powMod value ((odd + 1) / 2) p < p ∧
      powMod value odd p < p ∧
      powMod nonresidue odd p < p := by
  have positive : 0 < p := (Fact.out : p.Prime).pos
  exact ⟨powMod_bound _ _ _ positive, powMod_bound _ _ _ positive,
    powMod_bound _ _ _ positive⟩

end Cryptopals.TonelliIntegerStep66
