import ModularArithmetic

namespace Cryptopals.RSA
open Cryptopals.ModularArithmetic

/-- Euclidean recurrence, with signed Bézout coefficients. -/
def extendedGcd (a b : Nat) : Nat × Int × Int :=
  if _zero : b = 0 then (a, 1, 0)
  else
    let next := extendedGcd b (a % b)
    (next.1, next.2.2, next.2.1 - (a / b : Nat) * next.2.2)
termination_by b
decreasing_by exact Nat.mod_lt _ (by omega)

theorem extended_gcd_correct (a b : Nat) :
    (extendedGcd a b).1 = Nat.gcd a b ∧
    (a : Int) * (extendedGcd a b).2.1 + (b : Int) * (extendedGcd a b).2.2 =
      (extendedGcd a b).1 := by
  induction b using Nat.strongRecOn generalizing a with
  | ind b ih =>
      by_cases zero : b = 0
      · subst b
        simp [extendedGcd]
      · have smaller := ih (a % b) (Nat.mod_lt _ (by omega)) b
        rw [extendedGcd, dite_eq_right zero]
        dsimp only
        constructor
        · rw [smaller.1, Nat.gcd_comm b (a % b)]
          exact (Nat.gcd_rec b a).symm.trans (Nat.gcd_comm b a)
        · have decomposition : (a : Int) = (a / b : Nat) * (b : Int) + (a % b : Nat) := by
            rw [← Int.natCast_mul, ← Int.natCast_add, Nat.mul_comm (a / b) b, Nat.div_add_mod]
          have bezout := smaller.2
          grind

def inverse (a modulus : Nat) : Int := (extendedGcd a modulus).2.1 % (modulus : Int)

theorem inverse_correct (a modulus : Nat) (large : 1 < modulus)
    (coprime : Nat.gcd a modulus = 1) : ((a : Int) * inverse a modulus) % (modulus : Int) = 1 := by
  have result := extended_gcd_correct a modulus
  have bezout : (a : Int) * (extendedGcd a modulus).2.1 +
      (modulus : Int) * (extendedGcd a modulus).2.2 = 1 := by
    rw [result.1, coprime] at result
    exact result.2
  have reduced := congrArg (fun z : Int => z % (modulus : Int)) bezout
  simp only [Int.add_emod, Int.mul_emod_right, Int.add_zero, Int.emod_emod] at reduced
  unfold inverse
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
  rw [reduced]
  exact Int.emod_eq_of_lt (by omega) (by omega)

theorem inverse_bounds (a modulus : Nat) (positive : 0 < modulus) :
    0 ≤ inverse a modulus ∧ inverse a modulus < modulus :=
  ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩

theorem inverse_vector : inverse 17 3120 = 2753 := by decide +kernel
theorem negative_bezout_coefficient : (extendedGcd 17 3120).2.1 = -367 := by decide +kernel

/-- A power-period certificate covers nonunits too, unlike Euler's unit-only law. -/
def PeriodCertificate (modulus period : Nat) : Prop :=
  ∀ message, message < modulus → powMod message (period + 1) modulus = message

theorem repeat_period (modulus period message repetitions : Nat)
    (inside : message < modulus) (certificate : PeriodCertificate modulus period) :
    powMod message (1 + repetitions * period) modulus = message := by
  induction repetitions with
  | zero => simp [powMod_eq, Nat.mod_eq_of_lt inside]
  | succ k ih =>
      rw [show 1 + (k + 1) * period = (1 + k * period) + period by
        rw [Nat.add_mul]; omega, power_add, ih]
      have step := certificate message inside
      rw [power_add] at step
      simpa [powMod_eq, Nat.mod_eq_of_lt inside, Nat.mul_comm] using step

theorem roundtrip (modulus period exponent inverseExponent repetitions message : Nat)
    (inside : message < modulus) (certificate : PeriodCertificate modulus period)
    (inverseRelation : exponent * inverseExponent = 1 + repetitions * period) :
    powMod (powMod message exponent modulus) inverseExponent modulus = message := by
  rw [nested_power, inverseRelation]
  exact repeat_period _ _ _ _ inside certificate

/-- p=5, q=11, e=3, d=27: checked for every residue, including 0, 5 and 11. -/
theorem small_period_certificate : PeriodCertificate 55 40 := by
  have checked : ∀ message : Fin 55, powMod message.val 41 55 = message.val := by decide +kernel
  intro message inside
  exact checked ⟨message, inside⟩

theorem small_rsa_all_residues (message : Nat) (inside : message < 55) :
    powMod (powMod message 3 55) 27 55 = message :=
  roundtrip 55 40 3 27 2 message inside small_period_certificate (by decide +kernel)

theorem nonunit_examples :
    (powMod (powMod 5 3 55) 27 55, powMod (powMod 11 3 55) 27 55) = (5, 11) := by
  decide +kernel

def run : IO Unit := IO.println s!"RSA e=3, n=55: 42 decrypts to {powMod (powMod 42 3 55) 27 55}"
end Cryptopals.RSA
