import FixedWidthPowerPeriods
import ConcreteFiniteSelection61
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.FiniteRsaExponentSearch61

/-- Preserve an exponent's period class while avoiding the excluded literal 3. -/
def normalizedExponent (period exponent : Nat) : Nat :=
  let residue := exponent % period
  if residue = 3 then residue + period else residue

theorem normalized_exponent_facts (period exponent : Nat)
    (large : 1 < period) (nonzero : exponent % period ≠ 0) :
    0 < normalizedExponent period exponent ∧
    normalizedExponent period exponent < 2 * period ∧
    normalizedExponent period exponent ≠ 3 ∧
    normalizedExponent period exponent % period = exponent % period := by
  have residueBound := Nat.mod_lt exponent (by omega : 0 < period)
  by_cases three : exponent % period = 3
  · have modular : (exponent % period + period) % period = exponent % period := by
      simp
    simp only [normalizedExponent, three, ↓reduceIte]
    refine ⟨?_, ?_, ?_, ?_⟩
    · omega
    · omega
    · omega
    · simpa only [three] using modular
  · have modular : (exponent % period) % period = exponent % period := Nat.mod_mod _ _
    simp only [normalizedExponent, three, ↓reduceIte]
    refine ⟨?_, ?_, ?_, modular⟩ <;> omega

/-- For two distinct prime factors, every admitting exponent and private
inverse has a bounded equivalent pair. This is a finite search theorem; the
search interval can still be too large for practical enumeration. -/
theorem bounded_exponent_and_inverse
    (p q signature message exponent privateExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (periodLarge : 1 < Nat.lcm (p - 1) (q - 1))
    (inverse : exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
      1 % Nat.lcm (p - 1) (q - 1))
    (matchEquation : signature ^ exponent % (p * q) = message) :
    ∃ chosen privatePart : Nat,
      0 < chosen ∧ chosen < 2 * Nat.lcm (p - 1) (q - 1) ∧
      chosen ≠ 3 ∧ privatePart < Nat.lcm (p - 1) (q - 1) ∧
      chosen * privatePart % Nat.lcm (p - 1) (q - 1) =
        1 % Nat.lcm (p - 1) (q - 1) ∧
      signature ^ chosen % (p * q) = message := by
  let period := Nat.lcm (p - 1) (q - 1)
  have residueNonzero : exponent % period ≠ 0 := by
    intro zero
    have productZero : (exponent * privateExponent) % period = 0 := by
      simp [Nat.mul_mod, zero]
    have one : 1 % period = 1 := Nat.mod_eq_of_lt periodLarge
    change (exponent * privateExponent) % period = 1 % period at inverse
    omega
  obtain ⟨chosenPositive, chosenBound, chosenNotThree, congruent⟩ :=
    normalized_exponent_facts period exponent periodLarge residueNonzero
  have exponentPositive : 0 < exponent := by
    by_contra failure
    have zero : exponent = 0 := by omega
    simp [zero] at residueNonzero
  let chosen := normalizedExponent period exponent
  let privatePart := privateExponent % period
  have privateBound : privatePart < period := Nat.mod_lt _ (by omega)
  have inverseChosen : chosen * privatePart % period = 1 % period := by
    calc
      (chosen * privatePart) % period = (chosen * privateExponent) % period := by
        simp [privatePart, Nat.mul_mod]
      _ = (exponent * privateExponent) % period := by
        simp [Nat.mul_mod, chosen, congruent]
      _ = 1 % period := inverse
  have periodDivides := FixedWidthPowerPeriods.period_dvd_global
    p q signature hp hq
  have samePowers :=
    (FixedWidthPowerPeriods.product_power_iff p q signature chosen exponent
      hp hq distinct chosenPositive exponentPositive).mpr
        ((show chosen ≡ exponent [MOD period] from congruent).of_dvd periodDivides)
  have sameResidues : signature ^ chosen % (p * q) =
      signature ^ exponent % (p * q) := by
    simpa only [ModularArithmetic.powMod_eq] using samePowers
  exact ⟨chosen, privatePart, chosenPositive, chosenBound, chosenNotThree,
    privateBound, inverseChosen, sameResidues.trans matchEquation⟩

/-- A finite, source-independent admission predicate. Its two exponent ranges
are exact completeness bounds, not practical running-time claims. -/
def BoundedAdmitted (pair : ConcreteFiniteSelection61.Pair128) : Prop :=
  let left := pair.1.val
  let right := pair.2.val
  let period := Nat.lcm (left - 1) (right - 1)
  2 ^ 127 ≤ left ∧ 2 ^ 127 ≤ right ∧
  left.Prime ∧ right.Prime ∧ left ≠ right ∧ left.Coprime right ∧
  1 < period ∧ ConcreteDuplicateRSA61Inputs.message < left * right ∧
  ∃ exponent : Fin (2 * period), ∃ privateExponent : Fin period,
    0 < exponent.val ∧ exponent.val ≠ 3 ∧
    exponent.val * privateExponent.val % period = 1 % period ∧
    ConcreteDuplicateRSA61Inputs.signature ^ exponent.val % (left * right) =
      ConcreteDuplicateRSA61Inputs.message

def boundedAdmittedDecision (pair : ConcreteFiniteSelection61.Pair128) :
    Decidable (BoundedAdmitted pair) := by
  dsimp [BoundedAdmitted]
  infer_instance

theorem bounded_witness_population (pair : ConcreteFiniteSelection61.Pair128) :
    Fintype.card
      (Fin (2 * Nat.lcm (pair.1.val - 1) (pair.2.val - 1)) ×
        Fin (Nat.lcm (pair.1.val - 1) (pair.2.val - 1))) =
      (2 * Nat.lcm (pair.1.val - 1) (pair.2.val - 1)) *
        Nat.lcm (pair.1.val - 1) (pair.2.val - 1) := by
  simp only [Fintype.card_prod, Fintype.card_fin]

theorem admitted_iff_bounded (pair : ConcreteFiniteSelection61.Pair128) :
    ConcreteFiniteSelection61.Admitted pair ↔ BoundedAdmitted pair := by
  constructor
  · intro admitted
    dsimp [ConcreteFiniteSelection61.Admitted, BoundedAdmitted] at admitted ⊢
    rcases admitted with ⟨leftBound, rightBound, hp, hq, distinct, coprime,
      periodLarge, messageBound, exponent, privateExponent, excluded,
      inverse, matchEquation⟩
    obtain ⟨chosen, privatePart, positive, chosenBound, chosenNotThree,
      privateBound, newInverse, newMatch⟩ :=
      bounded_exponent_and_inverse pair.1.val pair.2.val
        ConcreteDuplicateRSA61Inputs.signature
        ConcreteDuplicateRSA61Inputs.message exponent privateExponent
        hp hq distinct periodLarge inverse matchEquation
    exact ⟨leftBound, rightBound, hp, hq, distinct, coprime, periodLarge,
      messageBound, ⟨chosen, chosenBound⟩, ⟨privatePart, privateBound⟩,
      positive, chosenNotThree, newInverse, newMatch⟩
  · intro admitted
    dsimp [ConcreteFiniteSelection61.Admitted, BoundedAdmitted] at admitted ⊢
    rcases admitted with ⟨leftBound, rightBound, hp, hq, distinct, coprime,
      periodLarge, messageBound, exponent, privateExponent, _, excluded,
      inverse, matchEquation⟩
    exact ⟨leftBound, rightBound, hp, hq, distinct, coprime, periodLarge,
      messageBound, exponent.val, privateExponent.val, excluded,
      inverse, matchEquation⟩

end Cryptopals.FiniteRsaExponentSearch61
