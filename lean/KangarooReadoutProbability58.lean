import KangarooReadout58
import SubgroupReadoutProbability57
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Data.Rat.Cast.Order

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KangarooReadoutProbability58
open Confinement58 KangarooReadout58

variable {Ω G Tag : Type} [Fintype Ω] [DecidableEq Ω]
  [CommGroup G] [DecidableEq G] [DecidableEq Tag]

def wrongGuesses (secret order : Nat) : Finset Nat := (Finset.range order).erase (secret % order)

theorem wrong_guess_count (secret order : Nat) (positive : 0 < order) :
    (wrongGuesses secret order).card = order - 1 := by
  rw [wrongGuesses, Finset.card_erase_of_mem (Finset.mem_range.mpr (Nat.mod_lt _ positive)), Finset.card_range]

def collision (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (order guess : Nat) : Finset Ω :=
  Finset.univ.filter fun sample => tags sample order (bases order ^ guess) = observed sample order

def tagFailure (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) : Finset Ω :=
  factors.toFinset.biUnion fun order => (wrongGuesses secret order).biUnion fun guess =>
    collision bases tags observed order guess

omit [DecidableEq G] in
theorem no_false_match (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) (sample : Ω) (safe : sample ∉ tagFailure bases tags observed secret) :
    ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
      tags sample order (bases order ^ guess) ≠ observed sample order := by
  intro order member guess within wrong matched
  apply safe
  exact Finset.mem_biUnion.mpr ⟨order, List.mem_toFinset.mpr member,
    Finset.mem_biUnion.mpr ⟨guess, by simp [wrongGuesses, within, wrong], by simp [collision, matched]⟩⟩

theorem total_wrong_comparisons : (∑ order ∈ factors.toFinset, (order - 1)) = 174191 := by decide +kernel

/- A full-service pair law may allocate one 256-bit term to KDF collision
and one to the final tag. No independence of comparisons is required. -/
omit [DecidableEq G] in
theorem tag_failure_count (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat)
    (pairLaw : ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
      (collision bases tags observed order guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    (tagFailure bases tags observed secret).card * 2 ^ 256 ≤ 348382 * Fintype.card Ω := by
  have cardBound : (tagFailure bases tags observed secret).card ≤
      ∑ order ∈ factors.toFinset, ∑ guess ∈ wrongGuesses secret order,
        (collision bases tags observed order guess).card := by
    apply Finset.card_biUnion_le.trans
    apply Finset.sum_le_sum
    intro order member
    exact Finset.card_biUnion_le
  calc
    _ ≤ (∑ order ∈ factors.toFinset, ∑ guess ∈ wrongGuesses secret order,
        (collision bases tags observed order guess).card) * 2 ^ 256 := Nat.mul_le_mul_right _ cardBound
    _ = ∑ order ∈ factors.toFinset, ∑ guess ∈ wrongGuesses secret order,
        (collision bases tags observed order guess).card * 2 ^ 256 := by simp [Finset.sum_mul]
    _ ≤ ∑ order ∈ factors.toFinset, ∑ _guess ∈ wrongGuesses secret order, 2 * Fintype.card Ω := by
      apply Finset.sum_le_sum
      intro order member
      apply Finset.sum_le_sum
      intro guess tested
      have properties : guess ≠ secret % order ∧ guess < order := by simpa [wrongGuesses] using tested
      exact pairLaw order (List.mem_toFinset.mp member) guess properties.2 properties.1
    _ = ∑ order ∈ factors.toFinset, (order - 1) * (2 * Fintype.card Ω) := by
      apply Finset.sum_congr rfl
      intro order member
      rw [Finset.sum_const, smul_eq_mul, wrong_guess_count secret order
        (Nat.pos_of_ne_zero (factors_nonzero order (List.mem_toFinset.mp member)))]
    _ = 348382 * Fintype.card Ω := by rw [← Finset.sum_mul, total_wrong_comparisons]; omega

def wholeFailure (split : Bool) (hash : Group → Nat) (tags : Ω → Nat → Group → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (publicElement : Group) (jump : Group → Nat)
    (tameFuel wildFuel : Nat) : Finset Ω :=
  Finset.univ.filter fun sample =>
    client split hash (tags sample) (observed sample) publicElement jump tameFuel wildFuel ≠ some secret

theorem whole_failure_covered (split : Bool) (hash : Group → Nat) (tags : Ω → Nat → Group → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (publicElement : Group) (jump : Group → Nat)
    (tameFuel wildFuel : Nat) (within : secret < Kangaroo.subgroupOrder)
    (honest : ∀ sample order, order ∈ ConfinementPlan58.factorPlan →
      observed sample order = tags sample order (hostBase order ^ secret))
    (publicValue : publicElement = Kangaroo.generatorUnit ^ secret) :
    wholeFailure split hash tags observed secret publicElement jump tameFuel wildFuel ⊆
      tagFailure hostBase tags observed secret := by
  intro sample member
  by_contra safe
  have different := (Finset.mem_filter.mp member).2
  apply different
  exact client_complete split hash (tags sample) (observed sample) publicElement jump tameFuel wildFuel secret
    within publicValue (honest sample)
    (fun order present => no_false_match hostBase tags observed secret sample safe order
      (by simpa only [ConfinementPlan58.official_factor_plan] using present))

omit [DecidableEq Ω] in
theorem whole_failure_empty (split : Bool) (hash : Group → Nat) (tags : Ω → Nat → Group → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (publicElement : Group) (jump : Group → Nat)
    (tameFuel wildFuel : Nat) (within : secret < Kangaroo.subgroupOrder)
    (honest : ∀ sample order, order ∈ ConfinementPlan58.factorPlan →
      observed sample order = tags sample order (hostBase order ^ secret))
    (publicValue : publicElement = Kangaroo.generatorUnit ^ secret)
    (separated : ∀ sample order, order ∈ ConfinementPlan58.factorPlan → ∀ guess < order, guess ≠ secret % order →
      tags sample order (hostBase order ^ guess) ≠ observed sample order) :
    wholeFailure split hash tags observed secret publicElement jump tameFuel wildFuel = ∅ := by
  apply Finset.eq_empty_iff_forall_notMem.mpr
  intro sample member
  exact (Finset.mem_filter.mp member).2
    (client_complete split hash (tags sample) (observed sample) publicElement jump tameFuel wildFuel secret
      within publicValue (honest sample) (separated sample))

theorem whole_count_bound (split : Bool) (hash : Group → Nat) (tags : Ω → Nat → Group → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (publicElement : Group) (jump : Group → Nat)
    (tameFuel wildFuel : Nat) (within : secret < Kangaroo.subgroupOrder)
    (honest : ∀ sample order, order ∈ ConfinementPlan58.factorPlan →
      observed sample order = tags sample order (hostBase order ^ secret))
    (publicValue : publicElement = Kangaroo.generatorUnit ^ secret)
    (pairLaw : ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
      (collision hostBase tags observed order guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    (wholeFailure split hash tags observed secret publicElement jump tameFuel wildFuel).card * 2 ^ 128 ≤ Fintype.card Ω := by
  have full := (Nat.mul_le_mul_right (2 ^ 256) (Finset.card_le_card
    (whole_failure_covered split hash tags observed secret publicElement jump tameFuel wildFuel within honest publicValue))).trans
      (tag_failure_count hostBase tags observed secret pairLaw)
  have numeric : 348382 ≤ 2 ^ 128 := by decide +kernel
  have allocated := full.trans (Nat.mul_le_mul_right (Fintype.card Ω) numeric)
  have factor : (2 : Nat) ^ 256 = 2 ^ 128 * 2 ^ 128 := by decide +kernel
  rw [factor, ← Nat.mul_assoc, Nat.mul_comm (2 ^ 128) (Fintype.card Ω)] at allocated
  exact Nat.le_of_mul_le_mul_right allocated (by decide +kernel)

theorem whole_probability_bound [Nonempty Ω]
    (split : Bool) (hash : Group → Nat) (tags : Ω → Nat → Group → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (publicElement : Group) (jump : Group → Nat)
    (tameFuel wildFuel : Nat) (within : secret < Kangaroo.subgroupOrder)
    (honest : ∀ sample order, order ∈ ConfinementPlan58.factorPlan →
      observed sample order = tags sample order (hostBase order ^ secret))
    (publicValue : publicElement = Kangaroo.generatorUnit ^ secret)
    (pairLaw : ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
      (collision hostBase tags observed order guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    ((wholeFailure split hash tags observed secret publicElement jump tameFuel wildFuel).card : Rat) /
      (Fintype.card Ω : Rat) ≤ 1 / (2 : Rat) ^ 128 := by
  have count := whole_count_bound split hash tags observed secret publicElement jump tameFuel wildFuel within honest publicValue pairLaw
  have denominator : (0 : Rat) < Fintype.card Ω := by exact_mod_cast Fintype.card_pos
  have security : (0 : Rat) < (2 : Rat) ^ 128 := by exact_mod_cast (Nat.pow_pos (by decide) : 0 < 2 ^ 128)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast count

end Cryptopals.KangarooReadoutProbability58

