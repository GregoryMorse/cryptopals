import SubgroupReadout57
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Data.Rat.Cast.Order

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.SubgroupReadoutProbability57
open SubgroupConfinement SubgroupReadout57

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

theorem total_wrong_comparisons : (∑ order ∈ factors.toFinset, (order - 1)) = 268057 := by decide +kernel

/- A full-service pair law may allocate one 256-bit term to KDF collision
and one to the final tag. No independence of comparisons is required. -/
omit [DecidableEq G] in
theorem tag_failure_count (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat)
    (pairLaw : ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
      (collision bases tags observed order guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    (tagFailure bases tags observed secret).card * 2 ^ 256 ≤ 536114 * Fintype.card Ω := by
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
    _ = 536114 * Fintype.card Ω := by rw [← Finset.sum_mul, total_wrong_comparisons]; omega

omit [CommGroup G] [DecidableEq G] in
theorem derived_service_pair_bound {Key : Type} [DecidableEq Key]
    (derive : Ω → G → Key) (mac : Ω → Key → Tag) (left right : G)
    (kdfLaw : (Finset.univ.filter (fun sample => derive sample left = derive sample right)).card * 2 ^ 256 ≤ Fintype.card Ω)
    (macLaw : (Finset.univ.filter (fun sample => derive sample left ≠ derive sample right ∧
      mac sample (derive sample left) = mac sample (derive sample right))).card * 2 ^ 256 ≤ Fintype.card Ω) :
    (Finset.univ.filter (fun sample => mac sample (derive sample left) = mac sample (derive sample right))).card * 2 ^ 256 ≤
      2 * Fintype.card Ω := by
  have covered : Finset.univ.filter (fun sample => mac sample (derive sample left) = mac sample (derive sample right)) ⊆
      (Finset.univ.filter (fun sample => derive sample left = derive sample right)) ∪
      (Finset.univ.filter (fun sample => derive sample left ≠ derive sample right ∧
        mac sample (derive sample left) = mac sample (derive sample right))) := by
    intro sample member
    have matched := (Finset.mem_filter.mp member).2
    by_cases same : derive sample left = derive sample right
    · exact Finset.mem_union_left _ (by simp [same])
    · exact Finset.mem_union_right _ (by simp [same, matched])
  have unionBound := (Nat.mul_le_mul_right (2 ^ 256) (Finset.card_le_card covered)).trans
    (Nat.mul_le_mul_right _ (Finset.card_union_le _ _))
  rw [Nat.add_mul] at unionBound
  exact unionBound.trans ((Nat.add_le_add kdfLaw macLaw).trans_eq (by omega))

def wholeFailure (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) (generator publicElement : G) : Finset Ω :=
  Finset.univ.filter fun sample =>
    client bases (tags sample) (observed sample) SubgroupPlan57.factorPlan baseOrder generator publicElement ≠ some secret

theorem whole_failure_covered (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) (generator publicElement : G) (within : secret < baseOrder)
    (orders : ∀ order ∈ SubgroupPlan57.factorPlan, orderOf (bases order) = order)
    (honest : ∀ sample order, order ∈ SubgroupPlan57.factorPlan →
      observed sample order = tags sample order (bases order ^ secret))
    (publicValue : publicElement = generator ^ secret) :
    wholeFailure bases tags observed secret generator publicElement ⊆ tagFailure bases tags observed secret := by
  intro sample member
  by_contra safe
  have different : client bases (tags sample) (observed sample) SubgroupPlan57.factorPlan
      baseOrder generator publicElement ≠ some secret := (Finset.mem_filter.mp member).2
  apply different
  exact (complete_client bases (tags sample) (observed sample) SubgroupPlan57.factorPlan baseOrder secret generator publicElement
    (by rw [SubgroupPlan57.official_factor_plan]; decide)
    (fun order present => by
      rw [SubgroupPlan57.official_factor_plan] at present
      exact Nat.pos_of_ne_zero (factors_nonzero order present))
    orders (honest sample)
    (fun order present => no_false_match bases tags observed secret sample safe order
      (by simpa only [SubgroupPlan57.official_factor_plan] using present))
    official_lcm_wide within publicValue).1

theorem whole_count_bound (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) (generator publicElement : G) (within : secret < baseOrder)
    (orders : ∀ order ∈ SubgroupPlan57.factorPlan, orderOf (bases order) = order)
    (honest : ∀ sample order, order ∈ SubgroupPlan57.factorPlan →
      observed sample order = tags sample order (bases order ^ secret))
    (publicValue : publicElement = generator ^ secret)
    (pairLaw : ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
      (collision bases tags observed order guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    (wholeFailure bases tags observed secret generator publicElement).card * 2 ^ 128 ≤ Fintype.card Ω := by
  have full := (Nat.mul_le_mul_right (2 ^ 256) (Finset.card_le_card
    (whole_failure_covered bases tags observed secret generator publicElement within orders honest publicValue))).trans
      (tag_failure_count bases tags observed secret pairLaw)
  have numeric : 536114 ≤ 2 ^ 128 := by decide +kernel
  have allocated := full.trans (Nat.mul_le_mul_right (Fintype.card Ω) numeric)
  have factor : (2 : Nat) ^ 256 = 2 ^ 128 * 2 ^ 128 := by decide +kernel
  rw [factor, ← Nat.mul_assoc, Nat.mul_comm (2 ^ 128) (Fintype.card Ω)] at allocated
  exact Nat.le_of_mul_le_mul_right allocated (by decide +kernel)

theorem whole_probability_bound [Nonempty Ω]
    (bases : Nat → G) (tags : Ω → Nat → G → Tag) (observed : Ω → Nat → Tag)
    (secret : Nat) (generator publicElement : G) (within : secret < baseOrder)
    (orders : ∀ order ∈ SubgroupPlan57.factorPlan, orderOf (bases order) = order)
    (honest : ∀ sample order, order ∈ SubgroupPlan57.factorPlan →
      observed sample order = tags sample order (bases order ^ secret))
    (publicValue : publicElement = generator ^ secret)
    (pairLaw : ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
      (collision bases tags observed order guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    ((wholeFailure bases tags observed secret generator publicElement).card : Rat) / (Fintype.card Ω : Rat) ≤
      1 / (2 : Rat) ^ 128 := by
  have count := whole_count_bound bases tags observed secret generator publicElement within orders honest publicValue pairLaw
  have denominator : (0 : Rat) < Fintype.card Ω := by exact_mod_cast Fintype.card_pos
  have security : (0 : Rat) < (2 : Rat) ^ 128 := by exact_mod_cast (Nat.pow_pos (by decide) : 0 < 2 ^ 128)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast count

end Cryptopals.SubgroupReadoutProbability57
