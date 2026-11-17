import CurveFamilyPlan59
import SubgroupReadoutProbability57

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveFamilyProbability59
open CurveFamilyReadout59 CurveFamilyPlan59

variable {Ω Tag : Type} [Fintype Ω] [DecidableEq Ω] [DecidableEq Tag]
variable {G : Nat → Type} [∀ label, CommGroup (G label)]

def wrongGuesses (secret order : Nat) : Finset Nat := (Finset.range order).erase (secret % order)

def collision (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag)
    (query : Query) (guess : Nat) : Finset Ω :=
  Finset.univ.filter fun sample => tags sample query (bases query ^ guess) = observed sample query

def tagFailure (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag) (secret : Nat) : Finset Ω :=
  (plan referenceCounts).toFinset.biUnion fun query =>
    (wrongGuesses secret query.2).biUnion fun guess => collision bases tags observed query guess

theorem no_false_match (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (sample : Ω) (safe : sample ∉ tagFailure bases tags observed secret) :
    ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      tags sample query (bases query ^ guess) ≠ observed sample query := by
  intro query member guess within wrong matched
  apply safe
  exact Finset.mem_biUnion.mpr ⟨query, List.mem_toFinset.mpr member,
    Finset.mem_biUnion.mpr ⟨guess, by simp [wrongGuesses, within, wrong], by simp [collision, matched]⟩⟩

theorem total_wrong_comparisons :
    (∑ query ∈ (plan referenceCounts).toFinset, (query.2 - 1)) = 128524 := by
  rw [reference_plan]
  decide +kernel

theorem tag_failure_count (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag) (secret : Nat)
    (pairLaw : ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      (collision bases tags observed query guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    (tagFailure bases tags observed secret).card * 2 ^ 256 ≤ 257048 * Fintype.card Ω := by
  have cardBound : (tagFailure bases tags observed secret).card ≤
      ∑ query ∈ (plan referenceCounts).toFinset, ∑ guess ∈ wrongGuesses secret query.2,
        (collision bases tags observed query guess).card := by
    apply Finset.card_biUnion_le.trans
    apply Finset.sum_le_sum
    intro query member
    exact Finset.card_biUnion_le
  calc
    _ ≤ (∑ query ∈ (plan referenceCounts).toFinset, ∑ guess ∈ wrongGuesses secret query.2,
        (collision bases tags observed query guess).card) * 2 ^ 256 := Nat.mul_le_mul_right _ cardBound
    _ = ∑ query ∈ (plan referenceCounts).toFinset, ∑ guess ∈ wrongGuesses secret query.2,
        (collision bases tags observed query guess).card * 2 ^ 256 := by simp [Finset.sum_mul]
    _ ≤ ∑ query ∈ (plan referenceCounts).toFinset, ∑ _guess ∈ wrongGuesses secret query.2, 2 * Fintype.card Ω := by
      apply Finset.sum_le_sum
      intro query member
      apply Finset.sum_le_sum
      intro guess tested
      have properties : guess ≠ secret % query.2 ∧ guess < query.2 := by simpa [wrongGuesses] using tested
      exact pairLaw query (List.mem_toFinset.mp member) guess properties.2 properties.1
    _ = ∑ query ∈ (plan referenceCounts).toFinset, (query.2 - 1) * (2 * Fintype.card Ω) := by
      apply Finset.sum_congr rfl
      intro query member
      have positive := (selected_order_primes query (List.mem_toFinset.mp member)).pos
      rw [Finset.sum_const, smul_eq_mul]
      change (SubgroupReadoutProbability57.wrongGuesses secret query.2).card * _ = _
      rw [SubgroupReadoutProbability57.wrong_guess_count secret query.2 positive]
    _ = 257048 * Fintype.card Ω := by rw [← Finset.sum_mul, total_wrong_comparisons]; omega

variable {H : Type} [CommGroup H] [DecidableEq H]

/-- This is the complete readout event conditional on admitted bases. Point
selection and counter entry must be joined separately for full 59 acceptance. -/
def readoutFailure (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) : Finset Ω :=
  Finset.univ.filter fun sample =>
    client bases (tags sample) (observed sample) (plan referenceCounts) scalarBound generator publicElement ≠ some secret

theorem readout_failure_covered (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) (within : secret < scalarBound)
    (exactOrder : ∀ query ∈ plan referenceCounts, orderOf (bases query) = query.2)
    (honest : ∀ sample query, query ∈ plan referenceCounts →
      observed sample query = tags sample query (bases query ^ secret))
    (publicValue : publicElement = generator ^ secret) :
    readoutFailure bases tags observed secret generator publicElement ⊆ tagFailure bases tags observed secret := by
  intro sample member
  by_contra safe
  apply (Finset.mem_filter.mp member).2
  exact complete_client bases (tags sample) (observed sample) (plan referenceCounts) scalarBound secret generator publicElement
    (by rw [reference_plan]; decide)
    (fun query present => (selected_order_primes query present).pos) exactOrder (honest sample)
    (no_false_match bases tags observed secret sample safe) reference_wide within publicValue

theorem readout_count_bound (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) (within : secret < scalarBound)
    (exactOrder : ∀ query ∈ plan referenceCounts, orderOf (bases query) = query.2)
    (honest : ∀ sample query, query ∈ plan referenceCounts →
      observed sample query = tags sample query (bases query ^ secret))
    (publicValue : publicElement = generator ^ secret)
    (pairLaw : ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      (collision bases tags observed query guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    (readoutFailure bases tags observed secret generator publicElement).card * 2 ^ 129 ≤ Fintype.card Ω := by
  have full := (Nat.mul_le_mul_right (2 ^ 256) (Finset.card_le_card
    (readout_failure_covered bases tags observed secret generator publicElement within exactOrder honest publicValue))).trans
      (tag_failure_count bases tags observed secret pairLaw)
  have numeric : 257048 ≤ 2 ^ 127 := by decide +kernel
  have allocated := full.trans (Nat.mul_le_mul_right (Fintype.card Ω) numeric)
  have factor : (2 : Nat) ^ 256 = 2 ^ 129 * 2 ^ 127 := by decide +kernel
  rw [factor, ← Nat.mul_assoc, Nat.mul_comm (2 ^ 127) (Fintype.card Ω)] at allocated
  exact Nat.le_of_mul_le_mul_right allocated (by decide +kernel)

theorem readout_probability_bound [Nonempty Ω]
    (bases : (query : Query) → G query.1)
    (tags : Ω → (query : Query) → G query.1 → Tag) (observed : Ω → Query → Tag)
    (secret : Nat) (generator publicElement : H) (within : secret < scalarBound)
    (exactOrder : ∀ query ∈ plan referenceCounts, orderOf (bases query) = query.2)
    (honest : ∀ sample query, query ∈ plan referenceCounts →
      observed sample query = tags sample query (bases query ^ secret))
    (publicValue : publicElement = generator ^ secret)
    (pairLaw : ∀ query ∈ plan referenceCounts, ∀ guess < query.2, guess ≠ secret % query.2 →
      (collision bases tags observed query guess).card * 2 ^ 256 ≤ 2 * Fintype.card Ω) :
    ((readoutFailure bases tags observed secret generator publicElement).card : Rat) / (Fintype.card Ω : Rat) ≤
      1 / (2 : Rat) ^ 129 := by
  have count := readout_count_bound bases tags observed secret generator publicElement within exactOrder honest publicValue pairLaw
  have denominator : (0 : Rat) < Fintype.card Ω := by exact_mod_cast Fintype.card_pos
  have security : (0 : Rat) < (2 : Rat) ^ 129 := by exact_mod_cast (Nat.pow_pos (by decide) : 0 < 2 ^ 129)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast count

end Cryptopals.CurveFamilyProbability59
