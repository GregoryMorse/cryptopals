import TwistParameters60
import UnitCoordinateLadderParity
import SignParityBudget
import SubgroupReadoutProbability57

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistParityTags60
open TwistParameters60

variable {Ω Key Tag : Type} [DecidableEq Tag]

def tags (derive : Ω → Nat → Key) (mac : Ω → Key → Tag) (sample : Ω) (input : Nat) : Tag :=
  mac sample (derive sample input)

/-- A separate u=1 observation is required: odd twist residues and the
ordinary public x-coordinate do not resolve the scalar sign in every case. -/
def response (derive : Ω → Nat → Key) (mac : Ω → Key → Tag) (secret : Nat) (sample : Ω) : Tag :=
  tags derive mac sample (ProjectiveIntegerLadder.ladder field 534 1 secret width)

def classify (derive : Ω → Nat → Key) (mac : Ω → Key → Tag) (sample : Ω) (observed : Tag) : Option Nat :=
  SignParityBudget.classify (tags derive mac sample 0) (tags derive mac sample 1) observed

omit [DecidableEq Tag] in
theorem response_parity (derive : Ω → Nat → Key) (mac : Ω → Key → Tag)
    (secret : Nat) (sample : Ω) (bounded : secret < 2^width) :
    response derive mac secret sample = tags derive mac sample (secret % 2) := by
  unfold response
  rw [UnitCoordinateLadderParity.integer_ladder_parity field (by decide +kernel) 534
    (by decide +kernel) secret width bounded]

theorem classified (derive : Ω → Nat → Key) (mac : Ω → Key → Tag)
    (secret : Nat) (sample : Ω) (bounded : secret < 2^width)
    (distinct : tags derive mac sample 0 ≠ tags derive mac sample 1) :
    classify derive mac sample (response derive mac secret sample) = some (secret % 2) := by
  rw [response_parity derive mac secret sample bounded]
  have bitCases : secret % 2 = 0 ∨ secret % 2 = 1 := by omega
  rcases bitCases with zero | one
  · simp only [classify, SignParityBudget.classify, zero, ↓reduceIte]
  · simp only [classify, SignParityBudget.classify, one, Ne.symm distinct, ↓reduceIte]

variable [Fintype Ω] [DecidableEq Ω] [DecidableEq Key]

def failure (derive : Ω → Nat → Key) (mac : Ω → Key → Tag) (secret : Nat) : Finset Ω :=
  Finset.univ.filter fun sample =>
    classify derive mac sample (response derive mac secret sample) ≠ some (secret % 2)

def collision (derive : Ω → Nat → Key) (mac : Ω → Key → Tag) : Finset Ω :=
  Finset.univ.filter fun sample => tags derive mac sample 0 = tags derive mac sample 1

omit [DecidableEq Ω] [DecidableEq Key] in
theorem failure_covered (derive : Ω → Nat → Key) (mac : Ω → Key → Tag)
    (secret : Nat) (bounded : secret < 2^width) :
    failure derive mac secret ⊆ collision derive mac := by
  intro sample bad
  apply Finset.mem_filter.mpr
  refine ⟨Finset.mem_univ _, ?_⟩
  by_contra distinct
  exact (Finset.mem_filter.mp bad).2 (classified derive mac secret sample bounded distinct)

/-- The distribution laws range over the finite canonical field encoding,
not an impossible globally collision-free map on infinitely many integers. -/
theorem collision_count (derive : Ω → Nat → Key) (mac : Ω → Key → Tag)
    (kdfLaw : ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample left = derive sample right)).card * 2^256 ≤ Fintype.card Ω)
    (macLaw : ∀ left < field, ∀ right < field, left ≠ right →
      (Finset.univ.filter (fun sample => derive sample left ≠ derive sample right ∧
        mac sample (derive sample left) = mac sample (derive sample right))).card * 2^256 ≤ Fintype.card Ω) :
    (collision derive mac).card * 2^256 ≤ 2 * Fintype.card Ω :=
  SubgroupReadoutProbability57.derived_service_pair_bound derive mac 0 1
    (kdfLaw 0 field_positive 1 (by decide +kernel) (by decide))
    (macLaw 0 field_positive 1 (by decide +kernel) (by decide))

omit [DecidableEq Ω] [DecidableEq Key] in
theorem failure_count (derive : Ω → Nat → Key) (mac : Ω → Key → Tag)
    (secret : Nat) (bounded : secret < 2^width)
    (pairLaw : (collision derive mac).card * 2^256 ≤ 2 * Fintype.card Ω) :
    (failure derive mac secret).card * 2^256 ≤ 2 * Fintype.card Ω :=
  (Nat.mul_le_mul_right _ (Finset.card_le_card (failure_covered derive mac secret bounded))).trans pairLaw

end Cryptopals.TwistParityTags60
