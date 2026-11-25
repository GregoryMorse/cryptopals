import Mathlib.Data.Finset.Card
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! Finite, source-independent accounting for adaptive failures. The event at
step `i` may depend arbitrarily on every earlier observation. Only the exact
mass of its first occurrence enters the final bound. -/
namespace Cryptopals.FiniteAdaptiveFirstBad66

variable {Ω : Type*} [Fintype Ω] [DecidableEq Ω]

def surviving (bad : Nat → Finset Ω) : Nat → Finset Ω
  | 0 => Finset.univ
  | index + 1 => surviving bad index \ bad index

/-- A source survives a prefix exactly when no earlier step is bad for it. -/
theorem surviving_mem_iff (bad : Nat → Finset Ω) (steps : Nat) (sample : Ω) :
    sample ∈ surviving bad steps ↔
      ∀ index < steps, sample ∉ bad index := by
  induction steps with
  | zero => simp [surviving]
  | succ steps ih =>
      simp only [surviving, Finset.mem_sdiff, ih]
      constructor
      · rintro ⟨prior, current⟩ index within
        by_cases earlier : index < steps
        · exact prior index earlier
        · have same : index = steps := by omega
          subst index
          exact current
      · intro noBad
        exact ⟨(fun index within =>
          noBad index (Nat.lt_succ_of_lt within)),
          noBad steps (Nat.lt_succ_self steps)⟩

def firstBad (bad : Nat → Finset Ω) (index : Nat) : Finset Ω :=
  surviving bad index ∩ bad index

def failed (bad : Nat → Finset Ω) (steps : Nat) : Finset Ω :=
  Finset.univ \ surviving bad steps

/-- Every newly failed source is in the first-bad event for this step. -/
theorem failed_succ (bad : Nat → Finset Ω) (index : Nat) :
    failed bad (index + 1) = failed bad index ∪ firstBad bad index := by
  ext sample
  simp only [failed, surviving, firstBad, Finset.mem_sdiff,
    Finset.mem_univ, true_and, Finset.mem_union, Finset.mem_inter]
  tauto

/-- First-bad events have no overlap with failures at earlier steps. -/
theorem failed_disjoint_first (bad : Nat → Finset Ω) (index : Nat) :
    Disjoint (failed bad index) (firstBad bad index) := by
  apply Finset.disjoint_left.mpr
  intro sample prior first
  simp only [failed, firstBad, Finset.mem_sdiff, Finset.mem_univ,
    true_and, Finset.mem_inter] at prior first
  exact prior first.1

/-- The finite failure count is exactly the sum of first-occurrence counts,
without an independence assumption. -/
theorem failed_card_exact (bad : Nat → Finset Ω) (steps : Nat) :
    (failed bad steps).card =
      ∑ index ∈ Finset.range steps, (firstBad bad index).card := by
  induction steps with
  | zero => simp [failed, surviving]
  | succ index ih =>
      rw [failed_succ, Finset.card_union_of_disjoint
        (failed_disjoint_first bad index), ih, Finset.sum_range_succ]

/-- Membership in the final failure set is equivalent to membership in one
of the finitely many first-occurrence events. -/
theorem failed_mem_iff_first_bad (bad : Nat → Finset Ω)
    (steps : Nat) (sample : Ω) :
    sample ∈ failed bad steps ↔
      ∃ index < steps, sample ∈ firstBad bad index := by
  induction steps with
  | zero => simp [failed, surviving]
  | succ index ih =>
      rw [failed_succ, Finset.mem_union]
      constructor
      · rintro (prior | now)
        · obtain ⟨earlier, within, member⟩ := ih.mp prior
          exact ⟨earlier, Nat.lt_succ_of_lt within, member⟩
        · exact ⟨index, Nat.lt_succ_self index, now⟩
      · rintro ⟨earlier, within, member⟩
        by_cases prior : earlier < index
        · exact Or.inl (ih.mpr ⟨earlier, prior, member⟩)
        · have same : earlier = index := by omega
          subst earlier
          exact Or.inr member

/-- An adaptive conditional mass allocation at scale `2^256` implies a
whole-run `2^-128` bound for the uniform finite source. Exhaustion can be
included as one of the `bad` events; it is never silently discarded. -/
theorem failed_card_128 (bad : Nat → Finset Ω) (steps : Nat)
    (allocation : Nat → Nat)
    (each : ∀ index < steps,
      (firstBad bad index).card * 2 ^ 256 ≤
        allocation index * Fintype.card Ω)
    (total : (∑ index ∈ Finset.range steps, allocation index) ≤ 2 ^ 128) :
    (failed bad steps).card * 2 ^ 128 ≤ Fintype.card Ω := by
  have bounded : (failed bad steps).card * 2 ^ 256 ≤
      (∑ index ∈ Finset.range steps, allocation index) * Fintype.card Ω := by
    rw [failed_card_exact bad steps, Finset.sum_mul, Finset.sum_mul]
    exact Finset.sum_le_sum (fun index member =>
      each index (Finset.mem_range.mp member))
  have upper : (failed bad steps).card * 2 ^ 256 ≤
      2 ^ 128 * Fintype.card Ω :=
    bounded.trans (Nat.mul_le_mul_right _ total)
  have power : (2 : Nat) ^ 256 = 2 ^ 128 * 2 ^ 128 := by norm_num [← pow_add]
  rw [power, ← Nat.mul_assoc,
    Nat.mul_comm (2 ^ 128) (Fintype.card Ω)] at upper
  exact Nat.le_of_mul_le_mul_right upper (by decide)

/-- Any reported error contained in the complete first-bad set inherits the
same uniform-source bound. -/
theorem covered_error_128 (bad : Nat → Finset Ω) (steps : Nat)
    (reported : Finset Ω) (covered : reported ⊆ failed bad steps)
    (allocation : Nat → Nat)
    (each : ∀ index < steps,
      (firstBad bad index).card * 2 ^ 256 ≤
        allocation index * Fintype.card Ω)
    (total : (∑ index ∈ Finset.range steps, allocation index) ≤ 2 ^ 128) :
    reported.card * 2 ^ 128 ≤ Fintype.card Ω := by
  exact (Nat.mul_le_mul_right _ (Finset.card_le_card covered)).trans
    (failed_card_128 bad steps allocation each total)

end Cryptopals.FiniteAdaptiveFirstBad66
