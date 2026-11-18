import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Data.Fintype.Card
import Mathlib.Data.Nat.ModEq

/-! Exact counts for supplied residue classes in a finite initial segment. -/

namespace Cryptopals.BoundedCongruenceCounts

def fiber (period bound residue : Nat) : Finset (Fin bound) :=
  Finset.univ.filter (fun index => index.val % period = residue)

def matchingIndices (period bound : Nat) (residues : Finset Nat) : Finset (Fin bound) :=
  Finset.univ.filter (fun index => index.val % period ∈ residues)

/-- Count the terms `residue + k * period` strictly below the bound. -/
def residueCount (period bound residue : Nat) : Nat :=
  if residue < bound then (bound - 1 - residue) / period + 1 else 0

theorem count_eq_zero_iff (period bound residue : Nat) :
    residueCount period bound residue = 0 ↔ bound ≤ residue := by
  by_cases hits : residue < bound
  · simp [residueCount, hits, Nat.not_le.mpr hits]
  · simp [residueCount, hits, Nat.le_of_not_gt hits]

theorem count_eq_one_iff (period bound residue : Nat) (positive : 0 < period) :
    residueCount period bound residue = 1 ↔ residue < bound ∧ bound ≤ residue + period := by
  by_cases hits : residue < bound
  · have quotientZero : (bound - 1 - residue) / period = 0 ↔
        bound - 1 - residue < period := by
      rw [← Nat.lt_one_iff, Nat.div_lt_iff_lt_mul positive, Nat.one_mul]
    rw [residueCount, ite_eq_left hits]
    constructor
    · intro one
      have zero : (bound - 1 - residue) / period = 0 := by omega
      have belowPeriod := quotientZero.1 zero
      exact ⟨hits, by omega⟩
    · rintro ⟨_, cutoff⟩
      rw [quotientZero.2 (by omega)]
  · simp [residueCount, hits]

theorem count_le_ceiling (period bound residue : Nat) (positive : 0 < period) :
    residueCount period bound residue ≤ (bound + period - 1) / period := by
  by_cases hits : residue < bound
  · rw [residueCount, ite_eq_left hits, show bound + period - 1 = (bound - 1) + period by omega,
      Nat.add_div_right _ positive]
    exact Nat.succ_le_succ (Nat.div_le_div_right (Nat.sub_le _ _))
  · simp [residueCount, hits]

theorem fiber_card (period bound residue : Nat) (positive : 0 < period)
    (canonical : residue < period) :
    (fiber period bound residue).card = residueCount period bound residue := by
  by_cases hits : residue < bound
  · let length := (bound - 1 - residue) / period + 1
    let place (slot : Fin length) : ↥(fiber period bound residue) :=
      ⟨⟨period * slot.val + residue, by
        have slotBound : slot.val ≤ (bound - 1 - residue) / period :=
          Nat.le_of_lt_succ slot.isLt
        have productBound := Nat.mul_le_mul_left period slotBound
        have dividedBound : period * ((bound - 1 - residue) / period) ≤ bound - 1 - residue := by
          rw [Nat.mul_comm]
          exact Nat.div_mul_le_self _ _
        omega⟩, by
        simp [fiber, Nat.add_comm (period * slot.val) residue, Nat.mod_eq_of_lt canonical]⟩
    have injective : Function.Injective place := by
      intro first second same
      have equal := congrArg (fun entry : ↥(fiber period bound residue) => entry.val.val) same
      change period * first.val + residue = period * second.val + residue at equal
      exact Fin.ext (mul_left_cancel₀ positive.ne' (Nat.add_right_cancel equal))
    have surjective : Function.Surjective place := by
      rintro ⟨entry, member⟩
      have congruent : entry.val % period = residue := by simpa [fiber] using member
      have expanded : period * (entry.val / period) + residue = entry.val := by
        rw [← congruent, Nat.add_comm, Nat.mod_add_div]
      have slotBound : entry.val / period ≤ (bound - 1 - residue) / period := by
        apply (Nat.le_div_iff_mul_le positive).2
        have within := entry.isLt
        rw [Nat.mul_comm]
        omega
      exact ⟨⟨entry.val / period, Nat.lt_succ_of_le slotBound⟩, Subtype.ext (Fin.ext expanded)⟩
    rw [residueCount, ite_eq_left hits, ← Fintype.card_coe]
    exact (Fintype.card_congr (Equiv.ofBijective place ⟨injective, surjective⟩).symm).trans
      (Fintype.card_fin length)
  · rw [(count_eq_zero_iff period bound residue).2 (Nat.le_of_not_gt hits), Finset.card_eq_zero]
    apply Finset.eq_empty_iff_forall_notMem.mpr
    intro entry member
    have congruent : entry.val % period = residue := by simpa [fiber] using member
    have within := entry.isLt
    have residueBound := Nat.mod_le entry.val period
    omega

theorem matches_card (period bound : Nat) (residues : Finset Nat) (positive : 0 < period)
    (canonical : ∀ residue ∈ residues, residue < period) :
    (matchingIndices period bound residues).card =
      ∑ residue ∈ residues, residueCount period bound residue := by
  have mapsTo : (↑(matchingIndices period bound residues) : Set (Fin bound)).MapsTo
      (fun index => index.val % period) ↑residues := by
    intro index member
    simpa [matchingIndices] using member
  rw [Finset.card_eq_sum_card_fiberwise mapsTo]
  apply Finset.sum_congr rfl
  intro residue member
  have equal : ((matchingIndices period bound residues).filter
      (fun index => index.val % period = residue)) = fiber period bound residue := by
    ext index
    simp only [matchingIndices, fiber, Finset.mem_filter, Finset.mem_univ, true_and]
    exact ⟨And.right, fun same => ⟨same.symm ▸ member, same⟩⟩
  rw [equal, fiber_card period bound residue positive (canonical residue member)]

theorem matches_card_le (period bound : Nat) (residues : Finset Nat) (positive : 0 < period)
    (canonical : ∀ residue ∈ residues, residue < period) :
    (matchingIndices period bound residues).card ≤ residues.card * ((bound + period - 1) / period) := by
  rw [matches_card period bound residues positive canonical]
  calc
    _ ≤ ∑ _ ∈ residues, (bound + period - 1) / period :=
      Finset.sum_le_sum (fun residue _ => count_le_ceiling period bound residue positive)
    _ = _ := by simp

theorem matches_empty_iff (period bound : Nat) (residues : Finset Nat) (positive : 0 < period)
    (canonical : ∀ residue ∈ residues, residue < period) :
    (matchingIndices period bound residues).card = 0 ↔ ∀ residue ∈ residues, bound ≤ residue := by
  rw [matches_card period bound residues positive canonical]
  constructor
  · intro zero residue member
    have single := Finset.single_le_sum
      (f := residueCount period bound) (fun _ _ => Nat.zero_le _) member
    rw [zero] at single
    exact (count_eq_zero_iff period bound residue).1 (Nat.eq_zero_of_le_zero single)
  · intro inactive
    apply Finset.sum_eq_zero
    intro residue member
    exact (count_eq_zero_iff period bound residue).2 (inactive residue member)

theorem matches_unique_iff (period bound : Nat) (residues : Finset Nat) (positive : 0 < period)
    (canonical : ∀ residue ∈ residues, residue < period) :
    (matchingIndices period bound residues).card = 1 ↔
      ∃ residue ∈ residues, residue < bound ∧ bound ≤ residue + period ∧
        ∀ other ∈ residues, other ≠ residue → bound ≤ other := by
  rw [matches_card period bound residues positive canonical]
  constructor
  · intro one
    have active : ∃ residue ∈ residues, residue < bound := by
      by_contra! none
      have zero : (∑ residue ∈ residues, residueCount period bound residue) = 0 :=
        Finset.sum_eq_zero (fun residue member => (count_eq_zero_iff period bound residue).2
          (none residue member))
      omega
    obtain ⟨residue, member, hits⟩ := active
    have atMost := Finset.single_le_sum
      (f := residueCount period bound) (fun _ _ => Nat.zero_le _) member
    have nonzero : residueCount period bound residue ≠ 0 := by
      intro zero
      exact (Nat.not_le.mpr hits) ((count_eq_zero_iff period bound residue).1 zero)
    have localOne : residueCount period bound residue = 1 := by omega
    refine ⟨residue, member, hits, ((count_eq_one_iff period bound residue positive).1 localOne).2, ?_⟩
    intro other otherMember different
    have partition := Finset.sum_erase_add residues (residueCount period bound) member
    rw [one, localOne] at partition
    have otherBound := Finset.single_le_sum
      (f := residueCount period bound) (fun _ _ => Nat.zero_le _)
      (Finset.mem_erase.mpr ⟨different, otherMember⟩)
    exact (count_eq_zero_iff period bound other).1 (by omega)
  · rintro ⟨residue, member, hits, cutoff, others⟩
    rw [Finset.sum_eq_single_of_mem residue member]
    · exact (count_eq_one_iff period bound residue positive).2 ⟨hits, cutoff⟩
    · intro other otherMember different
      exact (count_eq_zero_iff period bound other).2 (others other otherMember different)

end Cryptopals.BoundedCongruenceCounts
